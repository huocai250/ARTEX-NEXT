package server

import (
	"archive/zip"
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

// Streaming findings export.
//
// The previous implementation loaded every matching finding (full report +
// evidence) into memory, staged all evidence, then rendered the whole
// download as one string/[]byte/DTO slice. For a large findings table that
// is several full copies of the export set in RAM at once.
//
// This path instead streams: DB rows arrive one at a time
// (db.StreamFindingsForExport), each finding's evidence is frozen/staged
// individually, rendered incrementally, and spooled to a temp file. Only
// after the spool is complete (and, for zip, CRC-validated) are download
// headers sent, via http.ServeContent — so a mid-export failure still
// surfaces as an HTTP error, never as a truncated attachment, exactly as
// before. Peak memory is one finding plus small caches (asset labels,
// zip filename de-duplication), independent of export size.
//
// Consolidated (case-merged) export still materializes its set: grouping
// members into cases is inherently a whole-set operation. It renders
// through the same spool sink, so at least the rendered output is not also
// held in memory.

func findingsExportContentType(format string) (contentType, ext string, ok bool) {
	switch format {
	case "md-single":
		return "text/markdown; charset=utf-8", "md", true
	case "md-zip":
		return "application/zip", "zip", true
	case "csv":
		return "text/csv; charset=utf-8", "csv", true
	case "json":
		return "application/json; charset=utf-8", "json", true
	}
	return "", "", false
}

func setFindingsDownload(w http.ResponseWriter, contentType, filename string) {
	w.Header().Set("Content-Type", contentType)
	// Keep an ASCII fallback for older clients and provide the real UTF-8
	// name through RFC 5987. Browsers otherwise commonly decode Chinese
	// names using the platform legacy code page.
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, sanitizeFilename(filename), url.PathEscape(filename)))
}

// findingsExportSpool renders findings incrementally into a temp file.
type findingsExportSpool struct {
	format string
	stage  string
	now    time.Time

	file *os.File
	buf  *bufio.Writer

	count  int
	counts map[string]int

	// md-single: body spools separately so the header (total + severity
	// counts) can be prepended exactly, without a pre-count query whose
	// snapshot could disagree with the streamed rows.
	mdBody *os.File
	mdBuf  *bufio.Writer

	csvW *report.FindingsCSVWriter

	zipW        *zip.Writer
	zipStreamer *findingsZipStreamer

	// json: asset label cache (distinct assets only, not findings).
	assets        map[int64]*db.Asset
	resolveAssets func([]int64) map[int64]*db.Asset
}

func newFindingsExportSpool(format, stage string, now time.Time, workspaceDir string, resolveAssets func([]int64) map[int64]*db.Asset) (*findingsExportSpool, error) {
	file, err := os.CreateTemp(stage, "findings-export-*")
	if err != nil {
		return nil, err
	}
	sp := &findingsExportSpool{
		format: format, stage: stage, now: now,
		file: file, buf: bufio.NewWriterSize(file, 64<<10),
		counts: map[string]int{}, assets: map[int64]*db.Asset{},
		resolveAssets: resolveAssets,
	}
	switch format {
	case "md-single":
		body, err := os.CreateTemp(stage, "findings-md-body-*")
		if err != nil {
			file.Close()
			return nil, err
		}
		sp.mdBody = body
		sp.mdBuf = bufio.NewWriterSize(body, 64<<10)
	case "csv":
		cw, err := report.NewFindingsCSVWriter(sp.buf)
		if err != nil {
			file.Close()
			return nil, err
		}
		sp.csvW = cw
	case "md-zip":
		sp.zipW = zip.NewWriter(sp.buf)
		sp.zipStreamer = newFindingsZipStreamer(sp.zipW, stage, now, workspaceDir)
	case "json":
		// Opening bracket is written lazily on first row so an empty set
		// renders as "[]", matching the previous slice encoding.
	}
	return sp, nil
}

// Write renders one already-staged finding. Findings must arrive in export
// order (DB stream order, or report.SortFindingsForExport for a slice).
func (sp *findingsExportSpool) Write(f *db.DBFinding) error {
	sp.count++
	sp.counts[f.Severity]++
	switch sp.format {
	case "md-single":
		if sp.count == 1 {
			if _, err := io.WriteString(sp.mdBuf, report.FindingsMarkdownDetailHeading); err != nil {
				return err
			}
		}
		return report.WriteFindingMarkdown(sp.mdBuf, sp.count, f)
	case "csv":
		return sp.csvW.Write(f)
	case "md-zip":
		return sp.zipStreamer.Write(f)
	case "json":
		for i := range f.TrafficBindings {
			f.TrafficBindings[i].Snapshot.ReqHead = ""
			f.TrafficBindings[i].Snapshot.RespHead = ""
		}
		dto := findingFromDB(f, sp.assetsFor(f))
		b, err := json.MarshalIndent(dto, "  ", "  ")
		if err != nil {
			return err
		}
		sep := "[\n  "
		if sp.count > 1 {
			sep = ",\n  "
		}
		if _, err := io.WriteString(sp.buf, sep); err != nil {
			return err
		}
		_, err = sp.buf.Write(b)
		return err
	}
	return fmt.Errorf("bad format: %s", sp.format)
}

func (sp *findingsExportSpool) assetsFor(f *db.DBFinding) map[int64]*db.Asset {
	var missing []int64
	for _, id := range f.AssetIDs {
		if id > 0 {
			if _, ok := sp.assets[id]; !ok {
				missing = append(missing, id)
			}
		}
	}
	if len(missing) > 0 && sp.resolveAssets != nil {
		for id, a := range sp.resolveAssets(missing) {
			sp.assets[id] = a
		}
		// Remember misses too, so a dangling asset id is not re-queried
		// for every finding that references it.
		for _, id := range missing {
			if _, ok := sp.assets[id]; !ok {
				sp.assets[id] = nil
			}
		}
	}
	return sp.assets
}

// Finish completes the spool and returns its path, ready to serve. For zip
// the archive is CRC-validated before returning, preserving the previous
// "corrupt export is an error, not an attachment" behaviour.
func (sp *findingsExportSpool) Finish() (string, error) {
	switch sp.format {
	case "md-single":
		if err := sp.mdBuf.Flush(); err != nil {
			return "", err
		}
		if err := report.WriteFindingsMarkdownHeader(sp.buf, sp.count, sp.counts, sp.now); err != nil {
			return "", err
		}
		if sp.count == 0 {
			if _, err := io.WriteString(sp.buf, report.FindingsMarkdownEmptyNote); err != nil {
				return "", err
			}
		} else {
			if _, err := sp.mdBody.Seek(0, io.SeekStart); err != nil {
				return "", err
			}
			if _, err := io.Copy(sp.buf, sp.mdBody); err != nil {
				return "", err
			}
		}
		sp.mdBody.Close()
		os.Remove(sp.mdBody.Name())
	case "csv":
		if err := sp.csvW.Flush(); err != nil {
			return "", err
		}
	case "md-zip":
		if sp.count == 0 {
			// 与 md-single 空集口径一致：包里放一份说明，而不是 22 字节空 zip。
			w, err := sp.zipW.CreateHeader(&zip.FileHeader{
				Name: "README.md", Method: zip.Deflate, Modified: sp.now,
			})
			if err != nil {
				return "", err
			}
			if err := report.WriteFindingsMarkdownHeader(w, 0, sp.counts, sp.now); err != nil {
				return "", err
			}
			if _, err := io.WriteString(w, report.FindingsMarkdownEmptyNote); err != nil {
				return "", err
			}
		}
		if err := sp.zipW.Close(); err != nil {
			return "", err
		}
	case "json":
		tail := "[]\n"
		if sp.count > 0 {
			tail = "\n]\n"
		}
		if _, err := io.WriteString(sp.buf, tail); err != nil {
			return "", err
		}
	}
	if err := sp.buf.Flush(); err != nil {
		return "", err
	}
	if err := sp.file.Sync(); err != nil {
		return "", err
	}
	path := sp.file.Name()
	if err := sp.file.Close(); err != nil {
		return "", err
	}
	if sp.format == "md-zip" {
		if err := validateFindingsZip(path); err != nil {
			return "", err
		}
	}
	return path, nil
}

// Abort discards an unfinished spool.
func (sp *findingsExportSpool) Abort() {
	if sp.mdBody != nil {
		sp.mdBody.Close()
		os.Remove(sp.mdBody.Name())
	}
	sp.file.Close()
	os.Remove(sp.file.Name())
}

// serveFindingsExportSpool sends a finished spool as the download.
func serveFindingsExportSpool(w http.ResponseWriter, r *http.Request, format, path string, now time.Time) {
	contentType, ext, _ := findingsExportContentType(format)
	file, err := os.Open(path)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer file.Close()
	stamp := now.Format("20060102-150405")
	setFindingsDownload(w, contentType, "findings-"+stamp+"."+ext)
	http.ServeContent(w, r, filepath.Base(path), now, file)
}

// findingsExportStreaming is the non-consolidated export path: stream rows
// from the DB, stage + render each one, spool to disk, then serve.
func (s *Server) findingsExportStreaming(w http.ResponseWriter, r *http.Request, format string, filter db.FindingFilter, ids []int64) {
	stage, err := os.MkdirTemp("", "artex-finding-export-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(stage)

	now := time.Now()
	spool, err := newFindingsExportSpool(format, stage, now, s.m.dir, s.resolveAssetIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	store := s.evidenceStore()
	var stageErr error
	err = s.m.pg.StreamFindingsForExport(r.Context(), filter, ids, func(f *db.DBFinding) error {
		if err := store.StageFindingExport(r.Context(), f, stage, format == "md-zip"); err != nil {
			stageErr = err
			return err
		}
		return spool.Write(f)
	})
	if err != nil {
		spool.Abort()
		if stageErr != nil {
			// Preserve the previous status mapping for evidence staging
			// failures; DB/render failures remain plain 500s.
			evidenceError(w, stageErr)
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}
	path, err := spool.Finish()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	serveFindingsExportSpool(w, r, format, path, now)
}
