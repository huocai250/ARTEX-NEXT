package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/report"
)

func spoolFindings(t *testing.T, format string, fs []*db.DBFinding, now time.Time) []byte {
	t.Helper()
	stage := t.TempDir()
	spool, err := newFindingsExportSpool(format, stage, now, stage, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if err := spool.Write(f); err != nil {
			t.Fatal(err)
		}
	}
	path, err := spool.Finish()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The spool renderer must match the previous in-memory renderers byte for
// byte (md/csv/json), so streaming does not change the download format.
func TestFindingsExportSpoolMatchesInMemory(t *testing.T) {
	now := time.Date(2026, 12, 26, 22, 0, 0, 0, time.Local)
	mk := func() []*db.DBFinding {
		return []*db.DBFinding{
			{ID: 2, Severity: "critical", Name: "SQL<注入>", VulnClass: "注入", Status: "confirmed",
				Summary: "s & t", Evidence: "GET /x?a=1&b=2", Report: "r2", Remark: "备注",
				CreatedAt: now.Add(-time.Hour), TaskDescription: "任务A"},
			{ID: 1, Severity: "low", Name: "信息泄露", Status: "pending",
				CreatedAt: now, TaskDescription: "任务B"},
		}
	}

	if got, want := string(spoolFindings(t, "md-single", mk(), now)), report.FindingsMarkdown(mk(), now); got != want {
		t.Fatalf("md-single spool differs:\n%s\n--- want ---\n%s", got, want)
	}
	if got, want := spoolFindings(t, "csv", mk(), now), report.FindingsCSV(mk()); !bytes.Equal(got, want) {
		t.Fatalf("csv spool differs:\n%q\n--- want ---\n%q", got, want)
	}

	// JSON: compare against the old Encoder(SetIndent) slice encoding.
	fs := mk()
	out := make([]FindingDTO, 0, len(fs))
	for _, f := range fs {
		out = append(out, findingFromDB(f, map[int64]*db.Asset{}))
	}
	var wantJSON bytes.Buffer
	enc := json.NewEncoder(&wantJSON)
	enc.SetIndent("", "  ")
	if err := enc.Encode(out); err != nil {
		t.Fatal(err)
	}
	if got := spoolFindings(t, "json", mk(), now); !bytes.Equal(got, wantJSON.Bytes()) {
		t.Fatalf("json spool differs:\n%s\n--- want ---\n%s", got, wantJSON.Bytes())
	}
	if got := string(spoolFindings(t, "json", nil, now)); got != "[]\n" {
		t.Fatalf("empty json spool = %q, want []", got)
	}
	if got, want := string(spoolFindings(t, "md-single", nil, now)), report.FindingsMarkdown(nil, now); got != want {
		t.Fatalf("empty md spool differs:\n%s\n--- want ---\n%s", got, want)
	}

	// Zip: entries present, readable, filename de-duplication across the
	// stream (same title twice -> second gets -2 suffix).
	dup := []*db.DBFinding{
		{ID: 5, Severity: "high", Name: "同名漏洞", Report: "a", CreatedAt: now},
		{ID: 5, Severity: "high", Name: "同名漏洞", Report: "b", CreatedAt: now},
	}
	zb := spoolFindings(t, "md-zip", dup, now)
	zr, err := zip.NewReader(bytes.NewReader(zb), int64(len(zb)))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 2 {
		t.Fatalf("zip entries = %d, want 2", len(zr.File))
	}
	if !strings.HasSuffix(zr.File[1].Name, "-2.md") {
		t.Fatalf("second entry %q, want -2.md de-duplication suffix", zr.File[1].Name)
	}
}

// Regression: md-zip with zero findings used to produce a 22-byte empty zip
// with no report file inside, unlike md-single which explains the empty set.
func TestFindingsExportEmptyZipHasReadme(t *testing.T) {
	now := time.Date(2027, 1, 1, 22, 0, 0, 0, time.Local)
	zb := spoolFindings(t, "md-zip", nil, now)
	zr, err := zip.NewReader(bytes.NewReader(zb), int64(len(zb)))
	if err != nil {
		t.Fatal(err)
	}
	if len(zr.File) != 1 {
		t.Fatalf("empty zip entries = %d, want 1 readme", len(zr.File))
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(rc); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "无匹配的漏洞") {
		t.Fatalf("readme should explain the empty set, got %q", buf.String())
	}
}
