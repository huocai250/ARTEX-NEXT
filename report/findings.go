package report

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"io"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

// 发现页「导出」用的渲染:把一批 findings 表行渲染成汇总 Markdown、单条 Markdown、
// 或 CSV。JSON 由 server 层直接用 DTO 序列化,不在此处。

// sortFindingsForExport 按严重等级降序、再按时间倒序排,与汇总报告的分组一致。
func sortFindingsForExport(fs []*db.DBFinding) {
	// Unknown severities (e.g. "unassessed") rank last, matching the DB
	// export ORDER BY (ELSE branch). sevRank has no such key, and a bare map
	// lookup would yield 0 — ranking them with critical, and disagreeing
	// with the streamed DB order.
	rank := func(sev string) int {
		if r, ok := sevRank[sev]; ok {
			return r
		}
		return 4 // same tier as "" in sevRank / DB ELSE branch
	}
	sort.SliceStable(fs, func(i, j int) bool {
		ri, rj := rank(fs[i].Severity), rank(fs[j].Severity)
		if ri != rj {
			return ri < rj // sevRank 越小越严重
		}
		return fs[i].CreatedAt.After(fs[j].CreatedAt)
	})
}

// findingTitle 取漏洞可读标题:名称 → 类别 → 「未分类」。
func findingTitle(f *db.DBFinding) string {
	return nz(f.Name, nz(f.VulnClass, "未分类"))
}

// SortFindingsForExport sorts in place into export order (severity desc,
// created_at desc). Exported for callers that materialize a set for other
// reasons (consolidated case export) but still render it streaming.
func SortFindingsForExport(fs []*db.DBFinding) { sortFindingsForExport(fs) }

// errWriter captures the first write error so streaming renderers can use
// fmt.Fprintf freely and check once at the end.
type errWriter struct {
	w   io.Writer
	err error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if e.err != nil {
		return 0, e.err
	}
	n, err := e.w.Write(p)
	if err != nil {
		e.err = err
	}
	return n, err
}

func (e *errWriter) printf(format string, args ...any) {
	if e.err == nil {
		_, e.err = fmt.Fprintf(e.w, format, args...)
	}
}

func (e *errWriter) writeString(str string) {
	if e.err == nil {
		_, e.err = io.WriteString(e.w, str)
	}
}

// WriteFindingsMarkdownHeader writes the title/meta/summary head of the
// aggregated report. total and counts (by severity) must describe the same
// set the caller then streams via WriteFindingMarkdown; keeping them as
// inputs is what lets the export path spool the body first and prepend an
// exact header without holding every finding in memory.
func WriteFindingsMarkdownHeader(w io.Writer, total int, counts map[string]int, generatedAt time.Time) error {
	b := &errWriter{w: w}
	b.writeString("# 漏洞发现汇总报告\n\n")
	b.printf("- **生成时间**：%s\n", generatedAt.Format("2006-01-02 15:04:05"))
	b.printf("- **发现总数**：%d 个\n\n", total)
	b.writeString("## 摘要\n\n")
	b.writeString("| 严重等级 | 数量 |\n| --- | --- |\n")
	for _, s := range []struct{ key, label string }{
		{"critical", "严重"}, {"high", "高危"}, {"medium", "中危"}, {"low", "低危"},
	} {
		b.printf("| %s | %d |\n", s.label, counts[s.key])
	}
	if counts["unassessed"] > 0 {
		b.printf("| 待评估 | %d |\n", counts["unassessed"])
	}
	b.writeString("\n")
	return b.err
}

// FindingsMarkdownEmptyNote is written after the header when the export set
// is empty (instead of the 明细 section).
const FindingsMarkdownEmptyNote = "_无匹配的漏洞。_\n"

// FindingsMarkdownDetailHeading opens the 明细 section streamed after the
// header when the export set is non-empty.
const FindingsMarkdownDetailHeading = "## 漏洞明细\n\n"

// WriteFindingMarkdown writes one finding's 明细 block (index is 1-based).
// Callers streaming from the database must feed findings in export order
// (severity desc, created_at desc — the order ListFindingsForExport /
// StreamFindingsForExport return); this writer deliberately does not sort,
// because sorting is exactly what would force materializing the whole set.
func WriteFindingMarkdown(w io.Writer, index int, f *db.DBFinding) error {
	b := &errWriter{w: w}
	b.printf("### %d. [%s] %s\n\n", index, strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		b.printf("- **类别**：%s\n", f.VulnClass)
	}
	b.printf("- **状态**：%s\n", nz(f.Status, "pending"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		b.printf("- **所属任务**：%s\n", desc)
	}
	b.printf("- **发现时间**：%s\n\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		b.printf("%s\n\n", s)
	}
	if rm := strings.TrimSpace(f.Remark); rm != "" {
		b.printf("**备注：**\n\n%s\n\n", rm)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		b.printf("**证据：**\n\n```\n%s\n```\n\n", e)
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.writeString("**详细报告：**\n\n")
		b.writeString(rep)
		b.writeString("\n\n")
	}
	b.writeString(findingTrafficMarkdown(f, false))
	b.writeString("---\n\n")
	return b.err
}

// FindingsMarkdown 把一批 findings 整合成一份汇总报告(摘要 + 按严重等级分组,
// 每条含类别/状态/所属任务/证据/详细报告)。内存版兼容入口:大批量导出应走
// WriteFindingsMarkdownHeader + WriteFindingMarkdown 流式写出,不要先把全部
// finding 载入内存再拼整串。
func FindingsMarkdown(fs []*db.DBFinding, generatedAt time.Time) string {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)
	counts := map[string]int{}
	for _, f := range items {
		counts[f.Severity]++
	}
	var b strings.Builder
	_ = WriteFindingsMarkdownHeader(&b, len(items), counts, generatedAt)
	if len(items) == 0 {
		b.WriteString(FindingsMarkdownEmptyNote)
		return b.String()
	}
	b.WriteString(FindingsMarkdownDetailHeading)
	for i, f := range items {
		_ = WriteFindingMarkdown(&b, i+1, f)
	}
	return b.String()
}

// SingleFindingMarkdown 渲染单条漏洞为一份独立 Markdown(用于「一漏洞一文件」打包)。
func SingleFindingMarkdown(f *db.DBFinding, generatedAt time.Time) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# [%s] %s\n\n", strings.ToUpper(nz(f.Severity, "info")), findingTitle(f))
	if f.VulnClass != "" {
		fmt.Fprintf(&b, "- **类别**：%s\n", f.VulnClass)
	}
	fmt.Fprintf(&b, "- **严重等级**：%s\n", nz(f.Severity, "info"))
	fmt.Fprintf(&b, "- **状态**：%s\n", nz(f.Status, "pending"))
	if desc := strings.TrimSpace(f.TaskDescription); desc != "" {
		fmt.Fprintf(&b, "- **所属任务**：%s\n", desc)
	}
	fmt.Fprintf(&b, "- **发现时间**：%s\n", f.CreatedAt.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(&b, "- **生成时间**：%s\n\n", generatedAt.Format("2006-01-02 15:04:05"))
	if s := strings.TrimSpace(f.Summary); s != "" {
		fmt.Fprintf(&b, "## 概述\n\n%s\n\n", s)
	}
	if rm := strings.TrimSpace(f.Remark); rm != "" {
		fmt.Fprintf(&b, "## 备注\n\n%s\n\n", rm)
	}
	if e := strings.TrimSpace(f.Evidence); e != "" {
		fmt.Fprintf(&b, "## 证据\n\n```\n%s\n```\n\n", e)
	}
	if rep := strings.TrimSpace(f.Report); rep != "" {
		b.WriteString("## 详细报告\n\n")
		b.WriteString(rep)
		b.WriteString("\n")
	}
	b.WriteString(findingTrafficMarkdown(f, true))
	return b.String()
}

var unsafeFilenameChars = regexp.MustCompile(`[^\p{Han}\p{L}\p{N}._-]+`)

// truncateUTF8Bytes 按字节上限截断字符串，并始终对齐到完整的 UTF-8 字符边界，
// 避免截断多字节字符产生非法 UTF-8（会导致 archive/zip 取消 UTF-8 标志位从而引发解压文件名乱码）。
func truncateUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	end := 0
	for end < len(s) {
		_, size := utf8.DecodeRuneInString(s[end:])
		if end+size > maxBytes {
			break
		}
		end += size
	}
	return s[:end]
}

// FindingFilename 为「一漏洞一文件」生成安全的 .md 文件名,形如
// `critical_SQL注入_#123.md`。去掉路径分隔符与控制字符,避免 zip 内非法路径。
func FindingFilename(f *db.DBFinding) string {
	sev := nz(f.Severity, "info")
	title := findingTitle(f)
	name := fmt.Sprintf("%s_%s_#%d", sev, title, f.ID)
	if f.ExportCaseID > 0 {
		name = fmt.Sprintf("case_%d_%s_%s", f.ExportCaseID, sev, title)
	}
	name = unsafeFilenameChars.ReplaceAllString(name, "_")
	name = strings.Trim(name, "._")
	if len(name) > 120 {
		name = truncateUTF8Bytes(name, 120)
		name = strings.Trim(name, "._")
	}
	if name == "" {
		name = fmt.Sprintf("finding_%d", f.ID)
	}
	// 防御性:再剥一层路径,杜绝 zip slip。
	name = path.Base(name)
	return name + ".md"
}

// FindingsCSVWriter streams findings as CSV rows (UTF-8 BOM first, for
// Excel). Feed findings in export order; see WriteFindingMarkdown.
type FindingsCSVWriter struct {
	w *csv.Writer
}

// NewFindingsCSVWriter writes the BOM and header row immediately.
func NewFindingsCSVWriter(w io.Writer) (*FindingsCSVWriter, error) {
	if _, err := io.WriteString(w, "\xEF\xBB\xBF"); err != nil { // UTF-8 BOM
		return nil, err
	}
	cw := &FindingsCSVWriter{w: csv.NewWriter(w)}
	if err := cw.w.Write([]string{"ID", "名称", "类别", "严重等级", "状态", "所属任务", "发现时间", "概述", "备注", "流量证据数量", "流量证据ID"}); err != nil {
		return nil, err
	}
	return cw, nil
}

// Write emits one finding row. It does not flush; call Flush at the end
// (csv.Writer buffers internally).
func (c *FindingsCSVWriter) Write(f *db.DBFinding) error {
	id := fmt.Sprintf("%d", f.ID)
	if f.ExportCaseID > 0 {
		id = fmt.Sprintf("case:%d", f.ExportCaseID)
	}
	return c.w.Write([]string{
		id,
		findingTitle(f),
		f.VulnClass,
		nz(f.Severity, "info"),
		nz(f.Status, "pending"),
		f.TaskDescription,
		f.CreatedAt.Format("2006-01-02 15:04:05"),
		strings.TrimSpace(f.Summary),
		strings.TrimSpace(f.Remark),
		fmt.Sprint(len(f.TrafficBindings)), findingTrafficIDs(f),
	})
}

// Flush flushes the csv buffer and reports any deferred write error.
func (c *FindingsCSVWriter) Flush() error {
	c.w.Flush()
	return c.w.Error()
}

// FindingsCSV 把一批 findings 渲染成 CSV(带 UTF-8 BOM,便于 Excel 正确识别中文)。
// 不含大段 report/evidence 全文,只放摘要类字段;需要全文用 Markdown/JSON 导出。
// 内存版兼容入口:大批量导出应走 NewFindingsCSVWriter 流式写出。
func FindingsCSV(fs []*db.DBFinding) []byte {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)
	var buf bytes.Buffer
	cw, err := NewFindingsCSVWriter(&buf)
	if err != nil {
		return buf.Bytes()
	}
	for _, f := range items {
		_ = cw.Write(f)
	}
	_ = cw.Flush()
	return buf.Bytes()
}

func findingTrafficIDs(f *db.DBFinding) string {
	ids := make([]string, 0, len(f.TrafficBindings))
	for _, b := range f.TrafficBindings {
		ids = append(ids, fmt.Sprint(b.ID))
	}
	return strings.Join(ids, ",")
}

func findingTrafficMarkdown(f *db.DBFinding, attachments bool) string {
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	if len(f.TrafficBindings) == 0 && !stale {
		return ""
	}
	var out strings.Builder
	out.WriteString("\n## 关联流量证据\n\n")
	fmt.Fprintf(&out, "证据版本：%d；绑定数量：%d。\n\n", f.EvidenceVersion, len(f.TrafficBindings))
	if stale {
		out.WriteString("证据已变更，详细报告待更新。\n\n")
	}
	for i, b := range f.TrafficBindings {
		fmt.Fprintf(&out, "%d. **证据 #%d · %s** — `%s %s`，状态码 %d\n", i+1, b.ID, b.Role, b.Snapshot.Method, strings.ReplaceAll(b.Snapshot.URL, "`", "%60"), b.Snapshot.Status)
		if b.Note != "" {
			fmt.Fprintf(&out, "   %s\n", strings.ReplaceAll(b.Note, "\n", "\n   "))
		}
		if attachments {
			fmt.Fprintf(&out, "   [请求报文](evidence/%d/%d/request.http) · [响应报文](evidence/%d/%d/response.http)\n", f.ID, b.ID, f.ID, b.ID)
		}
	}
	out.WriteString("\n")
	return out.String()
}
