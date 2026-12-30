package report

import (
	"bytes"
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/observability"
)

// HTML 报告（优化 13）：与 Markdown/CSV 并列的第三种渲染，模板内嵌
// （templates/findings.html.tmpl），带打印 CSS（@page A4、finding 不跨页
// 断开），浏览器打开后可直接打印/另存为 PDF。所有字段经 html/template
// 自动转义，证据/报告原文不会注入页面。

//go:embed templates/findings.html.tmpl
var findingsHTMLTemplate string

var findingsTmpl = template.Must(template.New("findings").Parse(findingsHTMLTemplate))

type htmlSummaryRow struct {
	Label string
	Count int
}

type htmlTraffic struct {
	ID     int64
	Role   string
	Method string
	URL    string
	Status int
	Note   string
}

type htmlFinding struct {
	Index         int
	Title         string
	Severity      string // critical|high|medium|low|info (CSS class suffix)
	SeverityLabel string
	VulnClass     string
	Status        string
	Task          string
	CreatedAt     string
	Summary       string
	Remark        string
	Evidence      string
	Report        string
	Traffic       []htmlTraffic
}

type htmlReport struct {
	Title       string
	Goal        string
	GeneratedAt string
	Total       int
	AssetLine   string
	Summary     []htmlSummaryRow
	Findings    []htmlFinding
}

var severityLabels = []struct{ key, label string }{
	{"critical", "严重"}, {"high", "高危"}, {"medium", "中危"}, {"low", "低危"},
}

func summaryRows(counts map[string]int) []htmlSummaryRow {
	rows := make([]htmlSummaryRow, 0, len(severityLabels)+1)
	for _, s := range severityLabels {
		rows = append(rows, htmlSummaryRow{s.label, counts[s.key]})
	}
	if counts["unassessed"] > 0 {
		rows = append(rows, htmlSummaryRow{"待评估", counts["unassessed"]})
	}
	return rows
}

func htmlSeverity(sev string) string {
	switch sev {
	case "critical", "high", "medium", "low":
		return sev
	default:
		return "info"
	}
}

func toHTMLFinding(index int, f *db.DBFinding) htmlFinding {
	hf := htmlFinding{
		Index:         index,
		Title:         findingTitle(f),
		Severity:      htmlSeverity(f.Severity),
		SeverityLabel: strings.ToUpper(nz(f.Severity, "info")),
		VulnClass:     f.VulnClass,
		Status:        nz(f.Status, "pending"),
		Task:          strings.TrimSpace(f.TaskDescription),
		CreatedAt:     f.CreatedAt.Format("2006-01-02 15:04:05"),
		Summary:       strings.TrimSpace(f.Summary),
		Remark:        strings.TrimSpace(f.Remark),
		Evidence:      strings.TrimSpace(f.Evidence),
		Report:        strings.TrimSpace(f.Report),
	}
	for _, b := range f.TrafficBindings {
		hf.Traffic = append(hf.Traffic, htmlTraffic{
			ID: b.ID, Role: b.Role, Method: b.Snapshot.Method,
			URL: b.Snapshot.URL, Status: b.Snapshot.Status, Note: b.Note,
		})
	}
	return hf
}

// WriteFindingsHTML renders the aggregated findings report as a standalone
// HTML document (inline CSS, no external assets) to w.
func WriteFindingsHTML(w io.Writer, fs []*db.DBFinding, generatedAt time.Time) error {
	items := append([]*db.DBFinding(nil), fs...)
	sortFindingsForExport(items)
	counts := map[string]int{}
	rep := htmlReport{
		Title:       "漏洞发现汇总报告",
		GeneratedAt: generatedAt.Format("2006-01-02 15:04:05"),
		Total:       len(items),
	}
	for i, f := range items {
		counts[f.Severity]++
		rep.Findings = append(rep.Findings, toHTMLFinding(i+1, f))
	}
	rep.Summary = summaryRows(counts)
	return findingsTmpl.Execute(w, rep)
}

// FindingsHTML is the in-memory convenience wrapper around WriteFindingsHTML.
func FindingsHTML(fs []*db.DBFinding, generatedAt time.Time) (string, error) {
	var buf bytes.Buffer
	if err := WriteFindingsHTML(&buf, fs, generatedAt); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// WriteReportHTML renders a task report (the Input the Markdown renderer
// takes) as HTML, reusing the findings template.
func WriteReportHTML(w io.Writer, in Input) error {
	fs := make([]findingView, 0, len(in.Findings))
	counts := map[string]int{}
	for _, n := range in.Findings {
		fv := parseFinding(n)
		fs = append(fs, fv)
		counts[fv.Severity]++
	}
	sort.SliceStable(fs, func(i, j int) bool { return sevRank[fs[i].Severity] < sevRank[fs[j].Severity] })

	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	var assetParts []string
	for _, t := range types {
		assetParts = append(assetParts, fmt.Sprintf("%s %d", t, in.AssetCounts[t]))
	}

	rep := htmlReport{
		Title:       "渗透测试报告 — " + nz(in.Title, "未命名任务"),
		Goal:        nz(in.Goal, "（未指定）"),
		GeneratedAt: in.GeneratedAt.Format("2006-01-02 15:04:05"),
		Total:       len(fs),
		AssetLine:   strings.Join(assetParts, "、"),
		Summary:     summaryRows(counts),
	}
	for i, f := range fs {
		rep.Findings = append(rep.Findings, htmlFinding{
			Index:         i + 1,
			Title:         nz(f.Name, nz(f.VulnClass, "未分类")),
			Severity:      htmlSeverity(f.Severity),
			SeverityLabel: strings.ToUpper(nz(f.Severity, "info")),
			VulnClass:     f.VulnClass,
			Summary:       f.Summary,
			Evidence:      f.PoC,
		})
	}
	observability.Component("report").Debug("render html report",
		"findings", len(fs), "title", in.Title)
	return findingsTmpl.Execute(w, rep)
}

// ReportHTML is the in-memory convenience wrapper around WriteReportHTML.
func ReportHTML(in Input) (string, error) {
	var buf bytes.Buffer
	if err := WriteReportHTML(&buf, in); err != nil {
		return "", err
	}
	return buf.String(), nil
}
