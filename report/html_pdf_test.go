package report

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func sampleFindings() []*db.DBFinding {
	return []*db.DBFinding{
		{
			ID: 2, Name: "低危问题", VulnClass: "info-leak", Severity: "low",
			Status: "pending", Summary: "版本信息泄露", CreatedAt: time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC),
		},
		{
			ID: 1, Name: "<script>alert(1)</script> SQL注入", VulnClass: "sqli", Severity: "critical",
			Status: "confirmed", TaskDescription: "任务A", Summary: "登录接口存在注入",
			Evidence: "GET /login?id=1' OR '1'='1", Report: "详细报告正文",
			CreatedAt: time.Date(2026, 12, 29, 10, 0, 0, 0, time.UTC),
		},
	}
}

func TestFindingsHTMLEscapesAndSorts(t *testing.T) {
	html, err := FindingsHTML(sampleFindings(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(html, "<script>alert(1)</script>") {
		t.Fatalf("finding title not escaped")
	}
	if !strings.Contains(html, "&lt;script&gt;") {
		t.Fatalf("escaped title missing")
	}
	// critical sorts before low
	if strings.Index(html, "SQL注入") > strings.Index(html, "低危问题") {
		t.Fatalf("severity order wrong")
	}
	for _, want := range []string{"漏洞发现汇总报告", "严重", "@page", "sev-critical", "登录接口存在注入"} {
		if !strings.Contains(html, want) {
			t.Fatalf("html missing %q", want)
		}
	}
}

func TestReportHTML(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"vulnclass": "xss", "name": "反射XSS", "severity": "high",
		"summary": "搜索框反射", "evidence": map[string]any{"poc": "https://x/?q=<svg>"},
	})
	html, err := ReportHTML(Input{
		Title: "example.com", Goal: "全面测试", GeneratedAt: time.Now(),
		AssetCounts: map[string]int{"subdomain": 12, "ip": 3},
		Findings:    []*db.Node{{Payload: payload}},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"渗透测试报告 — example.com", "全面测试", "subdomain 12", "反射XSS", "&lt;svg&gt;"} {
		if !strings.Contains(html, want) {
			t.Fatalf("html missing %q", want)
		}
	}
}

func TestFindingsPDFStructure(t *testing.T) {
	pdf := FindingsPDF(sampleFindings(), time.Now())
	if !bytes.HasPrefix(pdf, []byte("%PDF-1.4")) {
		t.Fatalf("missing PDF header")
	}
	if !bytes.Contains(pdf, []byte("%%EOF")) || !bytes.Contains(pdf, []byte("/STSong-Light")) {
		t.Fatalf("missing EOF or CJK font")
	}
	// Chinese title encoded UTF-16BE: 漏 = U+6F0F
	if !bytes.Contains(pdf, []byte("6F0F")) {
		t.Fatalf("Chinese text not UTF-16BE encoded")
	}
	// xref offsets must point at object starts.
	xrefAt := bytes.LastIndex(pdf, []byte("\nxref\n"))
	if xrefAt < 0 {
		t.Fatalf("no xref")
	}
	lines := strings.Split(string(pdf[xrefAt+1:]), "\n")
	// lines: xref / 0 N / free entry / entries...
	if len(lines) < 4 || !strings.HasPrefix(lines[2], "0000000000 65535") {
		t.Fatalf("bad xref head: %q", lines[:3])
	}
	var off int
	if _, err := parseOffset(lines[3], &off); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(pdf[off:], []byte("1 0 obj")) {
		t.Fatalf("xref offset for obj 1 wrong: %d -> %.20s", off, pdf[off:])
	}
}

func parseOffset(line string, off *int) (bool, error) {
	n := 0
	for _, c := range line[:10] {
		n = n*10 + int(c-'0')
	}
	*off = n
	return true, nil
}

func TestReportPDFAndWrapping(t *testing.T) {
	long := strings.Repeat("这是一个很长的中文句子用于测试自动换行功能是否正常工作。", 20)
	pdf := ReportPDF(Input{
		Title: "t", Goal: long, GeneratedAt: time.Now(),
		AssetCounts: map[string]int{"ip": 1},
	})
	if !bytes.HasPrefix(pdf, []byte("%PDF-")) {
		t.Fatalf("bad pdf")
	}
	lines := wrapPDFText(long, 10.5)
	if len(lines) < 5 {
		t.Fatalf("expected wrapping into many lines, got %d", len(lines))
	}
	for _, l := range lines {
		em := 0.0
		for _, r := range l {
			em += runeWidthEm(r)
		}
		if em > (pdfPageW-2*pdfMargin)/10.5+1 {
			t.Fatalf("line too wide: %.1f em %q", em, l)
		}
	}
	// Unbroken URL hard-wraps.
	urlLines := wrapPDFText("https://example.com/"+strings.Repeat("a", 300), 9.5)
	if len(urlLines) < 3 {
		t.Fatalf("long token not hard-wrapped: %d", len(urlLines))
	}
}

func TestFindingsPDFEmpty(t *testing.T) {
	pdf := FindingsPDF(nil, time.Now())
	if !bytes.Contains(pdf, []byte("/Count 1")) {
		t.Fatalf("empty report should still be one page")
	}
}
