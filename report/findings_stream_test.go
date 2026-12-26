package report

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

// Streaming writers must produce byte-identical output to the in-memory
// renderers when fed findings in export order (severity desc, time desc).
func TestStreamingFindingsExportMatchesInMemory(t *testing.T) {
	now := time.Date(2026, 12, 26, 22, 0, 0, 0, time.Local)
	fs := []*db.DBFinding{
		{ID: 2, Severity: "critical", Name: "SQL注入", VulnClass: "注入", Status: "confirmed",
			Summary: "s2", Evidence: "GET /x", Report: "r2", Remark: "备注2",
			CreatedAt: now.Add(-time.Hour), TaskDescription: "任务A"},
		{ID: 1, Severity: "low", Name: "信息泄露", Status: "pending",
			CreatedAt: now, TaskDescription: "任务B"},
		{ID: 3, Severity: "unassessed", Name: "待评估项", CreatedAt: now.Add(-2 * time.Hour)},
	}

	// Markdown: spool body first (as the server does), then header + body.
	var body bytes.Buffer
	counts := map[string]int{}
	for i, f := range fs {
		counts[f.Severity]++
		if i == 0 {
			body.WriteString(FindingsMarkdownDetailHeading)
		}
		if err := WriteFindingMarkdown(&body, i+1, f); err != nil {
			t.Fatal(err)
		}
	}
	var md bytes.Buffer
	if err := WriteFindingsMarkdownHeader(&md, len(fs), counts, now); err != nil {
		t.Fatal(err)
	}
	md.Write(body.Bytes())
	if got, want := md.String(), FindingsMarkdown(fs, now); got != want {
		t.Fatalf("streaming markdown differs:\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}

	// Empty set: header + empty note.
	var empty bytes.Buffer
	if err := WriteFindingsMarkdownHeader(&empty, 0, map[string]int{}, now); err != nil {
		t.Fatal(err)
	}
	empty.WriteString(FindingsMarkdownEmptyNote)
	if got, want := empty.String(), FindingsMarkdown(nil, now); got != want {
		t.Fatalf("empty streaming markdown differs:\n%s\n--- want ---\n%s", got, want)
	}

	// CSV.
	var csvBuf bytes.Buffer
	cw, err := NewFindingsCSVWriter(&csvBuf)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if err := cw.Write(f); err != nil {
			t.Fatal(err)
		}
	}
	if err := cw.Flush(); err != nil {
		t.Fatal(err)
	}
	if got, want := csvBuf.Bytes(), FindingsCSV(fs); !bytes.Equal(got, want) {
		t.Fatalf("streaming CSV differs:\n%q\n--- want ---\n%q", got, want)
	}
	if !strings.HasPrefix(csvBuf.String(), "\xEF\xBB\xBF") {
		t.Fatal("CSV missing UTF-8 BOM")
	}
}
