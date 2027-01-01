package next

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPersistentCorpusSurvivesReopenAndFailedWriteRollsBackMemory(t *testing.T) {
	path := filepath.Join(t.TempDir(), "nested", "next-corpus.json")
	c, err := OpenPersistentCorpusCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Stats(); got.KnowledgeCount != len(builtinKnowledgeEntries()) || got.PoCCount != 0 {
		t.Fatalf("fresh persistent stats=%+v", got)
	}
	knowledge := `{"id":"persisted.ssrf","title":"持久化 SSRF 核对卡","category":"verification","component":"web","cwe":"CWE-918","summary":"重启后仍可查询。","body":"正文不随进程退出丢失。","source":"operator import"}`
	report, err := c.ImportKnowledgeJSONL(context.Background(), strings.NewReader(knowledge+"\n"))
	if err != nil || report.Added != 1 || report.Total != len(builtinKnowledgeEntries())+1 {
		t.Fatalf("knowledge import=%+v err=%v", report, err)
	}
	poc := `{"id":"persisted.poc","title":"持久化 PoC 配方","cve":"CVE-2026-42424","component":"demo","product":"Demo","summary":"仅作为检索数据。","verification":"在隔离环境确认标记，不执行本条文本。","source":"operator import"}`
	report, err = c.ImportPoCJSONL(context.Background(), strings.NewReader(poc+"\n"))
	if err != nil || report.Added != 1 || report.Total != 1 {
		t.Fatalf("poc import=%+v err=%v", report, err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"persisted.ssrf"`) || strings.Contains(string(raw), `"web-sqli-verification"`) {
		t.Fatalf("snapshot should contain user entries and exclude built-in cards: %s", raw[:min(len(raw), 120)])
	}
	reopened, err := OpenPersistentCorpusCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := reopened.Stats(); got.KnowledgeCount != len(builtinKnowledgeEntries())+1 || got.PoCCount != 1 || got.GoalsMet {
		t.Fatalf("reopened stats=%+v", got)
	}
	entry, ok := reopened.GetKnowledge("persisted.ssrf")
	if !ok || entry.Body != "正文不随进程退出丢失。" || entry.CWE != "CWE-918" {
		t.Fatalf("reopened knowledge=%+v ok=%v", entry, ok)
	}
	if recipe, ok := reopened.GetPoC("persisted.poc"); !ok || recipe.Product != "Demo" || len(recipe.Verification) == 0 {
		t.Fatalf("reopened poc=%+v ok=%v", recipe, ok)
	}
	report, err = reopened.ImportKnowledgeJSONL(context.Background(), strings.NewReader(knowledge+"\n"))
	if err != nil || report.Added != 0 || report.Duplicates != 1 || report.Total != len(builtinKnowledgeEntries())+1 {
		t.Fatalf("idempotent persisted import=%+v err=%v", report, err)
	}

	blocker := filepath.Join(t.TempDir(), "regular-file")
	if err := os.WriteFile(blocker, []byte("not a directory"), 0o600); err != nil {
		t.Fatal(err)
	}
	reopened.storePath = filepath.Join(blocker, "corpus.json")
	before := reopened.Stats()
	failedKnowledge := `{"id":"must.not.commit","title":"不能提交的知识卡","category":"verification","summary":"写入失败必须回滚。","body":"不能只更新内存。"}`
	if report, err := reopened.ImportKnowledgeJSONL(context.Background(), strings.NewReader(failedKnowledge+"\n")); err == nil || report != (CorpusImportReport{}) {
		t.Fatalf("failed persistence should roll back knowledge: report=%+v err=%v", report, err)
	}
	failedPoC := `{"id":"must.not.commit.poc","title":"不能提交的配方","component":"demo","summary":"写入失败必须回滚。","verification":"内存与磁盘均不得保留。"}`
	if report, err := reopened.ImportPoCJSONL(context.Background(), strings.NewReader(failedPoC+"\n")); err == nil || report != (CorpusImportReport{}) {
		t.Fatalf("failed persistence should roll back poc: report=%+v err=%v", report, err)
	}
	if after := reopened.Stats(); after != before {
		t.Fatalf("failed persistence changed stats: before=%+v after=%+v", before, after)
	}
	if _, ok := reopened.GetKnowledge("must.not.commit"); ok {
		t.Fatal("failed knowledge import leaked into memory")
	}
	if _, ok := reopened.GetPoC("must.not.commit.poc"); ok {
		t.Fatal("failed poc import leaked into memory")
	}
	again, err := OpenPersistentCorpusCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := again.GetKnowledge("must.not.commit"); ok {
		t.Fatal("failed knowledge import reached disk")
	}
	if _, ok := again.GetPoC("must.not.commit.poc"); ok {
		t.Fatal("failed poc import reached disk")
	}
}

func TestPersistentCorpusRejectsUnsupportedOrCorruptSnapshots(t *testing.T) {
	for name, raw := range map[string]string{
		"unsupported version": `{"version":2,"knowledge":[],"poc":[]}`,
		"truncated":           `{"version":1,"knowledge":[`,
		"trailing":            `{"version":1,"knowledge":[],"poc":[]} {}`,
		"unknown field":       `{"version":1,"knowledge":[],"poc":[],"overwrite":true}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "corpus.json")
			if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := OpenPersistentCorpusCatalog(path); err == nil {
				t.Fatalf("snapshot should be rejected: %s", raw)
			}
			if after, err := os.ReadFile(path); err != nil || string(after) != raw {
				t.Fatalf("rejected snapshot was modified: %q err=%v", after, err)
			}
		})
	}
}
