package next

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEmbeddedPublicCorpusMeetsTargetsAndRemainsReadOnly(t *testing.T) {
	if err := MergeEmbeddedPublicCorpus(nil); err == nil {
		t.Fatal("nil catalog must be rejected")
	}
	path := filepath.Join(t.TempDir(), "next-corpus.json")
	c, err := OpenPersistentCorpusCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	builtinCount := len(builtinKnowledgeEntries())
	started := time.Now()
	if err := MergeEmbeddedPublicCorpus(c); err != nil {
		t.Fatal(err)
	}
	t.Logf("embedded public corpus loaded in %s", time.Since(started))
	stats := c.Stats()
	if stats.KnowledgeCount != builtinCount+60000 || stats.PoCCount < 30000 {
		t.Fatalf("embedded corpus counts are not the shipped public snapshot: %+v", stats)
	}
	if !stats.KnowledgeMet || !stats.PoCMet || !stats.GoalsMet {
		t.Fatalf("embedded public corpus does not meet configured targets: %+v", stats)
	}

	var publicKnowledgeID, publicPoCID string
	c.mu.RLock()
	for id := range c.knowledge {
		if strings.HasPrefix(id, "nvd-cve-") {
			publicKnowledgeID = id
		}
	}
	for id := range c.pocs {
		if strings.HasPrefix(id, "pocgh-") {
			publicPoCID = id
		}
	}
	readonlyKnowledge, readonlyPoC := len(c.readonlyKnowledge), len(c.readonlyPoC)
	c.mu.RUnlock()
	if publicKnowledgeID == "" || publicPoCID == "" || readonlyKnowledge != stats.KnowledgeCount || readonlyPoC != stats.PoCCount {
		t.Fatalf("public seed must be read-only: knowledgeID=%q pocID=%q readonly=%d/%d stats=%+v", publicKnowledgeID, publicPoCID, readonlyKnowledge, readonlyPoC, stats)
	}
	knowledge, ok := c.GetKnowledge(publicKnowledgeID)
	if !ok || knowledge.Summary == "" || knowledge.Body == "" || !strings.Contains(knowledge.Source, "NIST NVD") {
		t.Fatalf("public NVD record lost provenance: %+v ok=%v", knowledge, ok)
	}
	poc, ok := c.GetPoC(publicPoCID)
	if !ok || poc.Verification == "" || !strings.Contains(poc.Summary, "未经 ARTEX 审计或执行") || !strings.Contains(poc.Verification, "安全核验流程") {
		t.Fatalf("public PoC index must remain clearly metadata-only: %+v ok=%v", poc, ok)
	}

	userKnowledge := `{"id":"user-public-corpus-persistence","title":"用户导入保留","category":"verification","summary":"只持久化用户条目。","body":"内嵌语料不可写回用户快照。"}`
	if report, err := c.ImportKnowledgeJSONL(context.Background(), strings.NewReader(userKnowledge+"\n")); err != nil || report.Added != 1 {
		t.Fatalf("user knowledge import: report=%+v err=%v", report, err)
	}
	userPoC := `{"id":"user-public-corpus-poc","title":"用户配方保留","component":"demo","summary":"只持久化用户条目。","verification":"用户导入的验证文本。"}`
	if report, err := c.ImportPoCJSONL(context.Background(), strings.NewReader(userPoC+"\n")); err != nil || report.Added != 1 {
		t.Fatalf("user PoC import: report=%+v err=%v", report, err)
	}
	afterImport := c.Stats()
	if afterImport.KnowledgeCount != stats.KnowledgeCount+1 || afterImport.PoCCount != stats.PoCCount+1 {
		t.Fatalf("user imports changed unexpected counts: before=%+v after=%+v", stats, afterImport)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	persisted := string(raw)
	if !strings.Contains(persisted, `"user-public-corpus-persistence"`) || !strings.Contains(persisted, `"user-public-corpus-poc"`) {
		t.Fatalf("user entries missing from writable snapshot: %s", persisted[:min(len(persisted), 200)])
	}
	if strings.Contains(persisted, `"nvd-cve-`) || strings.Contains(persisted, `"pocgh-`) || strings.Contains(persisted, `"web-sqli-verification"`) {
		t.Fatalf("read-only or built-in entries leaked into writable snapshot: %s", persisted[:min(len(persisted), 300)])
	}

	c = nil
	runtime.GC()
	reopened, err := OpenPersistentCorpusCatalog(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := MergeEmbeddedPublicCorpus(reopened); err != nil {
		t.Fatal(err)
	}
	if got := reopened.Stats(); got != afterImport {
		t.Fatalf("reopen and second seed changed counts: got=%+v want=%+v", got, afterImport)
	}
	if err := MergeEmbeddedPublicCorpus(reopened); err != nil {
		t.Fatal(err)
	}
	if got := reopened.Stats(); got != afterImport {
		t.Fatalf("idempotent seed changed counts: got=%+v want=%+v", got, afterImport)
	}
	if _, ok := reopened.GetKnowledge("user-public-corpus-persistence"); !ok {
		t.Fatal("user knowledge was not restored with embedded seed")
	}
	if _, ok := reopened.GetPoC("user-public-corpus-poc"); !ok {
		t.Fatal("user PoC was not restored with embedded seed")
	}
	if _, ok := reopened.GetKnowledge(publicKnowledgeID); !ok {
		t.Fatal("embedded knowledge missing after reopen")
	}
	if _, ok := reopened.GetPoC(publicPoCID); !ok {
		t.Fatal("embedded PoC missing after reopen")
	}
}
