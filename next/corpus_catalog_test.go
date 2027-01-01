package next

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestCorpusSyntheticLoadCapacityMeetsConfiguredTargets(t *testing.T) {
	if testing.Short() {
		t.Skip("capacity fixture")
	}
	c := NewCorpusCatalog()
	var knowledge strings.Builder
	for i := 0; i < KnowledgeCorpusTarget; i++ {
		fmt.Fprintf(&knowledge, `{"id":"capacity-k-%06d","title":"Capacity fixture %06d","category":"test","summary":"Synthetic import capacity fixture.","body":"This fixture exercises bounded JSONL ingestion without claiming production editorial coverage."}`+"\n", i, i)
	}
	report, err := c.ImportKnowledgeJSONL(context.Background(), strings.NewReader(knowledge.String()))
	if err != nil || report.Added != KnowledgeCorpusTarget || report.Total != KnowledgeCorpusTarget {
		t.Fatalf("knowledge capacity report=%+v err=%v", report, err)
	}
	var pocs strings.Builder
	for i := 0; i < PoCCorpusTarget; i++ {
		fmt.Fprintf(&pocs, `{"id":"capacity-p-%06d","title":"Capacity fixture %06d","component":"test","summary":"Synthetic PoC index fixture.","verification":"This data-only fixture has no executable payload."}`+"\n", i, i)
	}
	report, err = c.ImportPoCJSONL(context.Background(), strings.NewReader(pocs.String()))
	if err != nil || report.Added != PoCCorpusTarget || report.Total != PoCCorpusTarget {
		t.Fatalf("poc capacity report=%+v err=%v", report, err)
	}
	stats := c.Stats()
	if stats.KnowledgeCount != KnowledgeCorpusTarget || stats.PoCCount != PoCCorpusTarget || !stats.KnowledgeMet || !stats.PoCMet || !stats.GoalsMet {
		t.Fatalf("capacity stats=%+v", stats)
	}
	if result, err := c.SearchPoC(CorpusSearchOptions{Query: "capacity-p-029999"}); err != nil || result.Count != 1 {
		t.Fatalf("search at capacity=%+v err=%v", result, err)
	}
}

func corpusJSONLines(t *testing.T, values ...any) string {
	t.Helper()
	var b strings.Builder
	for _, value := range values {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(raw)
		b.WriteByte('\n')
	}
	return b.String()
}

func TestBuiltInCorpusReportsRealCountsAgainstTargets(t *testing.T) {
	seeds := builtinKnowledgeEntries()
	if len(seeds) < 8 {
		t.Fatalf("expected a useful vetted seed corpus, got %d", len(seeds))
	}
	// The shipped default catalog also includes the embedded public snapshot.
	// This assertion is specifically about the small editorial seed set.
	stats := mustSeedCorpusCatalog().Stats()
	if stats.KnowledgeCount != len(seeds) || stats.PoCCount != 0 {
		t.Fatalf("built-in counts = %+v, seeds=%d", stats, len(seeds))
	}
	if stats.KnowledgeTarget != 50000 || stats.PoCTarget != 30000 {
		t.Fatalf("targets altered: %+v", stats)
	}
	if stats.KnowledgeMet || stats.PoCMet || stats.GoalsMet {
		t.Fatalf("small demo corpus falsely claimed product target: %+v", stats)
	}
	if got, ok := DefaultCorpusCatalog().GetKnowledge("web-sqli-verification"); !ok || got.CWE != "CWE-89" || got.Body == "" || got.Source == "" {
		t.Fatalf("seed lookup failed: ok=%v entry=%+v", ok, got)
	}
}

func TestKnowledgeImportNormalizesDeduplicatesAndIsolatesReturnedSlices(t *testing.T) {
	c := NewCorpusCatalog()
	entry := KnowledgeEntry{
		ID: "  Custom.SQLi-Note  ", Title: "  SQL 注入复核清单  ", Category: " Vulnerability ", Component: " Web ", CWE: "cwe-89",
		Tags: []string{" SQLI ", "复核", "sqli"}, Summary: " 保留稳定基线与等价对照 ", Body: "记录响应差异与时序对照。",
		References: []string{"https://example.test/b", "https://example.test/a"}, Source: " analyst ",
	}
	equivalent := entry // normalization must make tag/reference ordering and surrounding whitespace insignificant.
	equivalent.Tags = []string{"复核", "SQLI"}
	equivalent.References = []string{"https://example.test/a", "https://example.test/b"}
	equivalent.Title = strings.TrimSpace(entry.Title)
	raw := corpusJSONLines(t, entry, equivalent)
	report, err := c.ImportKnowledgeJSONL(context.Background(), strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if report.Added != 1 || report.Duplicates != 1 || report.Total != 1 {
		t.Fatalf("unexpected import report: %+v", report)
	}
	got, ok := c.GetKnowledge("CUSTOM.SQLI-NOTE")
	if !ok || got.Component != "Web" || got.CWE != "CWE-89" || got.Category != "vulnerability" {
		t.Fatalf("entry not normalized: %+v", got)
	}
	if strings.Join(got.Tags, ",") != "sqli,复核" || strings.Join(got.References, ",") != "https://example.test/a,https://example.test/b" {
		t.Fatalf("lists not normalized: %+v", got)
	}
	got.Tags[0] = "mutated"
	got.References[0] = "https://mutated.invalid/"
	again, _ := c.GetKnowledge("custom.sqli-note")
	if again.Tags[0] == "mutated" || strings.Contains(again.References[0], "mutated") {
		t.Fatal("caller mutation leaked into catalog state")
	}
}

func TestKnowledgeImportConflictRollsBackWholeBatch(t *testing.T) {
	c := NewCorpusCatalog()
	base := KnowledgeEntry{ID: "atomic.base", Title: "Base", Category: "vulnerability", Summary: "Summary", Body: "Original body"}
	if _, err := c.ImportKnowledgeJSONL(context.Background(), strings.NewReader(corpusJSONLines(t, base))); err != nil {
		t.Fatal(err)
	}
	fresh := KnowledgeEntry{ID: "atomic.new", Title: "Fresh", Category: "vulnerability", Summary: "Summary", Body: "Body"}
	conflict := base
	conflict.Body = "Changed body"
	if _, err := c.ImportKnowledgeJSONL(context.Background(), strings.NewReader(corpusJSONLines(t, fresh, conflict))); err == nil || !strings.Contains(err.Error(), "different content") {
		t.Fatalf("expected conflict error, got %v", err)
	}
	if _, ok := c.GetKnowledge(fresh.ID); ok {
		t.Fatal("new record committed despite conflicting record in same batch")
	}
	if got, _ := c.GetKnowledge(base.ID); got.Body != "Original body" {
		t.Fatal("conflicting import overwrote existing record")
	}
	// Resending the exact body and a repeated identical ID are both idempotent.
	report, err := c.ImportKnowledgeJSONL(context.Background(), strings.NewReader(corpusJSONLines(t, fresh, fresh)))
	if err != nil || report.Added != 1 || report.Duplicates != 1 || report.Total != 2 {
		t.Fatalf("retry after rejected batch: report=%+v err=%v", report, err)
	}
}

func TestKnowledgeImportRejectsInvalidDataWithLineAndNoPartialWrites(t *testing.T) {
	valid := KnowledgeEntry{ID: "valid.one", Title: "Valid", Category: "vulnerability", Summary: "Summary", Body: "Body"}
	cases := []struct {
		name string
		line string
		want string
	}{
		{"malformed", `{"id":`, "unexpected EOF"},
		{"unknown field", `{"id":"bad.extra","title":"T","category":"vulnerability","summary":"S","body":"B","typo_field":true}`, "unknown field"},
		{"bad id", `{"id":"../escape","title":"T","category":"vulnerability","summary":"S","body":"B"}`, "id must match"},
		{"bad category", `{"id":"bad.cat","title":"T","category":"Vulnerability!","summary":"S","body":"B"}`, "category must match"},
		{"missing body", `{"id":"bad.empty","title":"T","category":"vulnerability","summary":"S"}`, "body is required"},
		{"too many tags", `{"id":"bad.tags","title":"T","category":"vulnerability","summary":"S","body":"B","tags":["1","2","3","4","5","6","7","8","9","10","11","12","13","14","15","16","17","18","19","20","21","22","23","24","25"]}`, "at most 24 tags"},
		{"unsafe reference", `{"id":"bad.ref","title":"T","category":"vulnerability","summary":"S","body":"B","references":["javascript:alert(1)"]}`, "references must be http"},
		{"credential reference", `{"id":"bad.refcred","title":"T","category":"vulnerability","summary":"S","body":"B","references":["https://user:pass@example.test/"]}`, "references must be http"},
		{"control character", `{"id":"bad.ctrl","title":"T","category":"vulnerability","summary":"S","body":"a\u0000b"}`, "control character"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := NewCorpusCatalog()
			// The valid record appears first and must not be committed if the second line fails.
			raw := corpusJSONLines(t, valid) + tc.line + "\n"
			_, err := c.ImportKnowledgeJSONL(context.Background(), strings.NewReader(raw))
			if err == nil || !strings.Contains(err.Error(), "line 2") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want line 2 containing %q", err, tc.want)
			}
			if c.Stats().KnowledgeCount != 0 {
				t.Fatal("partial batch was committed")
			}
		})
	}
}

func TestCorpusImportBoundsRecordAndHonorsCancellation(t *testing.T) {
	c := NewCorpusCatalog()
	oversized := strings.Repeat("x", maxCorpusRecordBytes+1)
	if _, err := c.ImportKnowledgeJSONL(context.Background(), strings.NewReader(oversized)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized knowledge line error = %v", err)
	}
	if _, err := c.ImportPoCJSONL(context.Background(), strings.NewReader(oversized)); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized poc line error = %v", err)
	}
	entry := KnowledgeEntry{ID: "cancel.entry", Title: "Cancel", Category: "vulnerability", Summary: "S", Body: "B"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := c.ImportKnowledgeJSONL(ctx, strings.NewReader(corpusJSONLines(t, entry))); err == nil || err != context.Canceled {
		t.Fatalf("canceled import error = %v", err)
	}
	if c.Stats().KnowledgeCount != 0 {
		t.Fatal("canceled import committed a record")
	}
}

func TestPoCImportSearchFiltersAndConflictAtomicity(t *testing.T) {
	c := NewCorpusCatalog()
	recipe := PoCEntry{
		ID: "Spring.Demo-Check", Title: "Spring 演示验证配方", CVE: "cve-2026-12345", Component: "spring", Product: "Spring Demo",
		AffectedVersions: "1.0 - 1.2", Tags: []string{"Java", " 验证 "}, Summary: "隔离环境中的可逆验证配方。",
		Verification: "由测试夹具提供带标记的响应；仅核对版本前提与可逆探针，不自动访问目标。", Prerequisites: []string{"使用获准测试实例", " "},
		References: []string{"https://example.test/advisory"}, Source: "local fixture",
	}
	raw := corpusJSONLines(t, recipe, recipe)
	report, err := c.ImportPoCJSONL(context.Background(), strings.NewReader(raw))
	if err != nil || report.Added != 1 || report.Duplicates != 1 || report.Total != 1 {
		t.Fatalf("poc import report=%+v err=%v", report, err)
	}
	got, ok := c.GetPoC("spring.demo-check")
	if !ok || got.CVE != "CVE-2026-12345" || len(got.Prerequisites) != 1 {
		t.Fatalf("poc not normalized: %+v", got)
	}
	got.Tags[0] = "mutated"
	got.Prerequisites[0] = "mutated"
	again, _ := c.GetPoC(recipe.ID)
	if again.Tags[0] == "mutated" || again.Prerequisites[0] == "mutated" {
		t.Fatal("poc caller mutation leaked into catalog")
	}
	result, err := c.SearchPoC(CorpusSearchOptions{Query: "cve-2026-12345 java", Component: "SPRING", Tag: "验证", CVE: "cve-2026-12345", Limit: 1})
	if err != nil || result.Total != 1 || result.Count != 1 || result.Items[0].ID != "spring.demo-check" {
		t.Fatalf("poc search=%+v err=%v", result, err)
	}
	result.Items[0].Tags[0] = "mutated"
	if again, _ := c.SearchPoC(CorpusSearchOptions{Query: "spring"}); again.Count != 1 || again.Items[0].Tags[0] == "mutated" {
		t.Fatal("poc search result aliases catalog state")
	}
	for _, opts := range []CorpusSearchOptions{{Component: "tomcat"}, {Tag: "missing"}, {Query: "java nonexistentterm"}} {
		if result, err := c.SearchPoC(opts); err != nil || result.Total != 0 || result.Count != 0 {
			t.Fatalf("unexpected poc match for %+v: %+v err=%v", opts, result, err)
		}
	}
	conflict := recipe
	conflict.Verification = "different recipe"
	fresh := recipe
	fresh.ID, fresh.CVE = "new.recipe", "CVE-2026-99999"
	if _, err := c.ImportPoCJSONL(context.Background(), strings.NewReader(corpusJSONLines(t, fresh, conflict))); err == nil || !strings.Contains(err.Error(), "different content") {
		t.Fatalf("expected poc conflict, got %v", err)
	}
	if _, ok := c.GetPoC(fresh.ID); ok || c.Stats().PoCCount != 1 {
		t.Fatal("poc conflict committed partial batch")
	}
	for _, tc := range []struct {
		entry PoCEntry
		want  string
	}{
		{PoCEntry{ID: "bad.cve", Title: "T", CVE: "not-a-cve", Component: "x", Summary: "S", Verification: "V"}, "cve must look"},
		{PoCEntry{ID: "bad.component", Title: "T", Component: "", Summary: "S", Verification: "V"}, "component is required"},
		{PoCEntry{ID: "bad.verification", Title: "T", Component: "x", Summary: "S"}, "verification is required"},
	} {
		if _, err := c.ImportPoCJSONL(context.Background(), strings.NewReader(corpusJSONLines(t, tc.entry))); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("invalid poc error=%v want %q", err, tc.want)
		}
	}
}

func TestKnowledgeSearchRanksExactIDAndChecksAllFilters(t *testing.T) {
	c := mustSeedCorpusCatalog()
	if _, err := c.ImportKnowledgeJSONL(context.Background(), strings.NewReader(`{"id":"extra.ssrf","title":"SSRF 自定义实验记录","category":"bypass","component":"edge-proxy","cwe":"CWE-918","tags":["edge","outbound"],"summary":"出站说明","body":"独立合作者回连和重定向验证"}`+"\n")); err != nil {
		t.Fatal(err)
	}
	result, err := c.SearchKnowledge(CorpusSearchOptions{Query: "web-sqli-verification", Limit: 2})
	if err != nil || result.Count != 1 || result.Items[0].ID != "web-sqli-verification" {
		t.Fatalf("exact id search=%+v err=%v", result, err)
	}
	result, err = c.SearchKnowledge(CorpusSearchOptions{Query: "回连 重定向", Category: "bypass", Component: "EDGE-PROXY", CWE: "cwe-918", Tag: "outbound"})
	if err != nil || result.Total != 1 || result.Items[0].ID != "extra.ssrf" {
		t.Fatalf("filtered search=%+v err=%v", result, err)
	}
	result.Items[0].Tags[0] = "mutated"
	again, _ := c.GetKnowledge("extra.ssrf")
	if again.Tags[0] == "mutated" {
		t.Fatal("knowledge search result aliases catalog")
	}
	if filtered, err := c.SearchKnowledge(CorpusSearchOptions{Query: "回连", Category: "vulnerability"}); err != nil || filtered.Total == 0 {
		t.Fatalf("built-in vulnerability corpus should match 回连: %+v err=%v", filtered, err)
	} else {
		for _, entry := range filtered.Items {
			if entry.ID == "extra.ssrf" || entry.Category != "vulnerability" {
				t.Fatalf("category filter leaked extra entry: %+v", entry)
			}
		}
	}
	for _, opts := range []CorpusSearchOptions{{Limit: 101}, {Query: strings.Repeat("长", 200)}, {Query: "\x00"}} {
		if _, err := c.SearchKnowledge(opts); err == nil {
			t.Fatalf("invalid search options accepted: %+v", opts)
		}
	}
}

func TestCorpusAPIRoutesValidationAndImport(t *testing.T) {
	c := NewCorpusCatalog()
	mux := http.NewServeMux()
	(&CorpusAPI{Catalog: c}).Register(mux)
	call := func(method, target string, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		return rec
	}
	if rec := call("GET", "/api/next/corpus/stats", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"knowledge_count":0`) || !strings.Contains(rec.Body.String(), `"goals_met":false`) {
		t.Fatalf("empty stats: %d %s", rec.Code, rec.Body.String())
	}
	entry := KnowledgeEntry{ID: "api.entry", Title: "API 导入", Category: "configuration", Tags: []string{"json"}, Summary: "S", Body: "B"}
	if rec := call("POST", "/api/next/corpus/knowledge/import", corpusJSONLines(t, entry)); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"added":1`) {
		t.Fatalf("import knowledge: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("GET", "/api/next/corpus/knowledge/api.entry", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "API 导入") {
		t.Fatalf("get knowledge: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("GET", "/api/next/corpus/knowledge?q="+url.QueryEscape("API 导入")+"&limit=1", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"total":1`) {
		t.Fatalf("search knowledge: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("GET", "/api/next/corpus/knowledge/missing", ""); rec.Code != 404 {
		t.Fatalf("missing knowledge status=%d", rec.Code)
	}
	if rec := call("GET", "/api/next/corpus/knowledge?limit=101", ""); rec.Code != 400 {
		t.Fatalf("bad limit status=%d", rec.Code)
	}
	if rec := call("POST", "/api/next/corpus/knowledge/import", "{not-json}\n"); rec.Code != 400 || !strings.Contains(rec.Body.String(), "line 1") {
		t.Fatalf("bad import: %d %s", rec.Code, rec.Body.String())
	}
	recipe := PoCEntry{ID: "api.recipe", Title: "API Recipe", CVE: "CVE-2026-11111", Component: "fixture", Summary: "S", Verification: "V"}
	if rec := call("POST", "/api/next/corpus/poc/import", corpusJSONLines(t, recipe)); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"added":1`) {
		t.Fatalf("import poc: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("GET", "/api/next/corpus/poc?cve=cve-2026-11111", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"total":1`) {
		t.Fatalf("search poc: %d %s", rec.Code, rec.Body.String())
	}
	if rec := call("GET", "/api/next/corpus/poc/missing", ""); rec.Code != 404 {
		t.Fatalf("missing poc status=%d", rec.Code)
	}
	if rec := call("GET", "/api/next/corpus/knowledge?limit=abc", ""); rec.Code != 400 {
		t.Fatalf("nonnumeric limit status=%d", rec.Code)
	}
}
