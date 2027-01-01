package next

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

func corpusToolFixture(t *testing.T) *CorpusCatalog {
	t.Helper()
	c := NewCorpusCatalog()
	knowledge, digest, err := normalizeKnowledge(KnowledgeEntry{
		ID: "tool-fixture-knowledge", Title: "WordPress 插件输入处理样例", Category: "vulnerability",
		Component: "wordpress", CWE: "CWE-79", Tags: []string{"xss", "wordpress"},
		Summary: "needle 摘要用于验证自定义语料检索", Body: "needle " + strings.Repeat("证", 2000),
		References: []string{"https://example.invalid/a", "https://example.invalid/b", "https://example.invalid/c", "https://example.invalid/d"}, Source: "fixture",
	})
	if err != nil {
		t.Fatal(err)
	}
	c.knowledge[knowledge.ID] = knowledgeRecord{entry: knowledge, digest: digest}
	poc, digest, err := normalizePoC(PoCEntry{
		ID: "tool-fixture-poc", Title: "样例组件复现说明", CVE: "CVE-2099-1001", Component: "sample-cms",
		Product: "Sample CMS", AffectedVersions: "<= 1.0", Tags: []string{"rce", "sample"},
		Summary: "needle 公开索引样例", Verification: "needle " + strings.Repeat("验", 2000),
		Prerequisites: []string{strings.Repeat("前", 300), strings.Repeat("条", 300)}, Source: "fixture",
	})
	if err != nil {
		t.Fatal(err)
	}
	c.pocs[poc.ID] = pocRecord{entry: poc, digest: digest}
	return c
}

func runCorpusTool(t *testing.T, adapter ToolAdapter, args map[string]any) map[string]any {
	t.Helper()
	value, _, err := adapter(context.Background(), args)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestCorpusSearchToolReadsInjectedCatalogAndBoundsExcerpts(t *testing.T) {
	sys := NewToolSystem(nil)
	sys.SetCorpusCatalog(corpusToolFixture(t))
	adapter := sys.corpusSearchAdapter()

	got := runCorpusTool(t, adapter, map[string]any{"kind": "knowledge", "query": "needle"})
	if got["ok"] != true || got["kind"] != "knowledge" || got["read_only"] != true {
		t.Fatalf("unexpected envelope: %#v", got)
	}
	if total, count := int(got["total"].(float64)), int(got["count"].(float64)); total != 1 || count != 1 {
		t.Fatalf("injected knowledge result should be uniquely found, total=%d count=%d", total, count)
	}
	notice, _ := got["notice"].(string)
	if !strings.Contains(notice, "未经审计") || !strings.Contains(notice, "不会执行") {
		t.Fatalf("missing untrusted/reference notice: %q", notice)
	}
	item := got["items"].([]any)[0].(map[string]any)
	body, _ := item["body_excerpt"].(string)
	if n := utf8.RuneCountInString(body); n > corpusToolTextRunes {
		t.Fatalf("body excerpt too large: %d runes", n)
	}
	if item["text_truncated"] != true || len(item["references"].([]any)) != 3 {
		t.Fatalf("expected bounded references and truncation marker: %#v", item)
	}

	poc := runCorpusTool(t, adapter, map[string]any{"kind": "poc", "cve": "cve-2099-1001", "component": "SAMPLE-CMS"})
	if total := int(poc["total"].(float64)); total != 1 {
		t.Fatalf("injected PoC result should be uniquely found by CVE/component, total=%d", total)
	}
	pocItem := poc["items"].([]any)[0].(map[string]any)
	verification, _ := pocItem["verification"].(string)
	if n := utf8.RuneCountInString(verification); n > corpusToolFieldRunes {
		t.Fatalf("verification excerpt too large: %d runes", n)
	}
	prereqs := pocItem["prerequisites"].([]any)
	if pocItem["text_truncated"] != true || len(prereqs) != 2 {
		t.Fatalf("expected PoC excerpt metadata: %#v", pocItem)
	}
	for _, raw := range prereqs {
		if n := utf8.RuneCountInString(raw.(string)); n > 240 {
			t.Fatalf("prerequisite excerpt too large: %d runes", n)
		}
	}
}

func TestCorpusSearchToolValidatesInputAndCancellation(t *testing.T) {
	sys := NewToolSystem(nil)
	sys.SetCorpusCatalog(corpusToolFixture(t))
	adapter := sys.corpusSearchAdapter()
	bad := []map[string]any{
		{"query": "needle"},
		{"kind": "other", "query": "needle"},
		{"kind": "knowledge"},
		{"kind": "knowledge", "query": "needle", "limit": 0},
		{"kind": "knowledge", "query": "needle", "limit": 11},
		{"kind": "knowledge", "cve": "CVE-2099-1001"},
		{"kind": "poc", "query": "needle", "cwe": "CWE-79"},
		{"kind": "poc", "query": "needle", "category": "vulnerability"},
	}
	for _, args := range bad {
		if _, _, err := adapter(context.Background(), args); !errors.Is(err, ErrParamInvalid) {
			t.Errorf("adapter(%#v) error = %v, want ErrParamInvalid", args, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, err := adapter(ctx, map[string]any{"kind": "knowledge", "query": "needle"}); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled context error = %v", err)
	}
}

func TestCorpusSearchToolDefaultCatalogIncludesBundledIndexes(t *testing.T) {
	if testing.Short() {
		t.Skip("searches the bundled public corpus")
	}
	sys := NewToolSystem(nil)
	adapter := sys.corpusSearchAdapter()
	knowledge := runCorpusTool(t, adapter, map[string]any{"kind": "knowledge", "query": "sql injection", "limit": 1})
	if int(knowledge["total"].(float64)) < 1 || knowledge["count"].(float64) != 1 {
		t.Fatalf("bundled public knowledge index search returned no bounded result: %#v", knowledge)
	}
	poc := runCorpusTool(t, adapter, map[string]any{"kind": "poc", "cve": "CVE-2021-44228", "limit": 1})
	if int(poc["total"].(float64)) < 1 || poc["count"].(float64) != 1 {
		t.Fatalf("bundled public PoC index search returned no bounded result: %#v", poc)
	}
}
