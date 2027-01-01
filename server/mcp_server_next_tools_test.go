package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/next"
)

func TestMCPNextToolsExposeReadOnlyCapabilitiesAndPersistentCorpus(t *testing.T) {
	s := &Server{}
	catalog, err := next.OpenPersistentCorpusCatalog(filepath.Join(t.TempDir(), "next-corpus.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := catalog.ImportPoCJSONL(context.Background(), strings.NewReader(`{"id":"mcp.demo.poc","title":"MCP 语料检索配方","cve":"CVE-2026-42424","component":"demo","summary":"由外部 MCP 只读取回的验证文本。","verification":"仅核对条件，不执行本条说明。"}`+"\n")); err != nil {
		t.Fatal(err)
	}
	s.nextSys = &nextSystem{corpus: catalog}
	tools := s.mcpTools()
	if len(tools) != 21 {
		t.Fatalf("MCP allowlist should expose 21 tools, got %d", len(tools))
	}
	byName := map[string]mcpTool{}
	for _, tool := range tools {
		if _, duplicate := byName[tool.Name]; duplicate {
			t.Fatalf("duplicate MCP tool name: %s", tool.Name)
		}
		byName[tool.Name] = tool
	}
	for _, name := range []string{"list_security_skills", "get_security_skill", "recommend_security_skills", "list_next_tools", "get_next_tool", "get_corpus_stats", "search_knowledge_cards", "get_knowledge_card", "search_poc_recipes", "get_poc_recipe"} {
		if tool, ok := byName[name]; !ok || tool.Scope != db.APIScopeRead {
			t.Fatalf("missing Next MCP tool %s", name)
		}
	}
	call := func(name string, args any, want string) {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		res, err := byName[name].Run(context.Background(), &db.APIToken{ID: 1}, raw)
		if err != nil || res.IsError {
			t.Fatalf("%s failed: err=%v result=%s", name, err, res.Flatten())
		}
		if !strings.Contains(res.Flatten(), want) {
			t.Fatalf("%s result missing %q: %s", name, want, res.Flatten())
		}
	}
	call("list_security_skills", map[string]any{"stage": "post-exploitation"}, "remote_control")
	call("get_security_skill", map[string]any{"id": "sql_injection"}, "反向条件排除缓存")
	call("recommend_security_skills", map[string]any{"stage": "post-exploitation", "query": "webshell", "limit": 3}, "webshell_mgmt")
	call("list_next_tools", map[string]any{}, "security_skill")
	call("get_next_tool", map[string]any{"name": "security_skill"}, "recommend")
	call("get_corpus_stats", map[string]any{}, `"poc_count":1`)
	call("search_knowledge_cards", map[string]any{"query": "SQL 注入", "category": "vulnerability", "component": "web", "tag": "sqli", "cwe": "CWE-89", "limit": 3}, "web-sqli-verification")
	call("get_knowledge_card", map[string]any{"id": "web-sqli-verification"}, "反向条件")
	call("search_poc_recipes", map[string]any{"query": "验证", "component": "demo", "tag": "none", "limit": 3}, `"count":0`)
	call("search_poc_recipes", map[string]any{"query": "验证", "component": "demo", "cwe": "CWE-79", "cve": "CVE-2026-42424", "limit": 3}, "mcp.demo.poc")
	call("get_poc_recipe", map[string]any{"id": "mcp.demo.poc"}, "不执行本条说明")
	// Unknown ids and invalid routing parameters are tool errors, never panics or scans.
	for _, tc := range []struct {
		name string
		args string
	}{
		{"get_security_skill", `{"id":"missing"}`},
		{"get_security_skill", `{"id":`},
		{"recommend_security_skills", `{"stage":"bogus","query":"sql"}`},
		{"recommend_security_skills", `{"query":"sql","limit":11}`},
		{"recommend_security_skills", `{}`},
		{"list_security_skills", `{"stage":"bogus"}`},
		{"get_next_tool", `{"name":"missing"}`},
		{"get_next_tool", `{"name":`},
		{"get_knowledge_card", `{}`},
		{"get_knowledge_card", `{"id":"missing"}`},
		{"get_poc_recipe", `{"id":"missing"}`},
		{"get_poc_recipe", `{"id":`},
		{"search_knowledge_cards", `{"limit":0}`},
		{"search_knowledge_cards", `{"limit":51}`},
		{"search_poc_recipes", `{"limit":0}`},
	} {
		res, err := byName[tc.name].Run(context.Background(), nil, json.RawMessage(tc.args))
		if err != nil || !res.IsError {
			t.Fatalf("%s(%s): want tool error, err=%v result=%+v", tc.name, tc.args, err, res)
		}
	}
}
