package next

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 回归：模型接入镜像配置（anthropic 格式）下，思考型模型输出
// 前言+代码围栏时攻击面不得规则降级（曾因只剥首尾围栏整体失败）。
func TestMirrorAnthropicPreambleJSON(t *testing.T) {
	var gotPath, gotKey, gotModel string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotKey = r.Header.Get("x-api-key")
		body, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		gotModel, _ = m["model"].(string)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, "{\"content\":[{\"type\":\"thinking\",\"thinking\":\"x\"},{\"type\":\"text\",\"text\":\"以下是分析结果：\\n```json\\n[{\\\"asset_id\\\":\\\"legacy-asset-45\\\",\\\"category\\\":\\\"exposure\\\",\\\"title\\\":\\\"t\\\",\\\"severity\\\":\\\"info\\\",\\\"confidence\\\":\\\"insufficient\\\",\\\"evidence_ref\\\":\\\"legacy-asset-45\\\",\\\"rationale\\\":\\\"r\\\"}]\\n```\\n以上。\"}],\"usage\":{\"input_tokens\":10,\"output_tokens\":20}}")
	}))
	defer srv.Close()
	ProfileKeyResolver = func(ctx context.Context, id string) (string, error) { return "sk-testkey", nil }
	defer func() { ProfileKeyResolver = nil }()

	cfg := LLMConfig{
		Providers:    []ProviderEntry{{Name: "deepseek-llm", Kind: "anthropic", BaseURL: srv.URL + "/anthropic", APIKeyEnv: "profile:1", TimeoutSec: 120, MaxRetries: 2, MaxConcurrent: 4, Gateway: "deepseek-llm", Enabled: true, SourceType: "profile", Protocol: "anthropic"}},
		Gateways:     []GatewayEntry{{Name: "deepseek-llm", Kind: "profile", BaseURL: srv.URL + "/anthropic", Enabled: true}},
		Models:       []ModelEntry{{ID: "deepseek-llm", Provider: "deepseek-llm", UpstreamModel: "deepseek-v4.1-flash-1214", Gateway: "deepseek-llm", ContextTokens: 256000, MaxOutputTokens: 8192, Capabilities: []string{"chat", "reasoning", "tool-use", "json"}, Priority: 100, Enabled: true}},
		DefaultModel: "deepseek-llm",
		Assignments: []AssignmentEntry{
			{AgentKind: string(AgentAttackSurface), ModelID: "deepseek-llm"},
			{AgentKind: string(AgentAdvisor), ModelID: "deepseek-llm"},
		},
	}
	stack, err := BuildLLMStack(cfg, NewUsageTracker(), nil, nil)
	if err != nil {
		t.Fatalf("build stack: %v", err)
	}
	surface := &AttackSurface{LLM: stack.AgentClient(AgentAttackSurface)}
	res, err := surface.Analyze(context.Background(), &Task{ID: "task-1", Title: "t"}, []Asset{{ID: "legacy-asset-45", Kind: "subdomain", Target: "www.example.cn", Evidence: "legacy-asset:legacy-asset-45"}})
	if err != nil {
		t.Fatalf("analyze: %v", err)
	}
	if res.Degraded {
		t.Fatalf("不应降级: reason=%s path=%s model=%s keylen=%d", res.DegradedReason, gotPath, gotModel, len(gotKey))
	}
}

func TestExtractJSONText(t *testing.T) {
	cases := map[string]string{
		`[{"a":"} ] \""}]`:                `[{"a":"} ] \""}]`,
		"前言\n```json\n{\"a\":1}\n```\n结语": `{"a":1}`,
		"no json": "no json",
	}
	for in, want := range cases {
		if got := extractJSONText(in); got != want {
			t.Errorf("extractJSONText(%q)=%q want %q", in, got, want)
		}
	}
}
