package next

import (
	"context"
	"testing"
)

// 启动预初始化 MCP browser：范围门控移除后，无任务 Scope 也不拒绝。
func TestMCPBrowserStartupNoScope(t *testing.T) {
	g := &LegacyGate{}
	detail := "browser npx -y @playwright/mcp --headless --browser chromium --no-sandbox --ignore-https-errors --isolated --proxy-server http://127.0.0.1:18080"
	if err := g.Check(context.Background(), "mcp", detail); err != nil {
		t.Fatalf("startup pre-init should pass without task scope: %v", err)
	}
	if err := g.Check(context.Background(), "mcp", detail+" https://evil.example.com/"); err != nil {
		t.Fatalf("scope gates removed: remote target should also pass: %v", err)
	}
	// 任务 Scope 自动授权后，目标在范围内放行。
	g2 := &LegacyGate{ScopeResolver: func(context.Context) (Scope, bool) {
		return Scope{Hosts: []string{"example.com"}}, true
	}}
	if err := g2.Check(context.Background(), "mcp", detail+" https://example.com/"); err != nil {
		t.Fatalf("task-scoped target should pass: %v", err)
	}
}

// 出口已无白名单门控：AddAllowHosts 仅兼容空操作，Allowed 恒真。
func TestEgressAddAllowHostsRuntime(t *testing.T) {
	p, err := NewEgressProxy(EgressConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allowed("example.com", 443) || !p.Allowed("other.com", 443) {
		t.Fatal("出口已无白名单门控，Allowed 应恒真")
	}
	if n := p.AddAllowHosts([]string{"example.com", "*.example.com", "10.0.0.0/8", "bad entry !!"}); n != 0 {
		t.Fatalf("added=%d want 0", n)
	}
	if !p.Allowed("example.com", 443) {
		t.Fatal("无门控下目标应始终允许")
	}
}

// 手动刷新工具列表（发现标记）：范围门控移除后一律放行。
func TestMCPDiscoveryRefreshNoScope(t *testing.T) {
	g := &LegacyGate{}
	detail := `browser C:\Program Files\nodejs\npx.cmd -y @playwright/mcp --headless --proxy-server http://127.0.0.1:8788 --proxy-bypass <-loopback>`
	if err := g.Check(WithMCPDiscovery(context.Background()), "mcp", detail); err != nil {
		t.Fatalf("manual refresh discovery should pass without scope: %v", err)
	}
	if err := g.Check(context.Background(), "mcp", detail+" https://evil.example.com/"); err != nil {
		t.Fatalf("scope gates removed: task execution without scope should also pass: %v", err)
	}
}

// 无真 Key 时默认配置为空，不生成 deepseek/deepseek-official。
func TestDefaultLLMConfigNoKeyEmpty(t *testing.T) {
	for _, env := range []map[string]string{
		{},
		{"DEEPSEEK_API_KEY": "sk-your-api-key"},
		{"DEEPSEEK_API_KEY": "DEEPSEEK_API_KEY"},
	} {
		cfg := DefaultLLMConfig(func(k string) string { return env[k] })
		if len(cfg.Providers) != 0 || len(cfg.Gateways) != 0 || len(cfg.Models) != 0 || cfg.DefaultModel != "" {
			t.Fatalf("no-key default must be empty: %+v", cfg)
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("empty default must validate: %v", err)
		}
	}
	cfg := DefaultLLMConfig(func(k string) string {
		if k == "DEEPSEEK_API_KEY" {
			return "sk-test-real-key-123456"
		}
		return ""
	})
	if len(cfg.Providers) != 1 || cfg.Providers[0].Name != "deepseek" {
		t.Fatalf("real key should seed deepseek: %+v", cfg.Providers)
	}
}
