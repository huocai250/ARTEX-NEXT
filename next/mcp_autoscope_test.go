package next

import (
	"context"
	"testing"
)

// 启动预初始化 MCP browser：无任务 Scope 时，捕获代理参数（本地
// 基础设施）不应触发授权拒绝；命令里的远程目标仍须 Scope。
func TestMCPBrowserStartupNoScope(t *testing.T) {
	g := &LegacyGate{}
	detail := "browser npx -y @playwright/mcp --headless --browser chromium --no-sandbox --ignore-https-errors --isolated --proxy-server http://127.0.0.1:18080"
	if err := g.Check(context.Background(), "mcp", detail); err != nil {
		t.Fatalf("startup pre-init should pass without task scope: %v", err)
	}
	if err := g.Check(context.Background(), "mcp", detail+" https://evil.example.com/"); err == nil {
		t.Fatal("remote target in mcp command should be rejected without scope")
	}
	// 任务 Scope 自动授权后，目标在范围内放行。
	g2 := &LegacyGate{ScopeResolver: func(context.Context) (Scope, bool) {
		return Scope{Hosts: []string{"example.com"}}, true
	}}
	if err := g2.Check(context.Background(), "mcp", detail+" https://example.com/"); err != nil {
		t.Fatalf("task-scoped target should pass: %v", err)
	}
}

// 任务目标运行时加入 egress 白名单：设好目标直接能用，不重启。
func TestEgressAddAllowHostsRuntime(t *testing.T) {
	p, err := NewEgressProxy(EgressConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if p.Allowed("example.com", 443) {
		t.Fatal("empty allowlist must deny")
	}
	if n := p.AddAllowHosts([]string{"example.com", "*.example.com", "10.0.0.0/8", "bad entry !!"}); n != 3 {
		t.Fatalf("added=%d want 3", n)
	}
	if !p.Allowed("example.com", 443) || !p.Allowed("a.example.com", 443) || !p.Allowed("10.1.2.3", 80) {
		t.Fatal("task targets should be allowed after AddAllowHosts")
	}
	if p.Allowed("other.com", 443) {
		t.Fatal("non-task target must stay denied")
	}
	if n := p.AddAllowHosts([]string{"example.com"}); n != 0 {
		t.Fatalf("duplicate added=%d want 0", n)
	}
}
