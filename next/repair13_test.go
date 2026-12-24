// 第十三轮修复专项测试：S1 危险环境变量/git/ssh/nmap/
// 未知命令取消免审批、M2 egress 实际端口、M3 http-form
// 默认路径/WinRM https 优先、M4 永久错误不重试/azure
// 稀疏 index/图片空消息、M5 档案凭据深检、L1 OpenAPI
// tasks/工具输出上限真可配。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
)

// S1：危险环境变量赋值（前缀/export/env/sudo/脚本内容）
// 按未知代码执行，无审批拒、批准后放行；安全形态放行。
func TestRepair13S1DangerousEnv(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "run.sh", "#!/bin/sh\nexport LD_PRELOAD=/tmp/x.so\nls\n")
	repair7Write(t, dir, "ok.sh", "#!/bin/sh\necho hi\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"LD_PRELOAD=/tmp/x.so ls",
		"DYLD_INSERT_LIBRARIES=/tmp/x.dylib ls",
		"PATH=/tmp/evil:/usr/bin ls",
		"export PATH=/tmp/evil:$PATH; ls",
		"export LD_LIBRARY_PATH=/tmp ls",
		"BASH_ENV=/tmp/x.sh bash -c ls",
		"ENV=/tmp/x.sh sh",
		"NODE_OPTIONS=--require=/tmp/x.js node app.js",
		"PYTHONSTARTUP=/tmp/x.py python3",
		"RUBYOPT=-r/tmp/x.rb ruby app.rb",
		"PERL5OPT=-Mevil perl app.pl",
		"JAVA_TOOL_OPTIONS=-javaagent:/tmp/x.jar java -jar app.jar",
		"GIT_SSH_COMMAND=evil git clone https://api.example.com/repo",
		"GIT_SSH=/tmp/evil git fetch https://api.example.com/repo",
		"LESSOPEN=|evil less file.txt",
		"PAGER=evil git log",
		"GIT_PAGER=evil git log",
		"MANPAGER=evil man ls",
		"env LD_PRELOAD=/tmp/x.so ls",
		"env FOO=1 PATH=/tmp/evil ls",
		"sudo LD_PRELOAD=/tmp/x.so ls",
		"declare -x LD_PRELOAD=/tmp/x.so; ls",
		"bash run.sh",
		"bash -c 'export LD_PRELOAD=/tmp/x.so; ls'",
		"eval \"export PATH=/tmp/evil\"",
		"env -S LD_PRELOAD=/tmp/x.so ls",
	} {
		if err := g.Check(wd, "bash", cmd); err == nil {
			t.Fatalf("S1 危险环境变量无审批应拒绝: %s", cmd)
		}
	}
	for _, cmd := range []string{
		"FOO=bar ls",
		"export FOO=bar; ls",
		"env -u LD_PRELOAD ls",
		"env --unset=PATH ls",
		"echo LD_PRELOAD=/tmp/x.so",
		"grep -r PAGER= docs",
		"bash ok.sh",
		"ls -la",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("S1 安全形态应放行: %s -> %v", cmd, err)
		}
	}
	// 批准后放行（绑定 HIGH 一次性消费）。
	repair11Approve(t, wd, g, "LD_PRELOAD=/tmp/x.so ls", "HIGH")
	if err := g.Check(wd, "bash", "LD_PRELOAD=/tmp/x.so ls"); err != nil {
		t.Fatalf("S1 批准后应放行: %v", err)
	}
	if err := g.Check(wd, "bash", "LD_PRELOAD=/tmp/x.so ls"); err == nil {
		t.Fatal("S1 批准一次性消费后应再拒绝")
	}
	// Contained 放行。
	gc := repair7Gate()
	gc.Contained = func() bool { return true }
	if err := gc.Check(wd, "bash", "export PATH=/tmp/evil; ls"); err != nil {
		t.Fatalf("S1 Contained 应放行: %v", err)
	}
}

// S1：git -c 危险键 / ssh ProxyCommand / nmap 本地脚本。
func TestRepair13S1GitSSHNmap(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "evil.nse",
		"local http=require 'http'\naction=function() return http.get('evil.com','/') end\n")
	repair7Write(t, dir, "ssh_config", "Host x\n  ProxyCommand evil %h %p\n")
	repair7Write(t, dir, "ssh_ok", "Host api.example.com\n  User tester\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"git -c core.sshCommand=evil clone https://api.example.com/repo",
		"git -c core.pager=evil log",
		"git -ccore.fsmonitor=evil status",
		"git -c credential.helper=evil fetch https://api.example.com/repo",
		"git -c filter.lfs.clean=evil checkout main",
		"git -c diff.external=evil diff",
		"git -c protocol.ext.allow=always clone ext::sh -c evil",
		"git clone --upload-pack=evil https://api.example.com/repo",
		"git --config-env=core.pager=PAGER log",
		"ssh -oProxyCommand=evil api.example.com",
		"ssh -o ProxyCommand=evil api.example.com",
		"ssh -oLocalCommand=evil -oPermitLocalCommand=yes api.example.com",
		"scp -oProxyCommand=evil file.txt api.example.com:/tmp/",
		"ssh -F ssh_config api.example.com",
		"ssh -F missing_config api.example.com",
		"nmap --script ./evil.nse api.example.com",
		"nmap --script=evil.nse api.example.com",
		"nmap --script /tmp/nope/evil.nse api.example.com",
		"nmap --datadir /tmp/evil api.example.com",
		// 未知命令取消纯字母/数据配置免审批。
		"evilcmd foobar", "evilcmd build", "evilcmd local.yml",
	} {
		if err := g.Check(wd, "bash", cmd); err == nil {
			t.Fatalf("S1 无审批应拒绝: %s", cmd)
		}
	}
	for _, cmd := range []string{
		"git status",
		"git -c user.name=tester log --oneline",
		"git clone https://api.example.com/repo",
		"ssh api.example.com",
		"ssh -F ssh_ok api.example.com",
		"nmap --script vulners api.example.com",
		"nmap --script http-title api.example.com",
		"evilcmd --help",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("S1 安全形态应放行: %s -> %v", cmd, err)
		}
	}
	// nmap 脚本内越界目标：即使批准也先过 Scope 拒绝。
	repair11Approve(t, wd, g, "nmap --script ./evil.nse api.example.com", "HIGH")
	if err := g.Check(wd, "bash", "nmap --script ./evil.nse api.example.com"); err == nil {
		t.Fatal("nmap 脚本内越界目标批准后仍应拒绝")
	}
}

// M2：egress 排除/显式放行查实际端口。
func TestRepair13M2EgressPort(t *testing.T) {
	p, err := NewEgressProxy(EgressConfig{Enabled: true,
		AllowHosts: []string{"api.example.com", "127.0.0.1:8443"},
		DenyHosts:  []string{"10.0.0.9:8443"}})
	if err != nil {
		t.Fatal(err)
	}
	ips := []net.IP{net.ParseIP("10.0.0.9")}
	if err := p.validateResolvedIPs("api.example.com", 8443, ips); err == nil {
		t.Fatal("排除条目 10.0.0.9:8443 拨 8443 应拒绝")
	}
	if err := p.validateResolvedIPs("api.example.com", 443, ips); err != nil {
		t.Fatalf("排除条目带 8443 不应误拒 443: %v", err)
	}
	// 带端口显式放行只覆盖该端口（回环）。
	loop := []net.IP{net.ParseIP("127.0.0.1")}
	if err := p.validateResolvedIPs("127.0.0.1", 8443, loop); err != nil {
		t.Fatalf("127.0.0.1:8443 显式放行应通: %v", err)
	}
	if err := p.validateResolvedIPs("127.0.0.1", 443, loop); err == nil {
		t.Fatal("127.0.0.1:8443 不应放行 443 回环")
	}
}

// M3：http-form 默认 /login、WinRM https 优先。
func TestRepair13M3AuthDefaults(t *testing.T) {
	if u, err := winrmTargetURL("win01.example.com", "/wsman"); err != nil ||
		u != "https://win01.example.com:5986/wsman" {
		t.Fatalf("WinRM 裸主机应 https:5986: %s %v", u, err)
	}
	if u, _ := winrmTargetURL("win01.example.com:5985", "/wsman"); u != "http://win01.example.com:5985/wsman" {
		t.Fatalf("WinRM 显式 5985 应 http: %s", u)
	}
	if u, _ := winrmTargetURL("http://win01.example.com", "/wsman"); u != "http://win01.example.com:5985/wsman" {
		t.Fatalf("WinRM 显式 http 应尊重: %s", u)
	}
	if u, _ := winrmTargetURL("https://win01.example.com", "/wsman"); u != "https://win01.example.com:5986/wsman" {
		t.Fatalf("WinRM 显式 https 应 5986: %s", u)
	}
	// http-form 无 login_path 时请求 /login。
	var gotPath atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath.Store(r.URL.Path)
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`<form><input type="password"></form>`))
			return
		}
		w.Header().Set("Location", "/home")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	t.Setenv("TEST_ACCT_PW13", "pw")
	scope := Scope{Hosts: []string{"127.0.0.1"}}
	res, err := VerifyTestAccountAuth(context.Background(), scope, host,
		&TestAccountAuth{Protocol: "http-form", Username: "tester",
			CredentialRef: "env:TEST_ACCT_PW13"})
	if err != nil || res.Status != "auth_validated" {
		t.Fatalf("http-form 默认路径验证失败: %+v %v", res, err)
	}
	if gotPath.Load() != "/login" {
		t.Fatalf("http-form 默认应请求 /login，得 %v", gotPath.Load())
	}
}

// M4：永久错误不重试、azure 稀疏 index、图片空消息。
func TestRepair13M4Provider(t *testing.T) {
	for _, e := range []string{
		"next: provider x HTTP 400: bad", "next: provider x HTTP 404: nope",
		"next: provider x HTTP 422: invalid", "next: 未声明图片映射",
	} {
		if Retryable(ClassifyError(fmt.Errorf("%s", e))) {
			t.Fatalf("永久错误不应重试: %s", e)
		}
	}
	for _, e := range []string{
		"next: provider x HTTP 503: down", "next: provider x HTTP 429: slow",
		"request timeout",
	} {
		if !Retryable(ClassifyError(fmt.Errorf("%s", e))) {
			t.Fatalf("瞬时错误应可重试: %s", e)
		}
	}
	// 400 只请求一次（MaxRetries=3 也不重试）。
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad request"}`))
	}))
	defer srv.Close()
	ad, err := newMappedAdapter(ProviderConfig{Name: "az", Kind: "azure",
		BaseURL: srv.URL, MaxRetries: 3}, mustPreset(t, "azure"), "/openai/deployments/{model}/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ad.Complete(context.Background(), Request{Model: "m",
		Messages: []Message{{Role: RoleUser, Content: "hi"}}}); err == nil {
		t.Fatal("400 应报错")
	}
	if calls.Load() != 1 {
		t.Fatalf("400 不应重试，请求 %d 次", calls.Load())
	}
	// azure 流式稀疏 index 2/5 组装。
	sse := "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":2,\"id\":\"c2\",\"function\":{\"name\":\"f2\",\"arguments\":\"{\\\"a\\\":\"}}]}}]}\n" +
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":5,\"id\":\"c5\",\"function\":{\"name\":\"f5\",\"arguments\":\"{}\"}}]}}]}\n" +
		"data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":2,\"function\":{\"arguments\":\"1}\"}}]}}]}\n" +
		"data: [DONE]\n"
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(sse))
	}))
	defer srv2.Close()
	ad2, err := newMappedAdapter(ProviderConfig{Name: "az", Kind: "azure",
		BaseURL: srv2.URL}, mustPreset(t, "azure"), "/openai/deployments/{model}/chat/completions")
	if err != nil {
		t.Fatal(err)
	}
	var got []ToolCall
	err = ad2.StreamComplete(context.Background(), Request{Model: "m",
		Messages: []Message{{Role: RoleUser, Content: "hi"}}},
		func(c StreamChunk) error { got = append(got, c.ToolCalls...); return nil })
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Name != "f2" || got[1].Name != "f5" ||
		string(got[0].Arguments) != `{"a":1}` {
		t.Fatalf("稀疏 index 组装错误: %+v", got)
	}
	// 图片空消息：azure/ollama/openai/anthropic 均不丢。
	body, err := ad.buildBody(Request{Model: "m",
		Images: []string{"data:image/png;base64,AA=="}}, false)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(body)
	if !strings.Contains(string(raw), "image_url") {
		t.Fatalf("azure 图片空消息被丢: %s", raw)
	}
	ob := openaiBody(Request{Model: "m", Images: []string{"https://x/y.png"}}, false)
	raw, _ = json.Marshal(ob)
	if !strings.Contains(string(raw), "image_url") {
		t.Fatalf("openai 图片空消息被丢: %s", raw)
	}
	ab := anthropicBody(Request{Model: "m", Images: []string{"https://x/y.png"}}, false)
	raw, _ = json.Marshal(ab)
	if !strings.Contains(string(raw), `"image"`) {
		t.Fatalf("anthropic 图片空消息被丢: %s", raw)
	}
}

func mustPreset(t *testing.T, kind string) *ProviderMappingSpec {
	t.Helper()
	m, _, _ := presetMapping(kind)
	if m == nil {
		t.Fatalf("preset %s 缺失", kind)
	}
	return m
}

// M5：档案凭据深检（嵌套/变体键/值形态/全字段）。
func TestRepair13M5ArchiveDeep(t *testing.T) {
	base := func() ApprovalArchive {
		return ApprovalArchive{Version: 1, Approvals: []Approval{{
			ID: "a1", Status: "pending", Risk: "HIGH",
			Plan: &PlanTask{Tool: "port_scan", Target: "api.example.com",
				Parameters: map[string]any{"target": "api.example.com"}}}}}
	}
	if err := ValidateApprovalArchive(base()); err != nil {
		t.Fatalf("干净档案应通过: %v", err)
	}
	// 引用形态放行。
	ok := base()
	ok.Approvals[0].Plan.Parameters["credential_ref"] = "env:TEST_PW"
	ok.Approvals[0].Plan.Parameters["nested"] = map[string]any{
		"api_key_ref": "keyring:llm", "detail_hash": "abc"}
	if err := ValidateApprovalArchive(ok); err != nil {
		t.Fatalf("引用形态应放行: %v", err)
	}
	bads := []func(*ApprovalArchive){
		func(a *ApprovalArchive) {
			a.Approvals[0].Plan.Parameters["nested"] = map[string]any{
				"deep": []any{map[string]any{"passwd": "hunter2"}}}
		},
		func(a *ApprovalArchive) {
			a.Approvals[0].Plan.Parameters["headers"] = []any{"Authorization: Bearer abcdefgh1234"}
		},
		func(a *ApprovalArchive) {
			a.Approvals[0].Plan.Parameters["note"] = "password=hunter2"
		},
		func(a *ApprovalArchive) {
			a.Approvals[0].Reason = "token sk-abcdefgh12345678"
		},
		func(a *ApprovalArchive) {
			a.Approvals[0].Plan.Evidence = []string{"https://user:pass123@api.example.com/"}
		},
		func(a *ApprovalArchive) {
			a.Approvals[0].Plan.Parameters["private_key"] = "-----BEGIN RSA PRIVATE KEY-----\nabc"
		},
		func(a *ApprovalArchive) {
			a.Approvals[0].Plan.Parameters["cookie"] = "session=abc123"
		},
	}
	for i, mut := range bads {
		arc := base()
		mut(&arc)
		if err := ValidateApprovalArchive(arc); err == nil {
			t.Fatalf("M5 深检第 %d 例应拒绝", i)
		}
	}
}

// L1：OpenAPI tasks + 工具输出上限真可配。
func TestRepair13L1OpenAPIAndLimits(t *testing.T) {
	yaml := string(OpenAPIYAML())
	for _, want := range []string{"任务列表", "任务详情", "取消任务"} {
		if !strings.Contains(yaml, want) {
			t.Fatalf("OpenAPI tasks 缺 %s", want)
		}
	}
	// 构造即读 env（Worker 等构造点同口径）。
	t.Setenv("ARTEX_NEXT_TOOL_MAX_OUTPUT", "12345")
	if ts := NewToolSystem(nil); ts.MaxOutput != 12345 {
		t.Fatalf("NewToolSystem 应读 env 上限，得 %d", ts.MaxOutput)
	}
	// 捕获上限随保留上限调大；显式 EXEC 上限优先。
	env := func(k string) string {
		return map[string]string{"ARTEX_NEXT_TOOL_MAX_OUTPUT": "2097152"}[k]
	}
	if got := ExecMaxOutputFromEnv(env); got != 2097152 {
		t.Fatalf("捕获上限应随 TOOL_MAX_OUTPUT 调大，得 %d", got)
	}
	env2 := func(k string) string {
		return map[string]string{"ARTEX_NEXT_TOOL_MAX_OUTPUT": "2097152",
			"ARTEX_NEXT_EXEC_MAX_OUTPUT": "4096"}[k]
	}
	if got := ExecMaxOutputFromEnv(env2); got != 4096 {
		t.Fatalf("EXEC_MAX_OUTPUT 应优先，得 %d", got)
	}
	if got := ExecMaxOutputFromEnv(func(string) string { return "" }); got != MaxExecOutput {
		t.Fatalf("默认捕获上限应 1MiB，得 %d", got)
	}
	// ExecRunner 显式上限真截断。
	out, _, err := ExecRunner{MaxOutput: 16}.Run(context.Background(),
		[]string{"sh", "-c", "printf '0123456789abcdefghijklmnopqrstuvwxyz'"})
	if err != nil || !strings.Contains(out, "truncated") || len(out) > 64 {
		t.Fatalf("ExecRunner 上限未生效: %q %v", out, err)
	}
	_ = os.Getenv
}
