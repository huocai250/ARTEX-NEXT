// 第十一轮修复专项测试：H1 脚本写 HIGH、H2 监听审批/Contained、
// H3 未知代码、M1 发现上限、M2 测试账户、M3 异构协议、
// M4 自动流水线默认开、低项（续跳深度/LLM 上限/egress SNI·WAF/
// 批准档案迁移）。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func repair11Approve(t *testing.T, ctx context.Context, g *LegacyGate,
	detail, risk string) {
	t.Helper()
	if g.Approvals == nil {
		g.Approvals = NewApprovalManager(nil)
	}
	rec, err := SubmitLegacyApproval(ctx, g.Approvals, "bash", detail, risk, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Approvals.Decide(ctx, rec.ID, true, "admin", "ok"); err != nil {
		t.Fatal(err)
	}
}

// H1：本地脚本网络写绑定 HIGH 可放行（与内联同口径），
// 无审批拒、消费后重放拒、脚本变更旧批准失效、越界目标拒。
func TestRepair11H1ScriptWriteHigh(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "evil.py",
		"import requests\nrequests.post('https://api.example.com/x')\n")
	repair7Write(t, dir, "out.py",
		"import requests\nrequests.post('https://evil.com/x')\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	if err := g.Check(wd, "bash", "python3 evil.py"); err == nil {
		t.Fatal("H1 脚本写无审批应拒绝")
	}
	repair11Approve(t, wd, g, "python3 evil.py", "HIGH")
	if err := g.Check(wd, "bash", "python3 evil.py"); err != nil {
		t.Fatalf("H1 脚本写 HIGH 审批应放行: %v", err)
	}
	if err := g.Check(wd, "bash", "python3 evil.py"); err == nil {
		t.Fatal("H1 批准消费后重放应拒绝")
	}
	// 脚本内容变更后旧批准失效。
	repair11Approve(t, wd, g, "python3 evil.py", "HIGH")
	repair7Write(t, dir, "evil.py",
		"import requests\nrequests.post('https://api.example.com/y')\n")
	if err := g.Check(wd, "bash", "python3 evil.py"); err == nil {
		t.Fatal("H1 脚本变更旧批准应失效")
	}
	// 越界目标即使有批准也拒（Scope 先于消费）。
	repair11Approve(t, wd, g, "python3 out.py", "HIGH")
	if err := g.Check(wd, "bash", "python3 out.py"); err == nil {
		t.Fatal("H1 越界脚本目标应拒绝")
	}
	// Contained 放行。
	gc := repair7Gate()
	gc.Contained = func() bool { return true }
	if err := gc.Check(wd, "bash", "python3 evil.py"); err != nil {
		t.Fatalf("H1 Contained 脚本写应放行: %v", err)
	}
	// 内联同口径对照：内联写 HIGH 放行。
	repair11Approve(t, wd, g,
		"python3 -c 'import requests;requests.post(\"https://api.example.com/\")'", "HIGH")
	if err := g.Check(wd, "bash",
		"python3 -c 'import requests;requests.post(\"https://api.example.com/\")'"); err != nil {
		t.Fatalf("H1 内联写 HIGH 应放行: %v", err)
	}
}

// H2：监听模式 HIGH/CRITICAL 审批或 Contained 放行，无审批拒。
func TestRepair11H2ListenerApproval(t *testing.T) {
	ctx := context.Background()
	g := repair7Gate()
	for _, cmd := range []string{
		"nc -l 4444", "nc -lvp 4444", "ncat --listen 4444",
		"socat TCP-LISTEN:4444,fork EXEC:/bin/sh",
		"sudo nc -l -p 8080",
	} {
		if err := g.Check(ctx, "bash", cmd); err == nil {
			t.Fatalf("H2 监听无审批应拒绝: %s", cmd)
		}
	}
	repair11Approve(t, ctx, g, "nc -l 4444", "HIGH")
	if err := g.Check(ctx, "bash", "nc -l 4444"); err != nil {
		t.Fatalf("H2 HIGH 审批监听应放行: %v", err)
	}
	if err := g.Check(ctx, "bash", "nc -l 4444"); err == nil {
		t.Fatal("H2 批准消费后重放应拒绝")
	}
	repair11Approve(t, ctx, g, "socat TCP-LISTEN:4444,fork EXEC:/bin/sh", "CRITICAL")
	if err := g.Check(ctx, "bash", "socat TCP-LISTEN:4444,fork EXEC:/bin/sh"); err != nil {
		t.Fatalf("H2 CRITICAL 审批监听应放行: %v", err)
	}
	gc := repair7Gate()
	gc.Contained = func() bool { return true }
	if err := gc.Check(ctx, "bash", "nc -l 4444"); err != nil {
		t.Fatalf("H2 Contained 监听应放行: %v", err)
	}
	// 非监听 nc 客户端范围内照常放行（不误判监听）。
	if err := g.Check(ctx, "bash", "nc api.example.com 80"); err != nil {
		t.Fatalf("H2 nc 客户端范围内应放行: %v", err)
	}
	if tool, port, ok := listenerMode("nc -lvp 4444"); !ok || tool != "nc" || port != "4444" {
		t.Fatalf("listenerMode 解析错误: %s %s %v", tool, port, ok)
	}
}

// H3：未知代码执行须 HIGH/Contained，纯本地已知工具放行。
func TestRepair11H3UnknownCode(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "localmod.py", "print('ok')\n")
	repair7Write(t, dir, "config.yml", "target: https://api.example.com/\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"evilcmd", "evilcmd --scan-all", "sudo evilcmd",
		"evilcmd data.bin", "./evilbin", "/opt/tools/evilbin run",
		"python3 -m evilmod", "python3 -m http.server 8000",
		"python3 -m venv .venv",
	} {
		if err := g.Check(wd, "bash", cmd); err == nil {
			t.Fatalf("H3 未知代码无审批应拒绝: %s", cmd)
		}
	}
	for _, cmd := range []string{
		"ls -la", "rg pattern .", "jq . data.json", "tree",
		"python3 -m json.tool data.json", "python3 -m localmod",
		"evilcmd --help", "pip install requests",
		// evilcmd 带目标/配置目标第十二轮 S1 改须审批。
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("H3 已知本地/范围内应放行: %s -> %v", cmd, err)
		}
	}
	repair11Approve(t, wd, g, "evilcmd", "HIGH")
	if err := g.Check(wd, "bash", "evilcmd"); err != nil {
		t.Fatalf("H3 HIGH 审批未知命令应放行: %v", err)
	}
	repair11Approve(t, wd, g, "python3 -m evilmod", "HIGH")
	if err := g.Check(wd, "bash", "python3 -m evilmod"); err != nil {
		t.Fatalf("H3 HIGH 审批未知模块应放行: %v", err)
	}
	gc := repair7Gate()
	gc.Contained = func() bool { return true }
	if err := gc.Check(wd, "bash", "evilcmd"); err != nil {
		t.Fatalf("H3 Contained 未知命令应放行: %v", err)
	}
}

// M1：发现上限 env/UI 可调。
func TestRepair11M1DiscoveryMaxHosts(t *testing.T) {
	if got := DiscoveryMaxHostsFromEnv(func(string) string { return "" }); got != 256 {
		t.Fatalf("默认上限应 256: %d", got)
	}
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "ARTEX_NEXT_DISCOVERY_MAX_HOSTS" {
				return v
			}
			return ""
		}
	}
	if got := DiscoveryMaxHostsFromEnv(env("1024")); got != 1024 {
		t.Fatalf("env 上限应 1024: %d", got)
	}
	if got := DiscoveryMaxHostsFromEnv(env("bad")); got != 256 {
		t.Fatalf("env 无效应回 256: %d", got)
	}
	if got := DiscoveryMaxHostsFromEnv(env("999999")); got != MaxDiscoveryMaxHosts {
		t.Fatalf("env 超天花板应截断: %d", got)
	}
	// UI 端点：设置后 systems 读回同值。
	cur := 256
	api := &SystemAPI{
		DiscoveryMaxHostsGet: func() int { return cur },
		DiscoveryMaxHostsSet: func(n int) int { cur = ClampDiscoveryMaxHosts(n); return cur },
	}
	srv := httptest.NewServer(api.Handler())
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/next/systems/discovery-max-hosts",
		"application/json", strings.NewReader(`{"max_hosts":512}`))
	if err != nil || resp.StatusCode != 200 || cur != 512 {
		t.Fatalf("UI 设置发现上限失败: %v %v cur=%d", err, resp.Status, cur)
	}
	_ = resp.Body.Close()
	// 上限真生效：300 主机 Scope 在 256 拒、512 过展开（不真探测：
	// 用无开放端口目标，Discover 仍会探测回环——改查展开层）。
	assets, err := ExpandCIDRTargets("10.0.0.0/23", 512)
	if err != nil || len(assets) != 510 {
		t.Fatalf("/23 在 512 上限应展开 510: %d %v", len(assets), err)
	}
	if _, err := ExpandCIDRTargets("10.0.0.0/23", 256); err == nil {
		t.Fatal("/23 在 256 上限应报错")
	}
}

// M2：专用测试账户认证验证（http-basic 基线对照 + ldap bind）。
func TestRepair11M2TestAccountAuth(t *testing.T) {
	t.Setenv("ARTEX_TEST_PW", "s3cret-test")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "tester" || p != "s3cret-test" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("welcome"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	scope := Scope{Hosts: []string{"127.0.0.1"}}
	acct := &TestAccountAuth{Protocol: "http-basic", Username: "tester",
		CredentialRef: "env:ARTEX_TEST_PW"}
	res, err := VerifyTestAccountAuth(context.Background(), scope, host, acct)
	if err != nil || res.Status != "auth_validated" {
		t.Fatalf("测试账户应认证通过: %+v %v", res, err)
	}
	if strings.Contains(res.Detail, "s3cret") {
		t.Fatal("证据不得含凭据值")
	}
	t.Setenv("ARTEX_TEST_PW", "wrong")
	res, err = VerifyTestAccountAuth(context.Background(), scope, host, acct)
	if err != nil || res.Status != "auth_rejected" {
		t.Fatalf("错密码应 auth_rejected: %+v %v", res, err)
	}
	// 明文凭据拒绝、越界目标拒绝。
	bad := &TestAccountAuth{Protocol: "http-basic", Username: "x", CredentialRef: "plainpw"}
	if err := bad.Validate(); err == nil {
		t.Fatal("明文 credential_ref 应拒绝")
	}
	if _, err := VerifyTestAccountAuth(context.Background(), scope, "evil.com", acct); err == nil {
		t.Fatal("越界目标应拒绝")
	}
	// LDAP bind：本地假服务器回 BindResponse success。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		// LDAPMessage{1, BindResponse{success, "", ""}}
		_, _ = conn.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07,
			0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
		_, _ = conn.Read(buf)
	}()
	t.Setenv("ARTEX_TEST_PW", "s3cret-test")
	ldapAcct := &TestAccountAuth{Protocol: "ldap-bind",
		Username: "cn=tester,dc=example,dc=com", CredentialRef: "env:ARTEX_TEST_PW"}
	res, err = VerifyTestAccountAuth(context.Background(), scope, ln.Addr().String(), ldapAcct)
	if err != nil || res.Status != "auth_validated" {
		t.Fatalf("LDAP 测试账户应 bind 通过: %+v %v", res, err)
	}
	// 横向执行器带测试账户：证据含认证结论。
	plan := LateralValidationPlan{Target: host, Scope: scope, TestAccount: acct}
	lres, err := DefaultLateralExecutor(context.Background(), plan)
	if err != nil || lres.Status != "validated" ||
		!strings.Contains(strings.Join(lres.EvidenceRefs, " "), "auth_validated") {
		t.Fatalf("横向+测试账户应 validated: %+v %v", lres, err)
	}
}

// M3：异构协议 ollama/azure/custom 插件。
func TestRepair11M3HeterogeneousProviders(t *testing.T) {
	// ollama 原生 NDJSON。
	ollama := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/chat" {
			t.Errorf("ollama 路径错误: %s", r.URL.Path)
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["stream"] == true {
			_, _ = fmt.Fprint(w, "{\"message\":{\"content\":\"Hel\"}}\n"+
				"{\"message\":{\"content\":\"lo\"},\"prompt_eval_count\":5,\"eval_count\":2}\n")
			return
		}
		_, _ = fmt.Fprint(w, `{"model":"llama","message":{"content":"hi"},`+
			`"prompt_eval_count":5,"eval_count":2}`)
	}))
	defer ollama.Close()
	client, err := NewProviderClient(ProviderConfig{Name: "local", Kind: "ollama", BaseURL: ollama.URL})
	if err != nil {
		t.Fatal(err)
	}
	out, err := client.Complete(context.Background(), Request{Model: "llama",
		Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if err != nil || out.Text != "hi" || out.Usage.InputTokens != 5 || out.Usage.OutputTokens != 2 {
		t.Fatalf("ollama Complete 失败: %+v %v", out, err)
	}
	sc := client.(StreamClient)
	var got strings.Builder
	err = sc.StreamComplete(context.Background(), Request{Model: "llama",
		Messages: []Message{{Role: RoleUser, Content: "hi"}}},
		func(c StreamChunk) error { got.WriteString(c.Text); return nil })
	if err != nil || got.String() != "Hello" {
		t.Fatalf("ollama NDJSON 流式失败: %q %v", got.String(), err)
	}
	// azure：api-key 头 + deployment 路径 + api-version。
	t.Setenv("AZURE_KEY", "k")
	azure := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("api-key") != "k" ||
			r.URL.Path != "/openai/deployments/gpt-x/chat/completions" ||
			r.URL.Query().Get("api-version") == "" {
			t.Errorf("azure 请求形态错误: %s %s", r.URL, r.Header.Get("api-key"))
		}
		_, _ = fmt.Fprint(w, `{"model":"gpt-x","choices":[{"message":{"content":"az"}}],`+
			`"usage":{"prompt_tokens":3,"completion_tokens":1}}`)
	}))
	defer azure.Close()
	client, err = NewProviderClient(ProviderConfig{Name: "az", Kind: "azure",
		BaseURL: azure.URL, APIKeyEnv: "AZURE_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	out, err = client.Complete(context.Background(), Request{Model: "gpt-x",
		Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if err != nil || out.Text != "az" {
		t.Fatalf("azure Complete 失败: %+v %v", out, err)
	}
	// custom 插件清单：声明式映射异构 JSON。
	custom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["prompt"] == nil || body["model_id"] != "m1" {
			t.Errorf("custom 请求映射错误: %v", body)
		}
		_, _ = fmt.Fprint(w, `{"result":{"output":[{"text":"custom-ok"}]},`+
			`"meta":{"in":7,"out":4}}`)
	}))
	defer custom.Close()
	dir := t.TempDir()
	manifest := `{"kind":"repair11-custom","protocol":{"base_kind":"custom",` +
		`"api_path":"/v2/generate","capabilities":["chat","streaming"],` +
		`"mapping":{"model_field":"model_id","prompt_field":"prompt",` +
		`"text_path":"result.output[0].text","input_tokens_path":"meta.in",` +
		`"output_tokens_path":"meta.out"}}}`
	if err := os.WriteFile(filepath.Join(dir, "custom.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	kinds, err := LoadProviderPluginsFromDir(dir)
	if err != nil || len(kinds) != 1 {
		t.Fatalf("custom 插件加载失败: %v %v", kinds, err)
	}
	client, err = NewProviderClient(ProviderConfig{Name: "c", Kind: "repair11-custom",
		BaseURL: custom.URL})
	if err != nil {
		t.Fatal(err)
	}
	out, err = client.Complete(context.Background(), Request{Model: "m1",
		Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if err != nil || out.Text != "custom-ok" || out.Usage.InputTokens != 7 {
		t.Fatalf("custom Complete 失败: %+v %v", out, err)
	}
}

// M4 + 低项：自动流水线默认开、续跳深度、LLM 上限。
func TestRepair11M4AndLowDefaults(t *testing.T) {
	if !AutoPipelineEnabledFromEnv(func(string) string { return "" }) {
		t.Fatal("M4 自动流水线应默认开")
	}
	off := func(k string) string {
		if k == "ARTEX_NEXT_AUTO_PIPELINE" {
			return "off"
		}
		return ""
	}
	if AutoPipelineEnabledFromEnv(off) {
		t.Fatal("M4 =off 应关")
	}
	if FollowupMaxDepthFromEnv(func(string) string { return "" }) != 3 {
		t.Fatal("续跳深度默认应 3")
	}
	depth := func(k string) string {
		if k == "ARTEX_NEXT_FOLLOWUP_MAX_DEPTH" {
			return "7"
		}
		return ""
	}
	if FollowupMaxDepthFromEnv(depth) != 7 {
		t.Fatal("续跳深度 env 应可配")
	}
	cfg := LLMConfig{Providers: []ProviderEntry{{Name: "p", Kind: "openai",
		BaseURL: "https://example.com", MaxRetries: 32, MaxConcurrent: 4096,
		TimeoutSec: 3600, Enabled: true}}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("LLM 放宽上限内应通过: %v", err)
	}
	cfg.Providers[0].MaxConcurrent = 4097
	if err := cfg.Validate(); err == nil {
		t.Fatal("LLM 超天花板应拒绝")
	}
}

// 低项：egress SNI 解析/WAF + 批准档案迁移不复活。
func TestRepair11LowEgressAndArchive(t *testing.T) {
	// 构造 ClientHello SNI=api.example.com。
	sni := []byte("api.example.com")
	nameEntry := append([]byte{0x00, 0x00, byte(len(sni))}, sni...)
	extBody := append([]byte{0x00, byte(len(nameEntry))}, nameEntry...)
	ext := append([]byte{0x00, 0x00, 0x00, byte(len(extBody))}, extBody...)
	hs := []byte{0x03, 0x03}
	hs = append(hs, make([]byte, 32)...)
	hs = append(hs, 0x00)                   // session id
	hs = append(hs, 0x00, 0x02, 0x13, 0x01) // cipher suites
	hs = append(hs, 0x01, 0x00)             // compression
	hs = append(hs, 0x00, byte(len(ext)))
	hs = append(hs, ext...)
	rec := []byte{0x16, 0x03, 0x01, 0x00, 0x00}
	hsMsg := append([]byte{0x01, 0x00, 0x00, byte(len(hs))}, hs...)
	rec[3] = byte(len(hsMsg) >> 8)
	rec[4] = byte(len(hsMsg))
	got, isTLS := parseClientHelloSNI(append(rec, hsMsg...))
	if !isTLS || got != "api.example.com" {
		t.Fatalf("SNI 解析失败: %q %v", got, isTLS)
	}
	if _, isTLS := parseClientHelloSNI([]byte("GET / HTTP/1.1\r\n")); isTLS {
		t.Fatal("非 TLS 不应判 TLS")
	}
	// WAF。
	req := httptest.NewRequest("GET", "http://api.example.com/x?q=1%20union%20select", nil)
	if rule := wafInspect(req, nil); rule != "sqli" {
		t.Fatalf("WAF 应拦 sqli: %q", rule)
	}
	req = httptest.NewRequest("GET", "http://api.example.com/ok", nil)
	if rule := wafInspect(req, nil); rule != "" {
		t.Fatalf("WAF 正常请求应放行: %q", rule)
	}
	// 批准档案：导出→导入新管理器，已消费不复活。
	ctx := context.Background()
	src := NewApprovalManager(nil)
	rec1, _ := src.SubmitPlan(ctx, "t1", PlanTask{TaskID: "p1", Tool: "bash",
		Target: "api.example.com", RiskLevel: "HIGH"}, "tester")
	_, _ = src.Decide(ctx, rec1.ID, true, "admin", "ok")
	arc := src.ExportApprovals(ctx)
	raw, err := MarshalApprovalArchive(arc)
	if err != nil {
		t.Fatal(err)
	}
	arc2, err := UnmarshalApprovalArchive(raw)
	if err != nil {
		t.Fatal(err)
	}
	dst := NewApprovalManager(nil)
	imported, _, err := dst.ImportApprovals(ctx, arc2)
	if err != nil || imported != 1 || !dst.IsApproved(rec1.ID, "") {
		t.Fatalf("批准档案导入失败: %d %v", imported, err)
	}
	// 已消费批准导入后不可用。
	arc2.Approvals[0].ID = "appr_consumed1"
	arc2.Approvals[0].Consumed = true
	arc2.Approvals[0].Status = "approved"
	if _, _, err := dst.ImportApprovals(ctx, arc2); err != nil {
		t.Fatal(err)
	}
	if dst.IsApproved("appr_consumed1", "") {
		t.Fatal("已消费批准导入不得复活")
	}
}
