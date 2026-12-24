// 第十二轮修复专项测试：S1 未知带目标/exec 参数/全路径、
// H1 SNI 豁免、H2 异构能力、H3 custom 协议、H4 测试账户、
// 中低（去重/截断/档案校验/上限/allowlist/私网域名）。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// S1：未知二进制带目标不免审批；rg/fd/bat/sort/zip exec
// 参数纳入；脚本已扫按全路径。
func TestRepair12S1Legacy(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	repair7Write(t, dir, "config.yml", "target: https://api.example.com/\n")
	repair7Write(t, dir, "a/tool.sh", "#!/bin/sh\necho hi\n")
	repair7Write(t, dir, "b/tool.sh", "#!/bin/sh\necho other\n")
	g := repair7Gate()
	wd := WithLegacyWorkDir(ctx, dir)
	for _, cmd := range []string{
		"evilcmd api.example.com", "evilcmd https://api.example.com/",
		"evilcmd config.yml", "./evilbin api.example.com",
		"rg --pre cat pattern .", "rg --pre=cat pattern",
		"fd -x rm {} .", "fd --exec rm {} .", "fd -X rm",
		"bat --pager=less file.txt", "sort --compress-program=gzip file.txt",
		"zip -TT 'unzip -t' a.zip", "zip --unzip-command=unzip a.zip",
		"zip -T a.zip",
	} {
		if err := g.Check(wd, "bash", cmd); err == nil {
			t.Fatalf("S1 无审批应拒绝: %s", cmd)
		}
	}
	for _, cmd := range []string{
		"rg pattern .", "rg --pre-glob '*.gz' pattern .",
		"fd pattern .", "bat file.txt", "bat --paging=always file.txt",
		"sort file.txt", "zip a.zip file.txt",
	} {
		if err := g.Check(wd, "bash", cmd); err != nil {
			t.Fatalf("S1 纯本地应放行: %s -> %v", cmd, err)
		}
	}
	// 批准后带目标未知命令放行（目标仍过 Scope）。
	repair11Approve(t, wd, g, "evilcmd api.example.com", "HIGH")
	if err := g.Check(wd, "bash", "evilcmd api.example.com"); err != nil {
		t.Fatalf("S1 批准后应放行: %v", err)
	}
	// 全路径：a/tool.sh 已扫不证明 b/tool.sh 已扫。
	scripts := scriptScan{Files: []string{filepath.Join(dir, "a", "tool.sh")}}
	if !scriptFileScannedFull("a/tool.sh", dir, scripts) {
		t.Fatal("全路径已扫应命中")
	}
	if scriptFileScannedFull("b/tool.sh", dir, scripts) {
		t.Fatal("basename 相同不得算已扫")
	}
	if scriptFileScannedFull("./tool.sh", filepath.Join(dir, "a"), scripts) != true {
		t.Fatal("cd 基准全路径应命中")
	}
	// 模块 allowlist 可配。
	t.Setenv("ARTEX_NEXT_PY_MODULE_ALLOWLIST", "mymod, othermod")
	if err := g.Check(wd, "bash", "python3 -m mymod"); err != nil {
		t.Fatalf("allowlist 模块应放行: %v", err)
	}
	if err := g.Check(wd, "bash", "python3 -m unknownmod"); err == nil {
		t.Fatal("未声明模块无审批应拒绝")
	}
}

// 构造 ClientHello 记录（可带 ECH 扩展/分片）。
func repair12ClientHello(sni string, ech bool) []byte {
	var exts []byte
	if sni != "" {
		nameEntry := append([]byte{0x00, 0x00, byte(len(sni))}, sni...)
		extBody := append([]byte{0x00, byte(len(nameEntry))}, nameEntry...)
		exts = append(exts, 0x00, 0x00, 0x00, byte(len(extBody)))
		exts = append(exts, extBody...)
	}
	if ech {
		exts = append(exts, 0xfe, 0x0d, 0x00, 0x04, 0, 0, 0, 0)
	}
	hs := []byte{0x03, 0x03}
	hs = append(hs, make([]byte, 32)...)
	hs = append(hs, 0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00)
	hs = append(hs, byte(len(exts)>>8), byte(len(exts)))
	hs = append(hs, exts...)
	msg := append([]byte{0x01, 0x00, 0x00, byte(len(hs))}, hs...)
	rec := []byte{0x16, 0x03, 0x01, byte(len(msg) >> 8), byte(len(msg))}
	return append(rec, msg...)
}

// H1：SNI 按目标豁免（IP 字面/ECH/分片）+ 私网授权域名。
func TestRepair12H1SNI(t *testing.T) {
	allowed := func(h string, p int) bool {
		return h == "api.example.com" || h == "10.1.2.3"
	}
	denied := func(h string, p int) bool { return h == "evil.com" }
	cases := []struct {
		host string
		sni  string
		ech  bool
		deny bool
	}{
		{"10.1.2.3", "", false, false},         // IP 字面无 SNI 豁免
		{"10.1.2.3", "10.1.2.3", false, false}, // IP SNI
		{"10.1.2.3", "api.example.com", false, false},
		{"10.1.2.3", "evil.com", false, true},                  // 域名 SNI 须白名单
		{"api.example.com", "public.example.net", true, false}, // ECH 外层名豁免
		{"api.example.com", "evil.com", true, true},            // ECH 外层命中排除仍拒
		{"api.example.com", "", false, true},
		{"api.example.com", "other.example.com", false, true},
		{"api.example.com", "api.example.com", false, false},
	}
	for _, c := range cases {
		got := sniDenyReason(c.host, 443, c.sni, true, c.ech, allowed, denied)
		if (got != "") != c.deny {
			t.Fatalf("SNI 判定 %s/%s ech=%v = %q, deny=%v", c.host, c.sni, c.ech, got, c.deny)
		}
	}
	// 分片：握手拆成两个 TLS 记录 + TCP 分段读取。
	full := repair12ClientHello("api.example.com", false)
	payload := full[5:]
	half := len(payload) / 2
	var frag []byte
	for _, part := range [][]byte{payload[:half], payload[half:]} {
		frag = append(frag, 0x16, 0x03, 0x01, byte(len(part)>>8), byte(len(part)))
		frag = append(frag, part...)
	}
	sni, isTLS, ech := parseClientHelloEx(frag)
	if !isTLS || ech || sni != "api.example.com" {
		t.Fatalf("分片 ClientHello 解析失败: %q %v %v", sni, isTLS, ech)
	}
	// readClientHello 跨 TCP 分段完整读并回放。
	server, client := net.Pipe()
	go func() {
		for _, b := range frag {
			_, _ = client.Write([]byte{b})
		}
	}()
	_ = server.SetReadDeadline(time.Now().Add(5 * time.Second))
	replay, sni2, isTLS2, _ := readClientHello(bufio.NewReader(server))
	_ = server.Close()
	_ = client.Close()
	if !isTLS2 || sni2 != "api.example.com" || string(replay) != string(frag) {
		t.Fatalf("readClientHello 分片失败: %q %v replay=%d/%d",
			sni2, isTLS2, len(replay), len(frag))
	}
	// ECH 解析。
	if _, _, ech := parseClientHelloEx(repair12ClientHello("public.example.net", true)); !ech {
		t.Fatal("ECH 扩展应识别")
	}
	// 私网授权域名通、未授权不通、回环仍拒。
	p, err := NewEgressProxy(EgressConfig{Enabled: true,
		AllowHosts: []string{"app.corp.local", "*.example.com"},
		LookupIP: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("10.9.8.7")}, nil
		}, RequestsPerSec: -1})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.validateHostResolution(context.Background(), "app.corp.local", 443); err != nil {
		t.Fatalf("授权域名私网应放行: %v", err)
	}
	if err := p.validateHostResolution(context.Background(), "x.example.com", 443); err != nil {
		t.Fatalf("通配授权域名私网应放行: %v", err)
	}
	if err := p.validateHostResolution(context.Background(), "other.corp", 443); err == nil {
		t.Fatal("未授权域名私网应拒绝")
	}
	p.cfg.LookupIP = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	if err := p.validateHostResolution(context.Background(), "app.corp.local", 443); err == nil {
		t.Fatal("授权域名回环解析仍应拒绝")
	}
}

// H2：异构 Provider 能力不静默丢 + 重试/并发。
func TestRepair12H2Provider(t *testing.T) {
	var gotBody map[string]any
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(503)
			_, _ = w.Write([]byte("unavailable"))
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok","tool_calls":[{"id":"c1","type":"function","function":{"name":"scan","arguments":"{\"host\":\"a\"}"}}]}}],"usage":{"prompt_tokens":3,"completion_tokens":2},"model":"gpt-x"}`))
	}))
	defer srv.Close()
	oldSleep := retrySleep
	retrySleep = func(ctx context.Context, d time.Duration) error { return nil }
	defer func() { retrySleep = oldSleep }()
	topP := 0.7
	client, err := NewProviderClient(ProviderConfig{Name: "az", Kind: "azure",
		BaseURL: srv.URL, MaxRetries: 2, MaxConcurrent: 2})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Complete(context.Background(), Request{
		Model: "gpt-x", TopP: &topP, ResponseFormat: "json",
		Images: []string{"https://img.example.com/a.png"},
		Tools:  []LLMTool{{Name: "scan", Description: "scan host"}},
		Messages: []Message{
			{Role: RoleUser, Content: "hi"},
			{Role: RoleAssistant, Content: "", ToolCalls: []ToolCall{
				{ID: "c0", Name: "scan", Arguments: json.RawMessage(`{"host":"b"}`)}}},
			{Role: RoleTool, Content: "done", ToolCallID: "c0"},
			{Role: RoleUser, Content: "again"},
		}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.RetryCount != 1 || len(resp.ToolCalls) != 1 || resp.ToolCalls[0].Name != "scan" {
		t.Fatalf("重试/tool_calls 解析失败: %+v", resp)
	}
	if gotBody["top_p"] != 0.7 || gotBody["response_format"] == nil ||
		gotBody["tools"] == nil {
		t.Fatalf("azure 能力字段未下发: %v", gotBody)
	}
	msgs, _ := gotBody["messages"].([]any)
	raw, _ := json.Marshal(msgs)
	for _, want := range []string{"tool_calls", "tool_call_id", "image_url"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("azure 消息缺 %s: %s", want, raw)
		}
	}
	// ollama：top_p/format/tools/images/tool_calls 响应。
	var ollamaBody map[string]any
	osrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&ollamaBody)
		_, _ = w.Write([]byte(`{"message":{"content":"","tool_calls":[{"function":{"name":"scan","arguments":{"host":"a"}}}]},"prompt_eval_count":5,"eval_count":2,"model":"llama"}`))
	}))
	defer osrv.Close()
	oclient, err := NewProviderClient(ProviderConfig{Name: "ol", Kind: "ollama",
		BaseURL: osrv.URL})
	if err != nil {
		t.Fatal(err)
	}
	oresp, err := oclient.Complete(context.Background(), Request{
		Model: "llama", TopP: &topP, ResponseFormat: "json",
		Images:   []string{"data:image/png;base64,QUJD"},
		Tools:    []LLMTool{{Name: "scan"}},
		Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(oresp.ToolCalls) != 1 || string(oresp.ToolCalls[0].Arguments) != `{"host":"a"}` {
		t.Fatalf("ollama tool_calls 解析失败: %+v", oresp.ToolCalls)
	}
	oraw, _ := json.Marshal(ollamaBody)
	for _, want := range []string{`"top_p":0.7`, `"format":"json"`, `"tools"`, `"images":["QUJD"]`} {
		if !strings.Contains(string(oraw), want) {
			t.Fatalf("ollama 请求缺 %s: %s", want, oraw)
		}
	}
	// custom 未声明映射明确拒绝不静默丢。
	cclient, err := NewProviderClient(ProviderConfig{Name: "cu", Kind: "custom",
		BaseURL: srv.URL, Mapping: &ProviderMappingSpec{TextPath: "text"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range []Request{
		{Model: "m", TopP: &topP, Messages: []Message{{Role: RoleUser, Content: "x"}}},
		{Model: "m", ResponseFormat: "json", Messages: []Message{{Role: RoleUser, Content: "x"}}},
		{Model: "m", Tools: []LLMTool{{Name: "t"}}, Messages: []Message{{Role: RoleUser, Content: "x"}}},
		{Model: "m", Images: []string{"data:,QUJD"}, Messages: []Message{{Role: RoleUser, Content: "x"}}},
	} {
		if _, err := cclient.Complete(context.Background(), req); err == nil {
			t.Fatalf("custom 未声明能力应明确拒绝: %+v", req)
		}
	}
	// custom 声明映射后下发并解析。
	var customBody map[string]any
	csrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&customBody)
		_, _ = w.Write([]byte(`{"text":"ok","calls":[{"id":"c9","function":{"name":"scan","arguments":"{}"}}]}`))
	}))
	defer csrv.Close()
	cclient2, err := NewProviderClient(ProviderConfig{Name: "cu2", Kind: "custom",
		BaseURL: csrv.URL, Mapping: &ProviderMappingSpec{
			TextPath: "text", TopPField: "top_p",
			ResponseFormatField: "format", ToolsField: "tools",
			ToolCallsPath: "calls"}})
	if err != nil {
		t.Fatal(err)
	}
	cresp, err := cclient2.Complete(context.Background(), Request{
		Model: "m", TopP: &topP, ResponseFormat: "json",
		Tools:    []LLMTool{{Name: "scan"}},
		Messages: []Message{{Role: RoleUser, Content: "x"}}})
	if err != nil || len(cresp.ToolCalls) != 1 || customBody["top_p"] != 0.7 {
		t.Fatalf("custom 映射下发/解析失败: %v %+v %v", err, cresp, customBody)
	}
	// 流式并发门：MaxConcurrent=1 时第二路流式须等待。
	release := make(chan struct{})
	var streamCalls atomic.Int32
	ssrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		streamCalls.Add(1)
		<-release
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"hi\",\"tool_calls\":[{\"index\":0,\"id\":\"c1\",\"function\":{\"name\":\"scan\",\"arguments\":\"{\\\"h\\\":\"}}]}}]}\n"))
		_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"1}\"}}]}}]}\n"))
		_, _ = w.Write([]byte("data: [DONE]\n"))
	}))
	defer ssrv.Close()
	sclient, err := NewProviderClient(ProviderConfig{Name: "az2", Kind: "azure",
		BaseURL: ssrv.URL, MaxConcurrent: 1})
	if err != nil {
		t.Fatal(err)
	}
	sc, ok := sclient.(StreamClient)
	if !ok {
		t.Fatal("mapped adapter 应实现 StreamClient")
	}
	done := make(chan error, 2)
	var chunksMu = make(chan StreamChunk, 16)
	run := func() {
		done <- sc.StreamComplete(context.Background(), Request{
			Model: "m", Messages: []Message{{Role: RoleUser, Content: "x"}}},
			func(c StreamChunk) error { chunksMu <- c; return nil })
	}
	go run()
	time.Sleep(100 * time.Millisecond)
	go run()
	time.Sleep(150 * time.Millisecond)
	if got := streamCalls.Load(); got != 1 {
		t.Fatalf("流式并发门未生效: 上游并发 %d", got)
	}
	close(release)
	for i := 0; i < 2; i++ {
		if err := <-done; err != nil {
			t.Fatalf("流式失败: %v", err)
		}
	}
	close(chunksMu)
	foundCall := false
	for c := range chunksMu {
		for _, tc := range c.ToolCalls {
			if tc.Name == "scan" && string(tc.Arguments) == `{"h":1}` {
				foundCall = true
			}
		}
	}
	if !foundCall {
		t.Fatal("流式 tool_calls 分片组装失败")
	}
}

// H3：custom/ollama/azure 进 LLM 配置校验与构建；
// Agent 分配默认全 8 项。
func TestRepair12H3LLMConfig(t *testing.T) {
	cfg := DefaultLLMConfig(func(k string) string {
		if k == "DEEPSEEK_API_KEY" {
			return "sk-test-real-key-123456"
		}
		return ""
	})
	if len(cfg.Assignments) != 8 {
		t.Fatalf("默认 Agent 分配应 8 项: %d", len(cfg.Assignments))
	}
	kinds := map[string]bool{}
	for _, a := range cfg.Assignments {
		kinds[a.AgentKind] = true
	}
	for _, want := range []string{"attack-surface", "advisor", "strategy",
		"followup", "intranet", "evidence", "review", "report"} {
		if !kinds[want] {
			t.Fatalf("默认分配缺 %s", want)
		}
	}
	bad := LLMConfig{Providers: []ProviderEntry{{Name: "c", Kind: "custom",
		BaseURL: "https://example.com", Enabled: true}}}
	if err := bad.Validate(); err == nil {
		t.Fatal("custom 无 mapping 应校验失败")
	}
	good := LLMConfig{
		Providers: []ProviderEntry{
			{Name: "c", Kind: "custom", BaseURL: "https://example.com",
				Enabled: true, Mapping: &ProviderMappingSpec{TextPath: "text"}},
			{Name: "o", Kind: "ollama", BaseURL: "http://127.0.0.1:11434", Enabled: true},
			{Name: "a", Kind: "azure", BaseURL: "https://example.com", Enabled: true},
		},
		Models: []ModelEntry{{ID: "m", Provider: "c", UpstreamModel: "m", Enabled: true}},
	}
	if err := good.Validate(); err != nil {
		t.Fatalf("ollama/azure/custom 配置应通过: %v", err)
	}
	if _, err := BuildLLMStack(good, NewUsageTracker(), nil, nil); err != nil {
		t.Fatalf("异构 Provider 栈构建失败: %v", err)
	}
}

// H4：表单/WinRM/SSH/SMB/LDAPS/自签/login_path 审批绑定。
func TestRepair12H4TestAccounts(t *testing.T) {
	ctx := context.Background()
	t.Setenv("TEST_ACCT_PW", "s3cret")
	scope := Scope{Hosts: []string{"127.0.0.1"}}
	// 表单登录。
	formSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write([]byte(`<form><input name="u"><input type="password" name="p"></form>`))
			return
		}
		_ = r.ParseForm()
		if r.Form.Get("u") == "tester" && r.Form.Get("p") == "s3cret" {
			http.Redirect(w, r, "/dashboard", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`<form><input type="password" name="p"></form>`))
	}))
	defer formSrv.Close()
	acct := &TestAccountAuth{Protocol: "http-form", Username: "tester",
		CredentialRef: "env:TEST_ACCT_PW", LoginPath: "/login",
		FormUsernameField: "u", FormPasswordField: "p"}
	res, err := VerifyTestAccountAuth(ctx, scope, formSrv.URL, acct)
	if err != nil || res.Status != "auth_validated" {
		t.Fatalf("表单验证失败: %+v %v", res, err)
	}
	t.Setenv("TEST_ACCT_PW", "wrong")
	res, _ = VerifyTestAccountAuth(ctx, scope, formSrv.URL, acct)
	if res.Status != "auth_rejected" {
		t.Fatalf("表单错误口令应拒绝: %+v", res)
	}
	t.Setenv("TEST_ACCT_PW", "s3cret")
	// WinRM Basic。
	winSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pw, ok := r.BasicAuth()
		if !ok || user != `CORP\tester` || pw != "s3cret" {
			w.Header().Set("WWW-Authenticate", "Basic")
			w.WriteHeader(401)
			return
		}
		_, _ = w.Write([]byte("<IdentifyResponse/>"))
	}))
	defer winSrv.Close()
	res, err = VerifyTestAccountAuth(ctx, scope, winSrv.URL,
		&TestAccountAuth{Protocol: "winrm", Username: "tester", Domain: "CORP",
			CredentialRef: "env:TEST_ACCT_PW"})
	if err != nil || res.Status != "auth_validated" {
		t.Fatalf("WinRM 验证失败: %+v %v", res, err)
	}
	// LDAPS 自签：严格校验失败、AllowSelfSigned 通过。
	ldapLn := repair12LDAPSListener(t)
	defer ldapLn.Close()
	ldapsAcct := &TestAccountAuth{Protocol: "ldaps-bind", Username: "cn=tester",
		CredentialRef: "env:TEST_ACCT_PW"}
	res, _ = VerifyTestAccountAuth(ctx, scope, ldapLn.Addr().String(), ldapsAcct)
	if res.Status == "auth_validated" {
		t.Fatalf("自签 LDAPS 未开启选项不得通过: %+v", res)
	}
	ldapsAcct.AllowSelfSigned = true
	res, _ = VerifyTestAccountAuth(ctx, scope, ldapLn.Addr().String(), ldapsAcct)
	if res.Status != "auth_validated" {
		t.Fatalf("自签 LDAPS 开启选项应通过: %+v", res)
	}
	// SSH 密码认证 + 主机密钥选项。
	sshAddr := repair12SSHServer(t)
	sshAcct := &TestAccountAuth{Protocol: "ssh", Username: "tester",
		CredentialRef: "env:TEST_ACCT_PW"}
	res, _ = VerifyTestAccountAuth(ctx, scope, sshAddr, sshAcct)
	if res.Status != "auth_inconclusive" || !strings.Contains(res.Detail, "SHA256:") {
		t.Fatalf("SSH 未知主机密钥应不确定并给指纹: %+v", res)
	}
	sshAcct.AllowSelfSigned = true
	res, _ = VerifyTestAccountAuth(ctx, scope, sshAddr, sshAcct)
	if res.Status != "auth_validated" {
		t.Fatalf("SSH 验证失败: %+v", res)
	}
	// SMB NTLMv2（假服务端校验 NTProofStr 形态后放行/拒绝）。
	smbAddr := repair12SMBServer(t, true)
	res, _ = VerifyTestAccountAuth(ctx, scope, smbAddr,
		&TestAccountAuth{Protocol: "smb", Username: "tester", Domain: "CORP",
			CredentialRef: "env:TEST_ACCT_PW"})
	if res.Status != "auth_validated" {
		t.Fatalf("SMB 验证失败: %+v", res)
	}
	smbAddr2 := repair12SMBServer(t, false)
	res, _ = VerifyTestAccountAuth(ctx, scope, smbAddr2,
		&TestAccountAuth{Protocol: "smb", Username: "tester", Domain: "CORP",
			CredentialRef: "env:TEST_ACCT_PW"})
	if res.Status != "auth_rejected" {
		t.Fatalf("SMB 错误口令应拒绝: %+v", res)
	}
	// NTLMv2 已知向量（MS-NLMP 示例口令 Password/User/Domain）。
	nt := ntowfv2("Password", "User", "Domain")
	if fmt.Sprintf("%x", nt) != "0c868a403bfd7a93a3001ef22ef02e3f" {
		t.Fatalf("NTOWFv2 向量错误: %x", nt)
	}
	// login_path 校验 + 审批绑定。
	if err := (&TestAccountAuth{Protocol: "http-form", Username: "t",
		CredentialRef: "env:X", LoginPath: "https://evil.com/"}).Validate(); err == nil {
		t.Fatal("login_path 站外 URL 应拒绝")
	}
	plan := &LateralValidationPlan{Target: "127.0.0.1", TestAccount: acct}
	params := lateralParams(plan)
	if params["test_account_login_path"] != "/login" ||
		params["test_account_form_username_field"] != "u" {
		t.Fatalf("login_path/表单字段未进审批绑定: %v", params)
	}
}

// repair12LDAPSListener 自签 TLS LDAP bind 假服务端。
func repair12LDAPSListener(t *testing.T) net.Listener {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := x509.Certificate{SerialNumber: big.NewInt(1),
		Subject:   pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(key)}))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 4096)
				if _, err := conn.Read(buf); err != nil {
					return
				}
				// BindResponse success: SEQUENCE{1, [APPLICATION 1]{ENUM 0,...}}
				_, _ = conn.Write([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07,
					0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
				_, _ = conn.Read(buf)
			}(conn)
		}
	}()
	return ln
}

func repair12SSHServer(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if c.User() == "tester" && string(pw) == "s3cret" {
				return nil, nil
			}
			return nil, fmt.Errorf("bad password")
		},
	}
	cfg.AddHostKey(signer)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				sconn, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					_ = ch.Reject(ssh.UnknownChannelType, "no channels")
				}
				_ = sconn.Close()
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// repair12SMBServer 假 SMB2 服务端：协商→NTLMSSP 挑战→
// 校验 NtChallengeResponse 长度/结构后 success 或 logon failure。
func repair12SMBServer(t *testing.T, accept bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
				// NEGOTIATE response
				if _, err := smb2Recv(conn); err != nil {
					return
				}
				body := make([]byte, 64)
				binary.LittleEndian.PutUint16(body[0:], 65)
				pkt := append(smb2Header(0, 0, 0, len(body)), body...)
				if err := smb2Send(conn, pkt); err != nil {
					return
				}
				// SESSION_SETUP type1 -> challenge
				if _, err := smb2Recv(conn); err != nil {
					return
				}
				ti := []byte{2, 0, 8, 0}
				ti = append(ti, utf16le("CORP")...)
				ti = append(ti, 0, 0, 0, 0)
				chal := make([]byte, 56)
				copy(chal, "NTLMSSP\x00")
				binary.LittleEndian.PutUint32(chal[8:], 2)
				copy(chal[24:32], []byte{1, 2, 3, 4, 5, 6, 7, 8})
				binary.LittleEndian.PutUint16(chal[40:], uint16(len(ti)))
				binary.LittleEndian.PutUint16(chal[42:], uint16(len(ti)))
				binary.LittleEndian.PutUint32(chal[44:], 56)
				chal = append(chal, ti...)
				sbody := make([]byte, 8)
				binary.LittleEndian.PutUint16(sbody[0:], 9)
				binary.LittleEndian.PutUint16(sbody[4:], uint16(64+8))
				binary.LittleEndian.PutUint16(sbody[6:], uint16(len(chal)))
				pkt = append(smb2Header(1, 1, 0x1122334455667788, 0), sbody...)
				binary.LittleEndian.PutUint32(pkt[8:12], 0xc0000016)
				pkt = append(pkt, chal...)
				if err := smb2Send(conn, pkt); err != nil {
					return
				}
				// SESSION_SETUP type3
				req, err := smb2Recv(conn)
				if err != nil {
					return
				}
				blob := smbSecurityBuffer(req, 64+12)
				// 校验 authenticate 结构与 NT 响应非空。
				ok := accept && len(blob) > 64 &&
					string(blob[:8]) == "NTLMSSP\x00"
				pkt = append(smb2Header(1, 2, 0x1122334455667788, 0), sbody...)
				if !ok {
					binary.LittleEndian.PutUint32(pkt[8:12], 0xc000006d)
				}
				_ = smb2Send(conn, pkt)
			}(conn)
		}
	}()
	return ln.Addr().String()
}

// 中低：流水线去重/截断回告/档案校验/上限可配/OpenAPI。
func TestRepair12MediumLow(t *testing.T) {
	// 工具输出截断回告。
	ts := NewToolSystem(NewToolRegistry())
	ts.MaxOutput = 10
	out, truncated, n := ts.capOutputReport(strings.Repeat("x", 100))
	if !truncated || n != 100 || !strings.Contains(out, "[truncated]") {
		t.Fatalf("截断回告失败: %q %v %d", out, truncated, n)
	}
	// 上限可配。
	env := func(k string) string {
		return map[string]string{
			"ARTEX_NEXT_MAX_ADVICE":           "30",
			"ARTEX_NEXT_MAX_FOLLOWUP_PER_RUN": "9",
			"ARTEX_NEXT_TOOL_MAX_OUTPUT":      "1024",
		}[k]
	}
	if MaxAdviceFromEnv(env) != 30 || MaxFollowupPerRunFromEnv(env) != 9 ||
		ToolMaxOutputFromEnv(env) != 1024 {
		t.Fatal("上限 env 可配失败")
	}
	if MaxAdviceFromEnv(func(string) string { return "bad" }) != 12 {
		t.Fatal("上限无效值应回默认")
	}
	// 批准档案校验：篡改 plan/明文凭据/无绑定 approved 拒绝。
	ctx := context.Background()
	src := NewApprovalManager(nil)
	rec, _ := src.SubmitPlan(ctx, "t1", PlanTask{TaskID: "p1", Tool: "bash",
		Target: "api.example.com", RiskLevel: "HIGH",
		Parameters: map[string]any{"detail_hash": "abc"}}, "tester")
	_, _ = src.Decide(ctx, rec.ID, true, "admin", "ok")
	arc := src.ExportApprovals(ctx)
	if err := ValidateApprovalArchive(arc); err != nil {
		t.Fatalf("合法档案应通过校验: %v", err)
	}
	tampered := arc
	cp := *arc.Approvals[0].Plan
	cp.Parameters = map[string]any{"detail_hash": "evil"}
	tampered.Approvals = append([]Approval{}, arc.Approvals...)
	tampered.Approvals[0].Plan = &cp
	if err := ValidateApprovalArchive(tampered); err == nil {
		t.Fatal("篡改 plan 档案应拒绝")
	}
	if _, _, err := NewApprovalManager(nil).ImportApprovals(ctx, tampered); err == nil {
		t.Fatal("篡改档案导入应整档拒绝")
	}
	plain := arc
	plain.Approvals = append([]Approval{}, arc.Approvals...)
	pcp := *arc.Approvals[0].Plan
	pcp.Parameters = map[string]any{"password": "hunter2"}
	plain.Approvals[0].Plan = &pcp
	plain.Approvals[0].ArgsHash = ArgsHash(pcp.Tool, pcp.Target, pcp.Parameters)
	if err := ValidateApprovalArchive(plain); err == nil {
		t.Fatal("明文凭据档案应拒绝")
	}
	// OpenAPI 新端点齐全。
	yaml := string(OpenAPIYAML())
	for _, path := range []string{"/api/next/approvals/archive",
		"/api/next/systems/discovery-max-hosts",
		"/api/next/sessions/{id}/tunnels",
		"/api/next/sessions/{id}/tunnel/forward",
		"/api/next/legacy/tasks/{id}/pipeline"} {
		if !strings.Contains(yaml, path+":") {
			t.Fatalf("OpenAPI 缺端点 %s", path)
		}
	}
	// 流水线去重：跨阶段同工具+目标+参数只执行一次并回告
	// Deduped；同工具同目标不同参数不误去重。
	tasks := NewTaskManager(nil)
	task, err := tasks.Create("t", Scope{Domains: []string{"example.com"},
		Subject: "测试单位", Record: "AUTH-1"}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	_ = tasks.Transition(task.ID, TaskRunning)
	var execCount atomic.Int32
	tools := NewToolSystem(NewToolRegistry())
	if err := tools.RegisterDef(ToolDef{
		Name: "echo_target", Category: "recon", Description: "回显",
		ExecMode: "adapter", Risk: RiskLow,
		Params: []ParamSpec{{Name: "target", Type: ParamTarget, Required: true},
			{Name: "mode", Type: ParamString}},
		Adapter: func(_ context.Context, args map[string]any) (any, []any, error) {
			execCount.Add(1)
			return map[string]any{"target": args["target"]}, nil, nil
		},
	}); err != nil {
		t.Fatal(err)
	}
	plan := func(id, mode string) PlanTask {
		return PlanTask{TaskID: id, Tool: "echo_target",
			Target: "api.example.com", RiskLevel: "LOW",
			Evidence:   []string{"ev1"},
			Parameters: map[string]any{"target": "api.example.com", "mode": mode}}
	}
	coord := NewCoordinator(tasks)
	coord.Tools = tools
	coord.Hub = NewContextHub(nil)
	_ = coord.Register(AgentAttackSurface, func(ctx context.Context, t *Task, in map[string]any) ([]AgentEvent, error) {
		return []AgentEvent{{Type: "note", EvidenceRef: "ev1"}}, nil
	})
	_ = coord.Register(AgentAdvisor, func(ctx context.Context, t *Task, in map[string]any) ([]AgentEvent, error) {
		return []AgentEvent{{Type: "intent", EvidenceRef: "ev1",
			Payload: map[string]any{"plan": plan("p-advisor", "a")}}}, nil
	})
	_ = coord.Register(AgentFollowup, func(ctx context.Context, t *Task, in map[string]any) ([]AgentEvent, error) {
		return []AgentEvent{
			{Type: "intent", EvidenceRef: "ev2",
				Payload: map[string]any{"plan": plan("p-followup", "a")}},
			{Type: "intent", EvidenceRef: "ev3",
				Payload: map[string]any{"plan": plan("p-followup2", "b")}},
		}, nil
	})
	res, err := coord.RunPipeline(ctx, task.ID, "评估", nil)
	if err != nil {
		t.Fatalf("流水线失败: %v stop=%s", err, res.StopNote)
	}
	if execCount.Load() != 2 || res.Deduped != 1 || len(res.Executions) != 2 {
		t.Fatalf("流水线去重失败: exec=%d deduped=%d executions=%+v",
			execCount.Load(), res.Deduped, res.Executions)
	}
	_ = os.Getenv
	_ = io.Discard
}
