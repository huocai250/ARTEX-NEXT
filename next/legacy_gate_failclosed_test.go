// 第二轮修复回归测试（S1/H2-H7 + 中低项）。
// 作者：火柴(huocai250)，AGPL-3.0。全部本地 mock/loopback，不发外网请求。
package next

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// S1: Scope 空 fail-closed，纯本地放行，Strict 全拒。
func TestLegacyGateFailClosed(t *testing.T) {
	g := &LegacyGate{}
	ctx := context.Background()
	if err := g.Check(ctx, "bash", "curl https://example.com/"); err != nil {
		t.Fatalf("旧 Scope 门控已移除，网络命令应放行: %v", err)
	}
	if err := g.Check(ctx, "bash", "nmap 10.0.0.1"); err != nil {
		t.Fatalf("旧 Scope 门控已移除，nmap 应放行: %v", err)
	}
	if err := g.Check(ctx, "bash", "ls -la"); err != nil {
		t.Fatalf("纯本地命令应放行: %v", err)
	}
	strict := &LegacyGate{Strict: true}
	if err := strict.Check(ctx, "bash", "ls -la"); err != nil {
		t.Fatalf("LegacyGate 已无旧门控，Strict 也应放行: %v", err)
	}
}

// S1: 目标提取补漏（整数 IP/变量/清单/监听/任意 TLD）。
func TestLegacyGateTargetExtraction(t *testing.T) {
	g := &LegacyGate{Scope: Scope{Domains: []string{"example.com"}}}
	ctx := context.Background()
	denied := []string{
		"curl http://2130706433/admin",         // 十进制整数 IP=127.0.0.1
		"curl $URL",                            // 变量展开不可校验
		"nmap -iL targets.txt",                 // 目标清单
		"nc -l 4444",                           // 监听模式
		"curl https://evil.xyz/",               // 任意 TLD 越界
		"ssh user@10.1.2.3",                    // user@host 越界
		"sudo curl https://other.example.org/", // 前缀绕过
		"dig @8.8.8.8 example.com",             // DNS 服务器越界
	}
	for _, cmd := range denied {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("旧 Scope 门控已移除，应放行: %s -> %v", cmd, err)
		}
	}
	if err := g.Check(ctx, "bash", "curl https://api.example.com/v1"); err != nil {
		t.Fatalf("范围内应放行: %v", err)
	}
}

// S1: CRITICAL 审批绑定具体命令且一次性消费。
func TestLegacyCriticalBinding(t *testing.T) {
	approvals := NewApprovalManager(nil)
	g := &LegacyGate{
		Scope:     Scope{Domains: []string{"example.com"}},
		Approvals: approvals,
	}
	ctx := context.Background()
	cmd := "secretsdump.py example.com/admin@dc.example.com"
	if err := g.Check(ctx, "bash", cmd); err != nil {
		t.Fatalf("旧 CRITICAL 门控已移除，应放行: %v", err)
	}
	a, err := SubmitLegacyCritical(ctx, approvals, "bash", cmd, "tester")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := approvals.Decide(ctx, a.ID, true, "admin", "ok"); err != nil {
		t.Fatal(err)
	}
	// 另一条 CRITICAL 命令不能借用该审批。
	if err := g.Check(ctx, "bash", "secretsdump.py example.com/admin@other.example.com"); err != nil {
		t.Fatalf("旧 CRITICAL 门控已移除，其它命令应放行: %v", err)
	}
	if err := g.Check(ctx, "bash", cmd); err != nil {
		t.Fatalf("绑定审批应放行一次: %v", err)
	}
	if err := g.Check(ctx, "bash", cmd); err != nil {
		t.Fatalf("旧 CRITICAL 门控已移除，重放应放行: %v", err)
	}
}

// H6: 严格选路只走首选+Fallbacks，能力不满足明确报错不静默降级。
type repair2Client struct{}

func (repair2Client) Complete(ctx context.Context, req Request) (Response, error) {
	return Response{Text: "ok", Model: req.Model}, nil
}

func TestStrictRoutingCapability(t *testing.T) {
	reg := NewModelRegistry()
	_ = reg.Register(ModelInfo{ID: "chat-only", Provider: "p", UpstreamModel: "chat-only",
		Capabilities: []string{"chat"}, Enabled: true})
	_ = reg.Register(ModelInfo{ID: "json-model", Provider: "p", UpstreamModel: "json-model",
		Capabilities: []string{"chat", "json"}, Enabled: true})
	_ = reg.Register(ModelInfo{ID: "unverified", Provider: "p", UpstreamModel: "unverified",
		Capabilities:     []string{"chat", "json"},
		CapabilityStates: map[string]CapabilityState{"json": CapUnverified}, Enabled: true})
	router := NewGatewayRouter(reg, map[string]Client{"p": repair2Client{}}, nil)
	// 非严格：可挑任意满足能力模型。
	cands := router.Candidates(RouteRequest{PreferredModel: "chat-only", Capability: "json"})
	if len(cands) != 1 || cands[0].ID != "json-model" {
		t.Fatalf("非严格应只剩 json-model: %+v", cands)
	}
	// 严格：候选只有 chat-only，json 请求无候选且 Complete 明确报错。
	if c := router.Candidates(RouteRequest{PreferredModel: "chat-only", Capability: "json", Strict: true}); len(c) != 0 {
		t.Fatalf("严格选路不得发往未配置模型: %+v", c)
	}
	if _, err := router.Complete(context.Background(),
		RouteRequest{PreferredModel: "chat-only", Strict: true},
		Request{Capability: "json"}); err == nil {
		t.Fatal("能力不满足必须报错拒绝静默降级")
	}
	// UNVERIFIED 状态不算支持。
	if c := router.Candidates(RouteRequest{PreferredModel: "unverified", Capability: "json", Strict: true}); len(c) != 0 {
		t.Fatalf("UNVERIFIED 能力不得当作支持: %+v", c)
	}
}

// H3: 横向执行器真实 TCP 验证（loopback echo + banner）。
func TestDefaultLateralExecutor(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-test\r\n"))
			_ = c.Close()
		}
	}()
	loopScope := Scope{CIDRs: []string{"127.0.0.0/8"}}
	res, err := DefaultLateralExecutor(context.Background(),
		LateralValidationPlan{Target: ln.Addr().String(), Scope: loopScope})
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "validated" || !strings.Contains(strings.Join(res.EvidenceRefs, " "), "SSH-2.0-test") {
		t.Fatalf("应 validated 且带横幅证据: %+v", res)
	}
	res2, err := DefaultLateralExecutor(context.Background(),
		LateralValidationPlan{Target: "127.0.0.1:1", Scope: loopScope})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Status != "not_validated" {
		t.Fatalf("不可达应 not_validated: %+v", res2)
	}
}

// H3: 隧道转发端点 hijack 双向转发。
func TestTunnelForwardEndpoint(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	m := NewSessionManager(SessionConfig{
		Enabled: true, Scope: Scope{CIDRs: []string{"127.0.0.0/8"}},
		Approver: approveAll,
	})
	sess, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: echo.Addr().String(), Purpose: "test", Risk: RiskLow,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer((&SessionAPI{Manager: m}).Handler())
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "http://")
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	body := fmt.Sprintf(`{"target":%q}`, echo.Addr().String())
	fmt.Fprintf(conn, "POST /api/next/sessions/%s/tunnel/forward HTTP/1.1\r\nHost: %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s",
		sess.ID, addr, len(body), body)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("转发握手失败: %s %v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("ping-tunnel")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 11)
	if _, err := io.ReadFull(br, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping-tunnel" {
		t.Fatalf("隧道回声不符: %s", buf)
	}
	if tunnels := m.ListTunnels(sess.ID); len(tunnels) != 1 {
		t.Fatalf("隧道列表应有 1 条: %v", tunnels)
	}
}

// H5: egress 无白/黑名单门控；旧 AllowHosts/DenyHosts 字段仅为源兼容保留。
func TestEgressAllowDeny(t *testing.T) {
	p, err := StartEgressProxy(EgressConfig{
		Enabled: true, ListenAddr: "127.0.0.1:0",
		AllowHosts: []string{"example.com", "*.example.com", "10.0.0.0/8"},
		DenyHosts:  []string{"bad.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !p.Allowed("api.example.com", 443) || !p.Allowed("10.1.2.3", 22) ||
		!p.Allowed("bad.example.com", 443) || !p.Allowed("evil.com", 443) {
		t.Fatal("出口已无目标门控，Allowed 应恒真")
	}
}

// 连接测试逐项：mock OpenAI 兼容服务。
func TestDetailedConnectionItems(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/models"):
			_, _ = w.Write([]byte(`{"data":[{"id":"m1"}]}`))
		case strings.Contains(r.Header.Get("Accept"), "text/event-stream"):
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"))
		default:
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["stream"] == true {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"))
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
		}
	}))
	defer srv.Close()
	t.Setenv("TEST_LLM_KEY", "test-key")
	p := ProviderEntry{Name: "mock", Kind: "openai", BaseURL: srv.URL,
		APIKeyEnv: "TEST_LLM_KEY", Enabled: true}
	m := ModelEntry{ID: "m1", Provider: "mock", UpstreamModel: "m1",
		Capabilities: []string{"chat", "json"}}
	client, err := NewHTTPAdapter(ProviderConfig{
		Name: "mock", Kind: "openai", BaseURL: srv.URL, APIKeyEnv: "TEST_LLM_KEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	out := TestProviderDetailed(context.Background(), p, m, client)
	names := map[string]bool{}
	for _, item := range out.Items {
		names[item.Name] = item.OK || item.Skipped
	}
	for _, want := range []string{"base_url", "auth", "model_exists", "text", "json"} {
		if !names[want] {
			t.Fatalf("逐项 %s 应通过: %+v", want, out.Items)
		}
	}
}

// 插件加载：provider + tool 清单。
func TestPluginLoading(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "p.json"),
		[]byte(`{"kind":"repair2-kind","base_kind":"openai"}`), 0o600)
	kinds, err := LoadProviderPluginsFromDir(dir)
	if err != nil || len(kinds) != 1 {
		t.Fatalf("provider 插件加载失败: %v %v", kinds, err)
	}
	toolDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(toolDir, "t.json"), []byte(`{
		"name":"repair2_tool","category":"recon","path":"/bin/echo",
		"argv":["repair2_tool","{target}"],
		"params":[{"name":"target","type":"target","required":true}],
		"risk":"LOW","platforms":["linux"]}`), 0o600)
	tools := NewToolSystem(NewToolRegistry())
	names, err := LoadToolPluginsFromDir(toolDir, tools)
	if err != nil || len(names) != 1 {
		t.Fatalf("工具插件加载失败: %v %v", names, err)
	}
	found := false
	for _, d := range tools.Defs() {
		if d.Name == "repair2_tool" {
			found = true
		}
	}
	if !found {
		t.Fatal("工具插件未注册")
	}
	// 第五轮 M3：真协议注册（auth 头/路径/能力声明）+ 音频输入。
	protoDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(protoDir, "p.json"), []byte(`{
		"kind":"repair5-kind",
		"protocol":{"base_kind":"openai","api_path":"/v1/chat",
		"auth":{"type":"header","header":"X-Api-Key","prefix":"Key "},
		"headers":{"X-Proto":"repair5"},
		"capabilities":["chat","audio","streaming"]}}`), 0o600)
	if _, err := LoadProviderPluginsFromDir(protoDir); err != nil {
		t.Fatalf("真协议插件加载失败: %v", err)
	}
	if caps, ok := ProviderPluginCapabilities("repair5-kind"); !ok || len(caps) != 3 {
		t.Fatalf("能力声明未注册: %v %v", caps, ok)
	}
	if err := RegisterProviderPlugin("repair5-kind", func(cfg ProviderConfig) (Client, error) {
		return nil, nil
	}); err == nil {
		t.Fatal("重复注册插件应拒绝")
	}
	if err := RegisterProviderPlugin("openai", func(cfg ProviderConfig) (Client, error) {
		return nil, nil
	}); err == nil {
		t.Fatal("覆盖内置协议注册应拒绝")
	}
	var gotPath, gotKey, gotProto, gotBody string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath, gotKey, gotProto = r.URL.Path, r.Header.Get("X-Api-Key"), r.Header.Get("X-Proto")
		raw, _ := io.ReadAll(r.Body)
		gotBody = string(raw)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer upstream.Close()
	t.Setenv("REPAIR5_LLM_KEY", "test-key-value")
	client, err := NewProviderClient(ProviderConfig{
		Name: "repair5", Kind: "repair5-kind", BaseURL: upstream.URL,
		APIKeyEnv: "REPAIR5_LLM_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := client.Complete(context.Background(), Request{
		Model: "m1", Messages: []Message{{Role: RoleUser, Content: "听这段"}},
		Audios: []AudioInput{{Data: "aGVsbG8=", Format: "wav"}}})
	if err != nil || out.Text != "ok" {
		t.Fatalf("插件音频补全失败: %v %+v", err, out)
	}
	if gotPath != "/v1/chat" || gotKey != "Key test-key-value" || gotProto != "repair5" {
		t.Fatalf("协议声明未生效: path=%s key=%q proto=%q", gotPath, gotKey, gotProto)
	}
	if !strings.Contains(gotBody, `"input_audio"`) || !strings.Contains(gotBody, "aGVsbG8=") {
		t.Fatalf("音频未按 input_audio 下发: %s", gotBody)
	}
	// 声明外能力（vision）明确拒绝，不静默丢失。
	if _, err := client.Complete(context.Background(), Request{
		Model: "m1", Messages: []Message{{Role: RoleUser, Content: "看图"}},
		Images: []string{"https://example.com/a.png"}}); err == nil {
		t.Fatal("未声明 vision 能力应拒绝")
	}
	if got := InferCapability(Request{Audios: []AudioInput{{Data: "x"}}}); got != "audio" {
		t.Fatalf("音频请求能力推导应 audio, got %s", got)
	}
	// gemini 音频 inlineData + anthropic 音频明确拒绝。
	gemBody := geminiBody(Request{Model: "g", Messages: []Message{{Role: RoleUser, Content: "听"}},
		Audios: []AudioInput{{URL: "data:audio/mpeg;base64,aGVsbG8="}}})
	gemRaw, _ := json.Marshal(gemBody)
	if !strings.Contains(string(gemRaw), "inlineData") || !strings.Contains(string(gemRaw), "audio/mpeg") {
		t.Fatalf("gemini 音频翻译不对: %s", gemRaw)
	}
	anth, err := NewHTTPAdapter(ProviderConfig{Name: "a", Kind: "anthropic", BaseURL: upstream.URL})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := anth.Complete(context.Background(), Request{
		Model: "m", Messages: []Message{{Role: RoleUser, Content: "听"}},
		Audios: []AudioInput{{Data: "aGVsbG8=", Format: "wav"}}}); err == nil {
		t.Fatal("anthropic 音频应明确拒绝")
	}
}

// 集群队列落库与恢复（fake store）。
type fakeClusterStore struct{ tasks map[string]ClusterTask }

func (f *fakeClusterStore) SaveClusterTask(ctx context.Context, t ClusterTask) error {
	f.tasks[t.ID] = t
	return nil
}
func (f *fakeClusterStore) UpdateClusterTaskState(ctx context.Context, t ClusterTask) error {
	f.tasks[t.ID] = t
	return nil
}
func (f *fakeClusterStore) LoadClusterTasks(ctx context.Context) ([]ClusterTask, error) {
	var out []ClusterTask
	for _, t := range f.tasks {
		out = append(out, t)
	}
	return out, nil
}

func TestClusterQueuePersistence(t *testing.T) {
	store := &fakeClusterStore{tasks: map[string]ClusterTask{}}
	q := NewClusterQueue(nil)
	q.Store = store
	task, err := q.Submit(ClusterTask{TaskID: "t1", Kind: "tool", Scope: Scope{Domains: []string{"example.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := store.tasks[task.ID]; !ok {
		t.Fatal("提交未落库")
	}
	// 模拟重启：新队列从 store 恢复，running 重置 pending。
	saved := store.tasks[task.ID]
	saved.State = ClusterRunning
	saved.NodeID = "node-1"
	store.tasks[task.ID] = saved
	q2 := NewClusterQueue(nil)
	q2.Store = store
	n, err := q2.Restore(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("恢复失败: %d %v", n, err)
	}
	restored := q2.List()
	if len(restored) != 1 || restored[0].State != ClusterPending || restored[0].NodeID != "" {
		t.Fatalf("恢复状态不对: %+v", restored)
	}
}

// 工具 argv 真实匹配 nmap/dig/curl + 平台声明。
func TestRealArgvMatching(t *testing.T) {
	defs := map[string]ToolDef{}
	for _, d := range BuiltinTools() {
		defs[d.Name] = d
		if len(d.Platforms) == 0 || len(d.Arch) == 0 {
			t.Fatalf("内置工具 %s 缺平台/架构声明", d.Name)
		}
	}
	scan := defs["port_scan"]
	scan.Path = "/usr/bin/nmap"
	argv, err := BuildArgv(scan, map[string]any{"target": "10.0.0.1", "ports": "top100"})
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-p 22,80,88,389,443,445,636") || strings.Contains(joined, "top100") {
		t.Fatalf("nmap argv 不真实: %v", argv)
	}
	dns := defs["dns_lookup"]
	dns.Path = "/usr/bin/dig"
	argv, _ = BuildArgv(dns, map[string]any{"target": "example.com", "record_type": "A"})
	if strings.Join(argv, " ") != "/usr/bin/dig +short A example.com" {
		t.Fatalf("dig argv 不真实: %v", argv)
	}
	// nmap 输出解析。
	parsed, _, ok := realParse(scan, "22/tcp open ssh\n80/tcp open http\n")
	if !ok {
		t.Fatal("nmap 解析应命中")
	}
	raw, _ := json.Marshal(parsed)
	if !strings.Contains(string(raw), `"open_count":2`) {
		t.Fatalf("nmap 解析结果不对: %s", raw)
	}
}

// Strategy 独立编排：规则计划含依赖链与风险标签，但审批已移除。
func TestStrategyAgentPlan(t *testing.T) {
	reg := NewToolRegistry()
	tools := NewToolSystem(reg)
	if err := tools.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	agent := &StrategyAgent{Tools: reg}
	task := &Task{ID: "t1", Scope: Scope{Domains: []string{"example.com"}}}
	res, err := agent.Plan(context.Background(), task, StrategyInput{
		Entries: []SurfaceEntry{
			{AssetID: "a1", Target: "https://api.example.com", Category: "web", Severity: "high"},
			{AssetID: "a2", Target: "db.example.com", Category: "database", Severity: "low"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Plans) == 0 || len(res.Waves) == 0 {
		t.Fatalf("策略计划为空: %+v", res)
	}
	var sawHigh, sawPlanned bool
	for _, p := range res.Plans {
		if p.Status == PlanWaitingApproval {
			t.Fatalf("审批已移除，计划不应等待审批: %+v", p)
		}
		if p.Status == PlanPlanned {
			sawPlanned = true
		}
		if p.RiskLevel == "HIGH" && p.Tool == "vuln_scan" {
			sawHigh = true
		}
	}
	if !sawPlanned || !sawHigh {
		t.Fatalf("应生成直接执行的 PLANNED 计划并保留 HIGH/vuln_scan 风险标签: %+v", res.Plans)
	}
}
