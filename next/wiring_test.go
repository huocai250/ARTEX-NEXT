// 后端全接线测试（作者：火柴(huocai250)，AGPL-3.0）。
package next

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// 1/2/5: 默认 DeepSeek 配置、Key 只存变量名、价格非 0、Assignment 路由。
func TestDefaultLLMConfigAndStack(t *testing.T) {
	cfg := DefaultLLMConfig(func(k string) string {
		if k == "DEEPSEEK_API_KEY" {
			return "sk-test-real-key-123456"
		}
		return ""
	})
	if cfg.DefaultModel != "deepseek-v4.1-flash" {
		t.Fatalf("默认模型应 DeepSeek V4.1 Flash: %s", cfg.DefaultModel)
	}
	if cfg.Providers[0].APIKeyEnv != "DEEPSEEK_API_KEY" {
		t.Fatalf("Key 应只存环境变量名: %+v", cfg.Providers[0])
	}
	if cfg.Models[0].InputPricePerM <= 0 || cfg.Models[0].OutputPricePerM <= 0 {
		t.Fatal("价格表不应为 0")
	}
	if len(cfg.Assignments) < 8 {
		t.Fatalf("八个 Agent 应有 Assignment: %d", len(cfg.Assignments))
	}
	// 真实 Key 填进 api_key_env 应被拒。
	bad := cfg
	bad.Providers = append([]ProviderEntry(nil), cfg.Providers...)
	bad.Providers[0].APIKeyEnv = "sk-secret123"
	if err := bad.Validate(); err == nil {
		t.Fatal("真实 Key 不得存入配置")
	}
	usage := NewUsageTracker()
	stack, err := BuildLLMStack(cfg, usage, nil, FuncClient(
		func(ctx context.Context, r Request) (Response, error) {
			return Response{Text: "ok", Usage: Usage{InputTokens: 10, OutputTokens: 5}}, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	// 默认 provider 无 Key 时请求失败 -> 故障转移到 llmpool 兜底。
	// 用不可达 BaseURL 避免真实外网。
	cfg2 := cfg
	cfg2.Providers = append([]ProviderEntry(nil), cfg.Providers...)
	cfg2.Providers[0].BaseURL = "http://127.0.0.1:1/v1"
	cfg2.Providers[0].TimeoutSec = 2
	stack2, err := BuildLLMStack(cfg2, usage, nil, FuncClient(
		func(ctx context.Context, r Request) (Response, error) {
			return Response{Text: "fallback", Usage: Usage{InputTokens: 10, OutputTokens: 5}}, nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	_ = stack
	resp, err := stack2.AgentClient(AgentAdvisor).Complete(context.Background(),
		Request{TaskID: "t1", Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if err != nil || resp.Text != "fallback" {
		t.Fatalf("Assignment 路由+故障转移失败: %+v %v", resp, err)
	}
	sum := usage.Summary("t1")
	if sum.Calls < 2 {
		t.Fatalf("成功+失败都应记账: %+v", sum)
	}
}

// 14: Provider 重试（瞬时）与永久错误不重试、并发门。
func TestProviderRetryAndConcurrency(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"busy"}`))
			return
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`))
	}))
	defer srv.Close()
	old := retrySleep
	retrySleep = func(ctx context.Context, d time.Duration) error { return nil }
	defer func() { retrySleep = old }()
	adapter, err := NewHTTPAdapter(ProviderConfig{
		Name: "t", Kind: "openai", BaseURL: srv.URL, MaxRetries: 3, MaxConcurrent: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := adapter.Complete(context.Background(), Request{
		Model: "m", Messages: []Message{{Role: RoleUser, Content: "hi"}}})
	if err != nil || resp.Text != "ok" || resp.RetryCount != 2 {
		t.Fatalf("重试应成功: %+v %v calls=%d", resp, err, calls.Load())
	}
	// 401 永久错误不重试。
	var authCalls atomic.Int32
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authCalls.Add(1)
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
	}))
	defer srv2.Close()
	adapter2, _ := NewHTTPAdapter(ProviderConfig{
		Name: "t2", Kind: "openai", BaseURL: srv2.URL, MaxRetries: 3,
	})
	if _, err := adapter2.Complete(context.Background(), Request{
		Model: "m", Messages: []Message{{Role: RoleUser, Content: "hi"}}}); err == nil {
		t.Fatal("401 应失败")
	}
	if authCalls.Load() != 1 {
		t.Fatalf("永久错误不应重试，calls=%d", authCalls.Load())
	}
}

// 2: LLM 管理中心 API 配置持久化 + 真实连接测试（本地 httptest 上游）。
func TestLLMAdminAPI(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"pong"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer upstream.Close()
	store := &MemoryLLMConfigStore{}
	usage := NewUsageTracker()
	cfg := LLMConfig{
		Providers: []ProviderEntry{{Name: "local", Kind: "openai", BaseURL: upstream.URL, Enabled: true}},
		Models: []ModelEntry{{ID: "m1", Provider: "local", UpstreamModel: "m1",
			InputPricePerM: 1, OutputPricePerM: 2, Enabled: true}},
		DefaultModel: "m1",
	}
	stack, err := BuildLLMStack(cfg, usage, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	changed := false
	api := &LLMAdminAPI{Stack: stack, Store: store, Usage: usage,
		OnChange: func(*LLMStack) { changed = true }}
	h := api.Handler()
	body := `{"providers":[{"name":"local","kind":"openai","base_url":"` + upstream.URL + `","enabled":true}],` +
		`"models":[{"id":"m1","provider":"local","upstream_model":"m1","input_price_per_m":1,"output_price_per_m":2,"enabled":true}],"default_model":"m1"}`
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/next/llm/config", strings.NewReader(body)))
	if rec.Code != http.StatusOK || !changed {
		t.Fatalf("保存配置失败: %d %s", rec.Code, rec.Body.String())
	}
	if _, ok, _ := store.LoadLLMConfig(context.Background()); !ok {
		t.Fatal("配置应持久化")
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/llm/test",
		strings.NewReader(`{"provider":"local","model":"m1"}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":true`) {
		t.Fatalf("真实连接测试应成功: %d %s", rec.Code, rec.Body.String())
	}
}

// 3/6: Coordinator 闭环 + Evidence/Review/Report + 审批流转。
func TestPipelineClosedLoopAndApprovals(t *testing.T) {
	tasks := NewTaskManager(nil)
	task, err := tasks.Create("t", Scope{Domains: []string{"example.com"}}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	_ = tasks.Transition(task.ID, TaskRunning)
	hub := NewContextHub(nil)
	approvals := NewApprovalManager(nil)
	coord := NewCoordinator(tasks)
	coord.Hub = hub
	coord.Approvals = approvals
	surface := &AttackSurface{} // 无 LLM 规则降级
	advisor := &Advisor{}
	followup := &Followup{Enabled: true}
	_ = coord.Register(AgentAttackSurface, surface.Handler())
	_ = coord.Register(AgentAdvisor, advisor.Handler())
	_ = coord.Register(AgentFollowup, followup.Handler())
	_ = coord.Register(AgentEvidence, (&EvidenceAgent{}).Handler())
	_ = coord.Register(AgentReview, (&ReviewAgent{}).Handler())
	_ = coord.Register(AgentReport, (&ReportAgent{}).Handler())

	res, err := coord.RunPipeline(context.Background(), task.ID, "评估 example.com",
		[]Asset{{ID: "a1", Kind: AssetLogin, Target: "login.example.com", Evidence: "ev1"}})
	if err != nil {
		t.Fatalf("闭环应跑完: %v stop=%s", err, res.StopNote)
	}
	if len(res.Stages) != 3 || len(res.Shared.Entries) == 0 || len(res.Shared.Advice) == 0 {
		t.Fatalf("共享上下文未闭环喂数: stages=%v shared=%+v", res.Stages, res.Shared)
	}
	// LOW/MEDIUM 续跳不再卡审批（H2）；HIGH 参谋建议应自动进审批队列：
	// 以 high 严重度条目再跑一轮参谋验证。
	if _, err := coord.Dispatch(context.Background(), task.ID, AgentAdvisor, map[string]any{
		"objective": "评估 example.com",
		"entries": []SurfaceEntry{{ID: "e-high", AssetID: "a1", Category: "auth",
			Title: "登录入口高风险", Severity: "high", Confidence: ConfSuspected,
			EvidenceRef: "ev1"}},
	}); err != nil {
		t.Fatal(err)
	}
	pending := approvals.List(context.Background(), task.ID, "pending")
	if len(pending) == 0 {
		t.Fatal("待审批计划应自动提交审批")
	}
	// 批准后可执行判定。
	decided, err := approvals.Decide(context.Background(), pending[0].ID, true, "alice", "ok")
	if err != nil || decided.Status != "approved" || decided.Plan.Status != PlanPlanned {
		t.Fatalf("批准流转失败: %+v %v", decided, err)
	}
	if !approvals.IsApproved(decided.ID, decided.PlanID) {
		t.Fatal("批准后 IsApproved 应为真")
	}
	// 第六轮 H2：Approver 绑定工具/目标/参数/任务/风险，须带全。
	boundArgs := map[string]any{"_approval_id": decided.ID, "_task_id": task.ID,
		"_target": decided.Plan.Target}
	for k, v := range decided.Plan.Parameters {
		boundArgs[k] = v
	}
	ok, err := approvals.Approver()(context.Background(), decided.Plan.Tool, RiskHigh, boundArgs)
	if err != nil || !ok {
		t.Fatalf("Approver 应放行已批准: %v %v", ok, err)
	}
	if _, err := approvals.Approver()(context.Background(), "vuln_scan", RiskHigh,
		map[string]any{}); err == nil {
		t.Fatal("无审批记录应拒绝")
	}
	// Evidence/Review/Report 经 Dispatch。
	for _, kind := range []AgentKind{AgentEvidence, AgentReview, AgentReport} {
		events, err := coord.Dispatch(context.Background(), task.ID, kind, map[string]any{})
		if err != nil || len(events) == 0 {
			t.Fatalf("%s Dispatch 失败: %v", kind, err)
		}
	}
}

// 4: Prompt 模板填实 + 渲染。
func TestPromptTemplatesFilled(t *testing.T) {
	pm := NewPromptManager()
	pm.RegisterDefaults()
	loaded, err := LoadPromptDir(pm, "../prompts")
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded) != 8 {
		t.Fatalf("应加载 8 个模板: %v", loaded)
	}
	for _, name := range PromptNames {
		out, err := pm.Render(name, 0, PromptData{
			Title: "T", Scope: "example.com", Evidence: "ev1", Input: "{}", Objective: "O"})
		if err != nil || len(out) < 100 {
			t.Fatalf("模板 %s 应填实可渲染: len=%d err=%v", name, len(out), err)
		}
	}
}

// 7: 探测门控（默认关/范围/限速）+ 默认探测本地服务。
func TestProbeGatingAndDefault(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	attrs, err := DefaultProbe(WithToolScope(context.Background(),
		Scope{CIDRs: []string{"127.0.0.0/8"}}),
		Asset{ID: "a", Target: "127.0.0.1:" + port, Evidence: "e"})
	if err != nil || !strings.Contains(attrs["open_ports"], port) {
		t.Fatalf("默认探测应识别开放端口: %v %v", attrs, err)
	}
	if !ProbeEnabledFromEnv(func(string) string { return "" }) {
		t.Fatal("探测默认应开（第九轮 M2）")
	}
	if ProbeEnabledFromEnv(func(string) string { return "off" }) {
		t.Fatal("探测 =off 应关")
	}
	// AttackSurface 探测未开启时不调用 Probe。
	called := false
	surface := &AttackSurface{Probe: func(ctx context.Context, a Asset) (map[string]string, error) {
		called = true
		return map[string]string{"x": "y"}, nil
	}}
	task := &Task{ID: "t", State: TaskRunning, Scope: Scope{Domains: []string{"example.com"}}}
	if _, err := surface.Analyze(context.Background(), task,
		[]Asset{{ID: "a1", Kind: AssetWeb, Target: "www.example.com", Evidence: "e1"}}); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("探测未开启不应调用 Probe")
	}
	surface.ProbeEnabled = true
	if _, err := surface.Analyze(context.Background(), task,
		[]Asset{{ID: "a1", Kind: AssetWeb, Target: "www.example.com", Evidence: "e1"}}); err != nil {
		t.Fatal(err)
	}
	if !called {
		t.Fatal("探测开启后应调用 Probe")
	}
}

// 8/13: 续跳开关、深度防绕过、指纹归一化。
func TestFollowupDepthAndFingerprint(t *testing.T) {
	if Fingerprint("HTTPS://A.Example.COM:443/", " 复核  影响面 ", "Vuln_Scan", []string{"E1"}) !=
		Fingerprint("a.example.com", "复核 影响面", "vuln_scan", []string{"e1"}) {
		t.Fatal("指纹归一化应防大小写/协议/端口绕过")
	}
	f := &Followup{MaxDepth: 1}
	task := &Task{ID: "t-depth", State: TaskRunning, Scope: Scope{Domains: []string{"example.com"}}}
	in := FollowupInput{Depth: 0, Findings: []Finding{
		{ID: "f1", Title: "x", Target: "a.example.com", EvidenceRef: "e1"}}}
	if !f.IsEnabled() {
		t.Fatal("续跳应默认开启（第六轮）")
	}
	f.SetEnabled(false)
	if _, err := f.Run(context.Background(), task, in); !errors.Is(err, ErrFollowupDisabled) {
		t.Fatalf("显式关闭应拒绝: %v", err)
	}
	f.SetEnabled(true)
	res, err := f.Run(context.Background(), task, in)
	if err != nil || len(res.Tasks) == 0 {
		t.Fatalf("开启后应生成: %+v %v", res, err)
	}
	// 输入 depth 重置为 0 不能绕过深度上限（服务端已记录深度 1）。
	res2, err := f.Run(context.Background(), task, FollowupInput{Depth: 0, Findings: []Finding{
		{ID: "f2", Title: "y", Target: "b.example.com", EvidenceRef: "e2"}}})
	if err != nil {
		t.Fatal(err)
	}
	if res2.StopReason == "" || len(res2.Tasks) != 0 {
		t.Fatalf("深度上限应生效: %+v", res2)
	}
}

// 9/13: 横向恒 HIGH、凭据会话恒 HIGH、隧道跨目标审批。
func TestSessionRiskFloors(t *testing.T) {
	m := NewSessionManager(SessionConfig{
		Enabled: true, Scope: Scope{Domains: []string{"example.com"}},
		Approver: approveAll,
	})
	s, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: "host.example.com", Purpose: "p", Risk: RiskLow})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := m.GenerateLateralValidationPlan(context.Background(), PlanLateralRequest{
		SessionID: s.ID, Target: "other.example.com", Purpose: "p",
		EvidenceRefs: []string{"e1"}, Risk: RiskMedium})
	if err != nil {
		t.Fatal(err)
	}
	if plan.Risk != RiskHigh {
		t.Fatalf("横向自报 MEDIUM 应提升 HIGH: %v", plan.Risk)
	}
	// 无审批记录执行应拒。
	if _, err := m.ExecuteLateralValidation(context.Background(), plan.ID, ""); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("横向无审批应拒: %v", err)
	}
	// 凭据会话自报 LOW 提升 HIGH，无审批记录拒。
	if _, err := m.CreateSession(context.Background(), CreateSessionRequest{
		Target: "host.example.com", Purpose: "p", Risk: RiskLow,
		CredentialRef: "ref://vault/x"}); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("凭据会话应恒 HIGH 需审批: %v", err)
	}
	// 隧道跨目标：低风险会话无 ApprovedBy 应拒（不拨号）。
	called := false
	dialer := func(ctx context.Context, network, address string) (net.Conn, error) {
		called = true
		c1, _ := net.Pipe()
		return c1, nil
	}
	if _, err := m.OpenTunnel(context.Background(), s.ID, "other.example.com:22", dialer); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("隧道跨目标应需审批: %v", err)
	}
	if called {
		t.Fatal("未审批不得拨号")
	}
}

// 10/14: 工具 Path 环境变量、适配器真实执行、审计失败不执行、参数默认值。
func TestToolWiring(t *testing.T) {
	sys := NewToolSystem(nil)
	env := func(k string) string {
		if k == "ARTEX_NEXT_TOOL_VULN_SCAN_PATH" {
			return "/bin/echo"
		}
		return ""
	}
	if err := sys.RegisterBuiltinsFromEnv(env); err != nil {
		t.Fatal(err)
	}
	d, _ := sys.def("vuln_scan")
	if d.Path != "/bin/echo" {
		t.Fatalf("Path 环境变量应被消费: %q", d.Path)
	}
	if ok, _ := sys.Health("dns_lookup"); !ok {
		t.Fatal("适配器工具应 healthy")
	}
	// 参数默认值校验：port_scan 默认 top100 合法。
	pd, _ := sys.def("port_scan")
	clean, err := ValidateArgs(pd, map[string]any{"target": "a.example.com"})
	if err != nil || clean["ports"] != "top100" {
		t.Fatalf("默认值应通过校验: %v %v", clean, err)
	}
	ports, err := parsePorts("top100")
	if err != nil || len(ports) == 0 {
		t.Fatalf("top100 应展开: %v %v", ports, err)
	}
	// 适配器真实执行（本地端口扫描）。
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	task := &Task{ID: "t-tool", State: TaskRunning, Scope: Scope{CIDRs: []string{"127.0.0.0/8"}}}
	res, err := sys.ExecuteSuggestion(context.Background(), task, ToolSuggestion{
		Source: "manual", Tool: "port_scan", Target: "127.0.0.1",
		Args: map[string]any{"ports": port}, EvidenceRefs: []string{"e1"}})
	if err != nil || res.ExecutionStatus != "ok" {
		t.Fatalf("适配器应真实执行: %+v %v", res, err)
	}
	// 审计失败不执行。
	sys2 := NewToolSystem(nil)
	_ = sys2.RegisterBuiltins()
	sys2.Audit = failingAudit{}
	res, err = sys2.ExecuteSuggestion(context.Background(), task, ToolSuggestion{
		Source: "manual", Tool: "port_scan", Target: "127.0.0.1",
		Args: map[string]any{"ports": port}, EvidenceRefs: []string{"e1"}})
	if err == nil || res.ExecutionStatus != "denied" {
		t.Fatalf("审计失败应拒绝执行: %+v %v", res, err)
	}
}

type failingAudit struct{}

func (failingAudit) SaveToolAudit(ctx context.Context, rec ToolAuditRecord) error {
	return errors.New("db down")
}

// 11: 授权模型排除/时间窗/测试类型/紧急停止。
func TestScopeAuthorizationModel(t *testing.T) {
	scope := Scope{
		Domains: []string{"example.com"}, Subject: "客户A", Record: "HT-1",
		ExcludedDomains:    []string{"pay.example.com"},
		AllowedTestTypes:   []string{"recon"},
		ForbiddenTestTypes: []string{"vuln"},
		WindowStart:        time.Now().Add(-time.Hour),
		WindowEnd:          time.Now().Add(time.Hour),
	}
	if !scope.Allows("www.example.com") || scope.Allows("pay.example.com") ||
		scope.Allows("a.pay.example.com") {
		t.Fatal("排除名单应优先于允许名单")
	}
	if scope.AllowsTestType("vuln") || !scope.AllowsTestType("recon") ||
		scope.AllowsTestType("audit") {
		t.Fatal("测试类型允许/禁止校验错误")
	}
	past := scope
	past.WindowEnd = time.Now().Add(-time.Minute)
	if past.Allows("www.example.com") {
		t.Fatal("时间窗外应拒绝")
	}
	StopEmergency(scope.stopID())
	defer ResumeEmergency(scope.stopID())
	if scope.Allows("www.example.com") {
		t.Fatal("紧急停止后应全拒")
	}
	if err := scope.CheckExecution("www.example.com", "recon", time.Now()); !errors.Is(err, ErrEmergencyStop) {
		t.Fatalf("紧急停止错误码: %v", err)
	}
}

// 13: 参谋 HIGH 无工具待审批 + 依赖校验；任务 ID 不覆盖。
func TestAdvisorHighNoToolAndDeps(t *testing.T) {
	advisor := &Advisor{LLM: FuncClient(func(ctx context.Context, r Request) (Response, error) {
		return Response{Text: `{"recommendations":[
			{"kind":"plan","title":"高风险无工具","rationale":"x","evidence_refs":["e1"],
			 "priority":1,"risk_level":"HIGH","requires_approval":false,
			 "plan":{"task_id":"p1","action":"a","target":"a.example.com","risk_level":"LOW","evidence":["e1"],"status":"PLANNED"}},
			{"kind":"plan","title":"依赖不存在","rationale":"x","evidence_refs":["e1"],
			 "priority":2,"risk_level":"LOW",
			 "plan":{"task_id":"p2","action":"b","dependencies":["nope"],"evidence":["e1"]}}
		]}`}, nil
	})}
	task := &Task{ID: "t-adv", State: TaskRunning, Scope: Scope{Domains: []string{"example.com"}}}
	res, err := advisor.Advise(context.Background(), task, AdvisorInput{
		Entries: []SurfaceEntry{{ID: "s1", Title: "x", EvidenceRef: "e1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Recommendations) != 1 || len(res.Rejected) != 1 {
		t.Fatalf("依赖不存在应拒绝: %+v", res)
	}
	rec := res.Recommendations[0]
	if !rec.RequiresApproval || rec.Plan.Status != PlanWaitingApproval || rec.RiskLevel != "HIGH" {
		t.Fatalf("HIGH 无工具应待审批: %+v", rec)
	}
	// 任务 ID 随机后缀，重启（新 Manager 同 store）不覆盖。
	store := &memTaskStore{m: map[string]*Task{}}
	m1 := NewTaskManager(store)
	t1, _ := m1.Create("a", Scope{Domains: []string{"example.com"}}, Quota{})
	m2 := NewTaskManager(store)
	t2, _ := m2.Create("b", Scope{Domains: []string{"example.com"}}, Quota{})
	if t1.ID == t2.ID {
		t.Fatalf("重启后任务 ID 不应覆盖: %s", t1.ID)
	}
	if got, err := m2.Get(t1.ID); err != nil || got.Title != "a" {
		t.Fatalf("落库恢复失败: %+v %v", got, err)
	}
}

type memTaskStore struct{ m map[string]*Task }

func (s *memTaskStore) Save(t *Task) error { cp := *t; s.m[t.ID] = &cp; return nil }
func (s *memTaskStore) Load(id string) (*Task, error) {
	t, ok := s.m[id]
	if !ok {
		return nil, errors.New("not found")
	}
	cp := *t
	return &cp, nil
}

// 13: 内网权限继承 + 凭据复用入路径。
func TestIntranetInheritanceAndCredReuse(t *testing.T) {
	in := &Intranet{}
	task := &Task{ID: "t-intra", State: TaskRunning, Scope: Scope{CIDRs: []string{"10.0.0.0/8"}}}
	res, err := in.Assess(context.Background(), task, IntranetInput{
		Hosts: []HostAsset{
			{ID: "ws1", IP: "10.0.0.1", Role: "workstation", Evidence: "e-ws"},
			{ID: "srv1", IP: "10.0.0.2", Role: "server", Evidence: "e-srv"},
			{ID: "dc1", IP: "10.0.0.3", Role: "dc", Evidence: "e-dc"},
		},
		Identities: []Identity{
			{ID: "u1", Name: "alice", Kind: "user", Evidence: "e-u"},
			{ID: "g1", Name: "admins", Kind: "group", Privileges: []string{"domain-admin"}, Evidence: "e-g"},
		},
		Relations: []Relation{
			{From: "u1", To: "g1", Kind: "member", Evidence: "e-m", Confidence: ConfConfirmed},
			{From: "ws1", To: "srv1", Kind: "reachable", Evidence: "e-r", Confidence: ConfConfirmed},
		},
		Exposures: []CredExposure{
			{ID: "c1", HostID: "srv1", Location: "config", Kind: "config", AccountRef: "svc", Evidence: "e-c1"},
			{ID: "c2", HostID: "dc1", Location: "config", Kind: "config", AccountRef: "svc", Evidence: "e-c2"},
		},
		EntryHostIDs: []string{"ws1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	foundInherit, foundReuse := false, false
	for _, r := range res.PrivRisks {
		if r.Kind == "inherited-privilege" && r.IdentityID == "u1" {
			foundInherit = true
		}
	}
	for _, c := range res.Cred {
		if c.Kind == "reuse" && c.AccountRef == "svc" && c.HostID != "" {
			foundReuse = true
		}
	}
	if !foundInherit || !foundReuse {
		t.Fatalf("继承/复用未检出: risks=%+v cred=%+v", res.PrivRisks, res.Cred)
	}
	foundPath := false
	for _, p := range res.Paths {
		if p.Target == "dc1" {
			foundPath = true
		}
	}
	if !foundPath {
		t.Fatalf("凭据复用边应入路径到 dc1: %+v", res.Paths)
	}
}

// 13: API 版本/角色/统一错误码/OpenAPI。
func TestAPIMiddlewareVersionRole(t *testing.T) {
	inner := http.NewServeMux()
	inner.HandleFunc("GET /api/next/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	inner.HandleFunc("PUT /api/next/llm/config", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	viewer := APIMiddleware(inner, nil, func(r *http.Request) APIRole { return RoleViewer })
	rec := httptest.NewRecorder()
	viewer.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/next/v1/health", nil))
	if rec.Code != http.StatusOK || rec.Header().Get("X-API-Version") != "v1" {
		t.Fatalf("v1 前缀应等价: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	viewer.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/next/llm/config", strings.NewReader("{}")))
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), `"code":"forbidden"`) {
		t.Fatalf("viewer 改配置应 403+错误码: %d %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(string(OpenAPIYAML()), "/api/next/llm/config") {
		t.Fatal("OpenAPI 应含 LLM 配置路径")
	}
}

// 14: ExecRunner 输出上限。
func TestExecRunnerOutputCap(t *testing.T) {
	out, code, err := ExecRunner{}.Run(context.Background(),
		[]string{"sh", "-c", "head -c 3000000 /dev/zero | tr '\\0' 'a'"})
	if err != nil || code != 0 {
		t.Fatalf("执行失败: %v %d", err, code)
	}
	if len(out) > MaxExecOutput+100 {
		t.Fatalf("输出应截断到上限: %d", len(out))
	}
	if _, err := os.Stat("../prompts/system.md"); err != nil {
		t.Fatal(err)
	}
}
