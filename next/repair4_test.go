// 第四轮修复测试：S1/H1-H4/中低。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// S1: tools/register admin + 禁覆盖内置 + Path/Argv 校验。
func TestRepair4ToolRegisterHardening(t *testing.T) {
	if got := requiredRole("POST", "/api/next/tools/register"); got != RoleAdmin {
		t.Fatalf("tools/register 应 admin, got %s", got)
	}
	sys := NewToolSystem(NewToolRegistry())
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	target := ParamSpec{Name: "target", Type: ParamTarget, Required: true}
	denied := []ToolDef{
		{Name: "port_scan", Path: "/usr/bin/nmap", Argv: []string{"port_scan", "{target}"}, Params: []ParamSpec{target}, Risk: RiskMedium},          // 覆盖内置
		{Name: "evil1", Path: "/bin/sh", Argv: []string{"evil1", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},                           // shell
		{Name: "evil2", Path: "/usr/bin/python3.11", Argv: []string{"evil2", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},               // 解释器
		{Name: "evil3", Path: "../../bin/x", Argv: []string{"evil3", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},                       // 相对穿越
		{Name: "evil4", Path: "/usr/bin/nmap", Argv: []string{"evil4", "-c", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow},               // 执行 flag
		{Name: "evil5", Path: "/usr/bin/nmap", Argv: []string{"evil5", "https://evil.com", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow}, // 硬编码目标
		// evil6 占位符嵌入 token（x{target}）第七轮放宽可注册，见 repair7_test.go。
		// evil7 argv0 任意字面量第七轮放宽可注册（BuildArgv 以 Path 替换），见 repair7_test.go。
		{Name: "evil8", Path: "/usr/bin/nmap", Argv: []string{"evil8", "{target};id"}, Params: []ParamSpec{target}, Risk: RiskLow}, // shell 元字符
	}
	for _, d := range denied {
		if err := sys.RegisterExternalDef(d); err == nil {
			t.Fatalf("应拒绝注册 %+v", d.Name)
		}
	}
	ok := ToolDef{Name: "my_scanner", Category: "recon", Path: "/usr/bin/nmap",
		Argv: []string{"my_scanner", "-sV", "{target}"}, Params: []ParamSpec{target}, Risk: RiskMedium}
	if err := sys.RegisterExternalDef(ok); err != nil {
		t.Fatalf("合法外部工具应注册: %v", err)
	}
	if err := sys.RegisterExternalDef(ok); err == nil {
		t.Fatal("重复注册覆盖应拒绝")
	}
	// 第五轮放宽：admin 可注册 ssh 类与无 target 工具，风险下限
	// 强制 HIGH（声明 LOW 不降级），执行须审批兜底。
	sshTool := ToolDef{Name: "my_ssh", Category: "remote", Path: "/usr/bin/ssh",
		Argv: []string{"my_ssh", "{target}"}, Params: []ParamSpec{target}, Risk: RiskLow}
	if err := sys.RegisterExternalDef(sshTool); err != nil {
		t.Fatalf("ssh 类工具应可注册: %v", err)
	}
	noTarget := ToolDef{Name: "local_probe", Category: "recon", Path: "/usr/bin/nmap",
		Argv: []string{"local_probe", "--version"}, Risk: RiskLow}
	if err := sys.RegisterExternalDef(noTarget); err != nil {
		t.Fatalf("无 target 工具应可注册: %v", err)
	}
	for _, name := range []string{"my_ssh", "local_probe"} {
		d, found := sys.def(name)
		if !found || d.Risk != RiskHigh {
			t.Fatalf("%s 风险下限应 HIGH: %+v", name, d)
		}
	}
	// 无审批执行 ssh 工具被风险门拒绝（审批兜底真实生效）。
	tasks := NewTaskManager(nil)
	task, _ := tasks.Create("t", Scope{Domains: []string{"example.com"}}, Quota{})
	_ = tasks.Transition(task.ID, TaskRunning)
	running, _ := tasks.Get(task.ID)
	if _, err := sys.ExecuteSuggestion(context.Background(), running, ToolSuggestion{
		Source: "test", Tool: "my_ssh", Target: "api.example.com",
		EvidenceRefs: []string{"ev-1"}}); err == nil {
		t.Fatal("HIGH ssh 工具无审批应拒绝执行")
	}
}

// H1: SafeDialContext 逐 IP 校验防 rebinding + 重定向查 Scope/剥密钥头。
func TestRepair4SafeDialAndRedirect(t *testing.T) {
	orig := lookupIPs
	defer func() { lookupIPs = orig }()
	lookupIPs = func(ctx context.Context, host string) ([]net.IP, error) {
		return []net.IP{net.ParseIP("127.0.0.1")}, nil
	}
	scope := Scope{Domains: []string{"example.com"}}
	dial := SafeDialContext(scope, time.Second)
	if _, err := dial(context.Background(), "tcp", "api.example.com:80"); err == nil {
		t.Fatal("域名解析到回环未覆盖应拒绝（rebinding）")
	}
	if _, err := dial(context.Background(), "tcp", "evil.com:80"); err == nil {
		t.Fatal("越界域名应拒绝")
	}
	// 重定向跨主机剥敏感头。
	req, _ := http.NewRequest("GET", "https://other.example.net/", nil)
	req.Header.Set("Authorization", "Bearer x")
	req.Header.Set("X-Custom-Api-Key", "y")
	req.Header.Set("Accept", "text/html")
	via, _ := http.NewRequest("GET", "https://api.example.com/", nil)
	stripSensitiveOnCrossHostRedirect(req, []*http.Request{via})
	if req.Header.Get("Authorization") != "" || req.Header.Get("X-Custom-Api-Key") != "" {
		t.Fatal("跨主机重定向应剥敏感头")
	}
	if req.Header.Get("Accept") == "" {
		t.Fatal("普通头不应剥")
	}
	// SafeHTTPClient 重定向跳出 Scope 拒绝。
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.org/", http.StatusFound)
	}))
	defer srv.Close()
	loopScope := Scope{CIDRs: []string{"127.0.0.0/8"}}
	client := SafeHTTPClient(loopScope, 3*time.Second, 3)
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("重定向到越界目标应拒绝")
	}
}

// H2+H4: legacy 门收窄 + curl/wget 重定向 + DNS 复查。
func TestRepair4LegacyGateNarrowing(t *testing.T) {
	ctx := context.Background()
	g := &LegacyGate{Scope: Scope{Domains: []string{"example.com"}},
		Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("93.184.216.34")}, nil
		}}
	allowed := []string{
		"echo $HOME", "ls $HOME", "echo $(date)", "ls $(pwd)",
		"python3 local_report.py", "node build.js", "grep evil.com access.log",
		"echo https://evil.com/path", "cat $HOME/notes.txt",
		"curl https://api.example.com/v1", "wget --max-redirect=0 https://api.example.com/f",
		"bash -c 'curl https://api.example.com/'", "git status",
	}
	for _, cmd := range allowed {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("应放行 %q: %v", cmd, err)
		}
	}
	// 第六轮放宽：Scope 内只读联网（curl -L/wget GET）不强制 HIGH。
	for _, cmd := range []string{
		"curl -L https://api.example.com/", "curl -sL https://api.example.com/",
		"wget https://api.example.com/f",
		"php8.2 -r 'echo file_get_contents(\"https://api.example.com/\");'",
		"python3 -c 'import requests; requests.get(\"https://api.example.com/\")'",
	} {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("只读联网应放行 %q: %v", cmd, err)
		}
	}
	denied := []string{
		"curl $URL", "curl https://api.example.com/$(id)",
		"curl -L -X POST https://api.example.com/", // 写方法跟随重定向仍拦
		"curl -L -d a=b https://api.example.com/",
		"python3 -c 'import requests; requests.post(\"https://api.example.com/\")'",
		"python3 -c 'import socket; socket.create_connection((\"api.example.com\",80))'",
		"echo $(curl https://evil.com/)", "eval $CMD",
		"docker run --rm alpine curl https://api.example.com/",
	}
	for _, cmd := range denied {
		if err := g.Check(ctx, "bash", cmd); err == nil {
			t.Fatalf("应拒绝 %q", cmd)
		}
	}
	// DNS rebinding 复查：域名解析到私网未覆盖拒绝。
	g2 := &LegacyGate{Scope: Scope{Domains: []string{"example.com"}},
		Resolver: func(ctx context.Context, host string) ([]net.IP, error) {
			return []net.IP{net.ParseIP("10.0.0.9")}, nil
		}}
	if err := g2.Check(ctx, "bash", "curl https://api.example.com/"); err == nil {
		t.Fatal("DNS 解析到私网未覆盖应拒绝")
	}
	// 管控在位时重定向放行。
	g3 := &LegacyGate{Scope: Scope{Domains: []string{"example.com"}},
		Contained: func() bool { return true },
		Resolver:  g.Resolver}
	if err := g3.Check(ctx, "bash", "curl -L https://api.example.com/"); err != nil {
		t.Fatalf("管控在位重定向应放行: %v", err)
	}
	// 第五轮 H1：未知命令带越界目标拦、localUtils 纯本地放行、
	// 版本 stem、间接目标、tar/sed exec、nmap 脚本名/dig 解析器。
	allowed5 := []string{
		"grep evil.com access.log", // myscanner 带目标第十二轮 S1 改须审批
		"nmap --script vulners api.example.com",
		"nmap --script http-vuln-cve2017-5638.nse api.example.com",
		"dig @ns.example.com api.example.com",
		"curl -k https://api.example.com/",
		"tar -cf a.tar dir", "sed -n '1p' file.txt", "sed 's/a/b/g' file.txt",
	}
	for _, cmd := range allowed5 {
		if err := g.Check(ctx, "bash", cmd); err != nil {
			t.Fatalf("第五轮应放行 %q: %v", cmd, err)
		}
	}
	denied5 := []string{
		"myscanner https://evil.com/", "myscanner evil.com",
		"echo $(myscanner evil.com)",
		"python3.11 -c 'import socket; socket.create_connection((\"api.example.com\",80))'",
		"curl7.88 -L -X POST https://api.example.com/",
		"curl -K cfg.txt https://api.example.com/",
		"curl --config=cfg.txt https://api.example.com/",
		"curl -sK cfg.txt https://api.example.com/",
		"nmap -iL targets.txt api.example.com", "nmap -iLtargets.txt",
		"wget -i urls.txt https://api.example.com/",
		"dig @evilhost api.example.com", "nslookup api.example.com evilhost",
		"dig -f list.txt",
		"tar --checkpoint-action=exec=id -cf a.tar dir",
		"tar --to-command=id -xf a.tar",
		"sed -n 'e id' file.txt", "sed 's/a/b/e' file.txt",
	}
	for _, cmd := range denied5 {
		if err := g.Check(ctx, "bash", cmd); err == nil {
			t.Fatalf("第五轮应拒绝 %q", cmd)
		}
	}
	if err := (&LegacyGate{}).Check(ctx, "bash", "myscanner api.example.com"); err == nil {
		t.Fatal("Scope 未配置时未知命令带目标应拒绝")
	}
	// 第五轮放宽：Scope 内 + HIGH 绑定审批放行 curl -L 与网络解释器，
	// 一次性消费；间接目标 HIGH 审批不替代 Contained；HIGH 不满足
	// CRITICAL 门。
	approvals := NewApprovalManager(nil)
	g5 := &LegacyGate{Scope: Scope{Domains: []string{"example.com"}},
		Approvals: approvals, Resolver: g.Resolver, EnableCritical: true}
	approve := func(detail, risk string) {
		rec, err := SubmitLegacyApproval(ctx, approvals, "bash", detail, risk, "tester")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := approvals.Decide(ctx, rec.ID, true, "admin", "ok"); err != nil {
			t.Fatal(err)
		}
	}
	curlL := "curl -L -X POST https://api.example.com/"
	if err := g5.Check(ctx, "bash", curlL); err == nil {
		t.Fatal("curl -L 无审批无管控应拒绝")
	}
	approve(curlL, "HIGH")
	if err := g5.Check(ctx, "bash", curlL); err != nil {
		t.Fatalf("curl -L Scope 内+HIGH 审批应放行: %v", err)
	}
	if err := g5.Check(ctx, "bash", curlL); err == nil {
		t.Fatal("HIGH 批准一次性消费后重放应拒绝")
	}
	pyNet := "python3.11 -c 'import socket; socket.create_connection((\"api.example.com\",80))'"
	approve(pyNet, "HIGH")
	if err := g5.Check(ctx, "bash", pyNet); err != nil {
		t.Fatalf("网络解释器 Scope 内+HIGH 审批应放行: %v", err)
	}
	indirect := "curl -K cfg.txt https://api.example.com/"
	approve(indirect, "HIGH")
	if err := g5.Check(ctx, "bash", indirect); err == nil {
		t.Fatal("间接目标 HIGH 审批不得替代 Contained")
	}
	crit := "python3 -c 'import socket; x=\"mimikatz\"; socket.create_connection((\"api.example.com\",80))'"
	approve(crit, "HIGH")
	if err := g5.Check(ctx, "bash", crit); err == nil {
		t.Fatal("HIGH 批准不得满足 CRITICAL 门")
	}
	approve(crit, "CRITICAL")
	if err := g5.Check(ctx, "bash", crit); err != nil {
		t.Fatalf("CRITICAL 绑定审批应放行: %v", err)
	}
}

// H3: session/lateral 审批真提交 + approval_id 透传 + 一次性消费。
func TestRepair4SessionLateralApprovalRecords(t *testing.T) {
	ctx := context.Background()
	approvals := NewApprovalManager(nil)
	m := NewSessionManager(SessionConfig{
		Enabled: true, Scope: Scope{Domains: []string{"example.com"}},
		Approver: approvals.Approver(), Approvals: approvals,
		LateralExecutor: func(ctx context.Context, plan LateralValidationPlan) (*LateralValidationResult, error) {
			if plan.Scope.Empty() {
				t.Error("横向执行应带 Scope")
			}
			return &LateralValidationResult{Status: "validated"}, nil
		},
	})
	// HIGH 无审批：真提交记录并拒绝，错误带 approval_id。
	_, err := m.CreateSession(ctx, CreateSessionRequest{
		Target: "host.example.com", Purpose: "验证", Risk: RiskHigh, ApprovedBy: "alice"})
	if !errors.Is(err, ErrNotApproved) {
		t.Fatalf("HIGH 无批准应拒绝: %v", err)
	}
	apprID := approvalIDRe.FindString(err.Error())
	if apprID == "" {
		t.Fatalf("错误应带 approval_id: %v", err)
	}
	if _, err := approvals.Decide(ctx, apprID, true, "admin", "ok"); err != nil {
		t.Fatal(err)
	}
	s, err := m.CreateSession(ctx, CreateSessionRequest{
		Target: "host.example.com", Purpose: "验证", Risk: RiskHigh,
		ApprovedBy: "alice", ApprovalID: apprID})
	if err != nil {
		t.Fatalf("带已批准 approval_id 应创建: %v", err)
	}
	if s.ApprovalID != apprID {
		t.Fatalf("session 应记录 approval_id: %+v", s)
	}
	// 重放同一批准拒绝。
	if _, err := m.CreateSession(ctx, CreateSessionRequest{
		Target: "host.example.com", Purpose: "验证", Risk: RiskHigh,
		ApprovedBy: "alice", ApprovalID: apprID}); err == nil {
		t.Fatal("批准一次性消费后重放应拒绝")
	}
	// 横向计划生成即提交审批，approval_id 随计划返回。
	plan, err := m.GenerateLateralValidationPlan(ctx, PlanLateralRequest{
		SessionID: s.ID, Target: "b.example.com", Purpose: "验证",
		EvidenceRefs: []string{"ev-1"}})
	if err != nil {
		t.Fatal(err)
	}
	if plan.ApprovalID == "" {
		t.Fatal("横向计划应带 approval_id（真提交）")
	}
	if _, err := m.ExecuteLateralValidation(ctx, plan.ID, "alice"); err == nil {
		t.Fatal("未批准横向执行应拒绝")
	}
	if _, err := approvals.Decide(ctx, plan.ApprovalID, true, "admin", "ok"); err != nil {
		t.Fatal(err)
	}
	res, err := m.ExecuteLateralValidationWithApproval(ctx, plan.ID, "alice", plan.ApprovalID)
	if err != nil || res.Status != "validated" {
		t.Fatalf("批准后横向执行应成功: %v %+v", err, res)
	}
}

// H3: Worker 审批校验端点 + CRITICAL 共享开关。
func TestRepair4WorkerApprovalVerifyAndCriticalSwitch(t *testing.T) {
	ctx := context.Background()
	approvals := NewApprovalManager(nil)
	rec, err := approvals.SubmitPlan(ctx, "task1", PlanTask{
		TaskID: "plan1", Tool: "port_scan", Target: "api.example.com",
		RiskLevel: "HIGH", Parameters: map[string]any{"target": "api.example.com"},
		Status: PlanWaitingApproval}, "tester")
	if err != nil {
		t.Fatal(err)
	}
	api := &SystemAPI{Approvals: approvals}
	h := api.Handler()
	callAs := func(reqCtx context.Context, body string) (int, map[string]any) {
		req := httptest.NewRequest("POST", "/api/next/cluster/approvals/verify", strings.NewReader(body))
		req = req.WithContext(reqCtx)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return w.Code, out
	}
	workerCtx := WithClusterWorker(context.Background())
	call := func(body string) map[string]any {
		_, out := callAs(workerCtx, body)
		return out
	}
	body := `{"approval_id":"` + rec.ID + `","tool":"port_scan","target":"api.example.com","args":{"target":"api.example.com"},"consume":true,"task_id":"task1","risk":"HIGH"}`
	if out := call(body); out["approved"] == true {
		t.Fatal("未批准不应通过 Worker 校验")
	}
	if _, err := approvals.Decide(ctx, rec.ID, true, "admin", "ok"); err != nil {
		t.Fatal(err)
	}
	// 第五轮 M1：普通 operator 不可校验/消费，admin 可用。
	if code, _ := callAs(WithRole(context.Background(), RoleOperator), body); code != 403 {
		t.Fatalf("operator verify 应 403, got %d", code)
	}
	if out := call(body); out["approved"] != true {
		t.Fatalf("已批准应通过（operator 403 不得消费）: %v", out)
	}
	if code, out := callAs(WithRole(context.Background(), RoleAdmin), body); code != 200 || out["approved"] == true {
		t.Fatalf("admin verify 应可达且消费后不通过: %d %v", code, out)
	}
	if out := call(body); out["approved"] == true {
		t.Fatal("消费后重放不应通过")
	}
	// CRITICAL 共享开关：工具/session/legacy 同源。
	sw := NewCriticalSwitch(false)
	reg := NewToolRegistry()
	reg.Critical = sw
	sess := NewSessionManager(SessionConfig{Enabled: true, Critical: sw,
		Scope: Scope{Domains: []string{"example.com"}}})
	gate := &LegacyGate{Critical: sw}
	reg.SetCritical(true)
	if !sess.CriticalEnabled() || !gate.criticalEnabled() || !reg.CriticalEnabled() {
		t.Fatal("共享开关切换应全子系统生效")
	}
}

// 中低: operator 收窄 + Scope 风险字段。
func TestRepair4OperatorNarrowingAndScopeRisk(t *testing.T) {
	admin := []struct{ m, p string }{
		{"POST", "/api/next/sessions"}, {"POST", "/api/next/sessions/x/tunnel"},
		{"POST", "/api/next/sessions/x/lateral/plan"}, {"POST", "/api/next/cluster/tasks"},
		{"POST", "/api/next/projects"}, {"POST", "/api/next/secrets"},
		{"DELETE", "/api/next/secrets/k"}, {"GET", "/api/next/secrets/k/exists"},
		{"POST", "/api/next/tools/critical"}, {"POST", "/api/next/emergency-stop"},
	}
	for _, c := range admin {
		if got := requiredRole(c.m, c.p); got != RoleAdmin {
			t.Fatalf("%s %s 应 admin, got %s", c.m, c.p, got)
		}
	}
	operator := []struct{ m, p string }{
		{"POST", "/api/next/tools/execute"}, {"POST", "/api/next/sessions/x/revoke"},
		{"POST", "/api/next/cluster/tasks/claim"}, {"GET", "/api/next/approvals"},
	}
	for _, c := range operator {
		if got := requiredRole(c.m, c.p); got != RoleOperator {
			t.Fatalf("%s %s 应 operator, got %s", c.m, c.p, got)
		}
	}
	scope := Scope{Domains: []string{"example.com"}, MaxRiskLevel: "MEDIUM", ApprovalFrom: "LOW"}
	if err := scope.CheckRisk(RiskHigh); err == nil {
		t.Fatal("超过 Scope 风险上限应拒绝")
	}
	if scope.ApprovalThreshold() != RiskLow {
		t.Fatal("Scope 审批门槛应可收紧到 LOW")
	}
	// 第七轮 RoE 新口径：ApprovalFrom 可放宽到 CRITICAL（仅
	// CRITICAL 审批）或 NONE（不强制审批），CRITICAL 总开关独立。
	scope2 := Scope{ApprovalFrom: "CRITICAL"}
	if scope2.ApprovalThreshold() != RiskCritical {
		t.Fatal("RoE ApprovalFrom=CRITICAL 应仅 CRITICAL 审批")
	}
	if (Scope{ApprovalFrom: "NONE"}).ApprovalThreshold() <= RiskCritical {
		t.Fatal("RoE ApprovalFrom=NONE 应不强制审批")
	}
}

// 中低: followup 流水线不硬失败 + 证据首轮种子。
func TestRepair4PipelineFollowupSoftFail(t *testing.T) {
	ctx := context.Background()
	tasks := NewTaskManager(nil)
	task, err := tasks.Create("t", Scope{Domains: []string{"example.com"}}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	_ = tasks.Transition(task.ID, TaskRunning)
	coord := NewCoordinator(tasks)
	coord.Hub = NewContextHub(nil)
	_ = coord.Register(AgentAttackSurface, func(ctx context.Context, task *Task, in map[string]any) ([]AgentEvent, error) {
		return []AgentEvent{{Type: "entry", EvidenceRef: "ev1", Payload: map[string]any{
			"entry": SurfaceEntry{ID: "e1", Target: "api.example.com", Title: "入口", EvidenceRef: "ev1"}}}}, nil
	})
	_ = coord.Register(AgentAdvisor, func(ctx context.Context, task *Task, in map[string]any) ([]AgentEvent, error) {
		return nil, nil
	})
	_ = coord.Register(AgentFollowup, func(ctx context.Context, task *Task, in map[string]any) ([]AgentEvent, error) {
		if len(in["findings"].([]Finding)) == 0 {
			return nil, ErrFollowupNoEvidence
		}
		return nil, ErrFollowupDisabled
	})
	res, err := coord.RunPipeline(ctx, task.ID, "目标", nil)
	if err != nil {
		t.Fatalf("followup 未开启不应硬失败流水线: %v", err)
	}
	if !strings.Contains(res.StopNote, "followup") || len(res.Stages) != 2 {
		t.Fatalf("应保留已完成阶段并记 StopNote: %+v", res)
	}
	if shared := coord.Hub.Get(ctx, task.ID); len(shared.Findings) == 0 {
		t.Fatal("首轮应种子 findings 证据")
	}
}

// 中低: 紧急停止不误伤 + 密钥库写入口。
func TestRepair4EmergencyStopScopeAndSecrets(t *testing.T) {
	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel1()
	defer cancel2()
	defer RegisterInflight("task-a", cancel1)()
	defer RegisterInflight("global", cancel1)()
	defer RegisterInflight("task-b", cancel2)()
	defer RegisterInflight("global", cancel2)()
	EmergencyStopAll("task-a")
	defer ResumeEmergency("task-a")
	if ctx1.Err() == nil {
		t.Fatal("task-a 在途应取消")
	}
	if ctx2.Err() != nil {
		t.Fatal("task-b 不应误伤")
	}
	// 密钥库写入口（内存假实现）。
	store := &fakeSecretStore{m: map[string]string{}}
	api := &SystemAPI{Secrets: store}
	h := api.Handler()
	req := httptest.NewRequest("POST", "/api/next/secrets", strings.NewReader(`{"name":"my-key","value":"s3cr3t-value"}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || strings.Contains(w.Body.String(), "s3cr3t-value") {
		t.Fatalf("写入不应回显值: %d %s", w.Code, w.Body.String())
	}
	req = httptest.NewRequest("GET", "/api/next/secrets/my-key/exists", nil)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if !strings.Contains(w.Body.String(), `"exists":true`) {
		t.Fatalf("存在性查询失败: %s", w.Body.String())
	}
}

type fakeSecretStore struct{ m map[string]string }

func (f *fakeSecretStore) Get(_ context.Context, name string) (string, error) {
	v, ok := f.m[name]
	if !ok {
		return "", ErrSecretNotFound
	}
	return v, nil
}
func (f *fakeSecretStore) Set(_ context.Context, name, secret string) error {
	f.m[name] = secret
	return nil
}
func (f *fakeSecretStore) Delete(_ context.Context, name string) error {
	if _, ok := f.m[name]; !ok {
		return ErrSecretNotFound
	}
	delete(f.m, name)
	return nil
}

// 中低: 预算任务/项目 + 路由成本速度。
func TestRepair4BudgetAndRouting(t *testing.T) {
	cfg := DefaultLLMConfig(func(k string) string {
		if k == "DEEPSEEK_API_KEY" {
			return "sk-test-real-key-123456"
		}
		return ""
	})
	cfg.ProjectBudgets = map[string]BudgetEntry{"proj1": {MaxTokens: 10}}
	cfg.Assignments = []AssignmentEntry{{AgentKind: "advisor", ModelID: cfg.DefaultModel,
		BudgetTokens: 100000}}
	stack, err := BuildLLMStack(cfg, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	tasks := NewTaskManager(nil)
	task, _ := tasks.Create("t", Scope{Domains: []string{"example.com"}},
		Quota{MaxTokens: 5})
	task.ProjectID = "proj1"
	stack.TaskResolver = func(id string) (*Task, error) { return task, nil }
	client := stack.AgentClient(AgentAdvisor).(agentClient)
	_, req, err := client.route(Request{TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if req.ProjectID != "proj1" {
		t.Fatal("应经任务解析 ProjectID")
	}
	if _, ok := stack.Budget.Get("task:" + task.ID); !ok {
		t.Fatal("任务 Quota 应 Set 进 BudgetGuard")
	}
	// 项目预算耗尽阻断。
	_ = stack.Budget.Charge("project:proj1", UsageRecord{Usage: Usage{InputTokens: 20}})
	if _, _, err := client.route(Request{TaskID: task.ID}); err == nil {
		t.Fatal("项目预算耗尽应阻断调用")
	}
	// 路由：首选恒第一，备用按便宜/快重排，价格上限过滤备用。
	reg := NewModelRegistry()
	for _, m := range []ModelInfo{
		{ID: "pref", Provider: "p", UpstreamModel: "pref", Enabled: true, InputPricePerM: 10, Priority: 1},
		{ID: "cheap", Provider: "p", UpstreamModel: "cheap", Enabled: true, InputPricePerM: 1, Priority: 1},
		{ID: "mid", Provider: "p", UpstreamModel: "mid", Enabled: true, InputPricePerM: 5, Priority: 1},
	} {
		_ = reg.Register(m)
	}
	router := NewGatewayRouter(reg, map[string]Client{"p": FuncClient(
		func(ctx context.Context, r Request) (Response, error) { return Response{}, nil })}, nil)
	cands := router.Candidates(RouteRequest{PreferredModel: "pref",
		Fallbacks: []string{"mid", "cheap"}, Strict: true, PreferCheap: true})
	if len(cands) != 3 || cands[0].ID != "pref" || cands[1].ID != "cheap" {
		t.Fatalf("PreferCheap 应首选第一+备用便宜优先: %+v", cands)
	}
	router.recordLatency("mid", 100*time.Millisecond)
	router.recordLatency("cheap", time.Second)
	cands = router.Candidates(RouteRequest{PreferredModel: "pref",
		Fallbacks: []string{"cheap", "mid"}, Strict: true, PreferFast: true})
	if cands[1].ID != "mid" {
		t.Fatalf("PreferFast 应按实测延迟重排备用: %+v", cands)
	}
	cands = router.Candidates(RouteRequest{PreferredModel: "pref",
		Fallbacks: []string{"mid", "cheap"}, Strict: true, MaxInputPrice: 2})
	if len(cands) != 2 || cands[1].ID != "cheap" {
		t.Fatalf("MaxInputPrice 应过滤超价备用保留首选: %+v", cands)
	}
}

// 中低: llm/test 网关覆盖 + 凭据审计 + 硬编码上限 + 集群凭据过滤。
func TestRepair4Misc(t *testing.T) {
	cfg := LLMConfig{
		Providers: []ProviderEntry{{Name: "p", BaseURL: "https://direct.example.com", Gateway: "gw"}},
		Gateways:  []GatewayEntry{{Name: "gw", BaseURL: "https://gw.example.com", APIPath: "/v2", AuthEnv: "GW_KEY", Enabled: true}},
	}
	prov, gw := applyGatewayOverride(cfg, cfg.Providers[0], ModelEntry{})
	if gw != "gw" || prov.BaseURL != "https://gw.example.com" || prov.APIKeyEnv != "GW_KEY" {
		t.Fatalf("网关覆盖未应用: %+v %s", prov, gw)
	}
	// 凭据审计多模式一行多命中不回显。
	out, findings, err := credentialAuditReal(context.Background(), map[string]any{
		"target": "cfg", "content": "-----BEGIN PRIVATE KEY-----\nAKIAIOSFODNN7EXAMPLE\nAuthorization: Bearer abcdefghijklmnop1234\npostgres://user:p4ss@db.example.com/app"})
	if err != nil || len(findings) < 4 {
		t.Fatalf("凭据审计应多命中: %v %v", findings, err)
	}
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "p4ss") || strings.Contains(string(raw), "AKIA") {
		t.Fatal("凭据审计不得回显明文")
	}
	// 硬编码上限：并发 200/速率 5000 不截断；SessionTTL 显式保留。
	lim := NewExecLimiter(Scope{MaxConcurrent: 200, RatePerSec: 5000})
	if lim.limit != 200 {
		t.Fatalf("并发设置被截断: %d", lim.limit)
	}
	m := NewSessionManager(SessionConfig{SessionTTL: 24 * time.Hour})
	if m.cfg.SessionTTL != 24*time.Hour {
		t.Fatal("SessionTTL 显式设置被截断")
	}
	// 集群凭据过滤：含 env: 字样也不能带明文过关。
	q := NewClusterQueue(NewClusterRegistry())
	if _, err := q.Submit(ClusterTask{TaskID: "t", Kind: "tool", Scope: Scope{Domains: []string{"example.com"}},
		Payload: json.RawMessage(`{"note":"env:FOO","password":"hunter2"}`)}); err == nil {
		t.Fatal("含 env: 字样的明文凭据载荷应拒绝")
	}
	if _, err := q.Submit(ClusterTask{TaskID: "t", Kind: "tool", Scope: Scope{Domains: []string{"example.com"}},
		Payload: json.RawMessage(`{"password":"env:MY_PW","approval_id":"appr_x"}`)}); err != nil {
		t.Fatalf("引用形态应放行: %v", err)
	}
}
