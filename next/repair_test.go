package next

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRedactBearerKeepsVulnEvidence(t *testing.T) {
	in := "发现 SQL 注入: id=1' OR 1=1 -- 证据完整; Authorization: Bearer abcdef123456; token=xyzsecret"
	out := Redact(in)
	if !strings.Contains(out, "SQL 注入") || !strings.Contains(out, "OR 1=1") {
		t.Fatalf("漏洞证据不应打码: %s", out)
	}
	if strings.Contains(out, "abcdef123456") || strings.Contains(out, "xyzsecret") {
		t.Fatalf("凭据应脱敏: %s", out)
	}
}

func TestApprovalBindingAntiReplay(t *testing.T) {
	m := NewApprovalManager(nil)
	plan := PlanTask{TaskID: "p1", Tool: "vuln_scan", Target: "a.example.com",
		Parameters: map[string]any{"profile": "safe"}, RiskLevel: "CRITICAL"}
	a, err := m.SubmitPlan(context.Background(), "task-1", plan, "advisor")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Decide(context.Background(), a.ID, true, "admin", "ok"); err != nil {
		t.Fatal(err)
	}
	got, _ := m.Get(a.ID)
	if got.ExpiresAt == nil || time.Until(*got.ExpiresAt) > time.Hour+time.Minute {
		t.Fatalf("CRITICAL 应短时到期: %+v", got.ExpiresAt)
	}
	if !m.IsApprovedFor(a.ID, "", "vuln_scan", "a.example.com", map[string]any{"profile": "safe"}, "task-1") {
		t.Fatal("绑定一致应放行")
	}
	if m.IsApprovedFor(a.ID, "", "vuln_scan", "b.example.com", map[string]any{"profile": "safe"}, "task-1") {
		t.Fatal("挪用目标应拒")
	}
	if m.IsApprovedFor(a.ID, "", "vuln_scan", "a.example.com", map[string]any{"profile": "standard"}, "task-1") {
		t.Fatal("挪用参数应拒")
	}
	if m.IsApprovedFor(a.ID, "", "port_scan", "a.example.com", map[string]any{"profile": "safe"}, "task-1") {
		t.Fatal("挪用工具应拒")
	}
	if !m.Consume(context.Background(), a.ID, "") {
		t.Fatal("首次消费应成功")
	}
	if m.Consume(context.Background(), a.ID, "") {
		t.Fatal("重放消费应拒")
	}
}

func TestCoordinatorSeenPayloadAndClear(t *testing.T) {
	tasks := NewTaskManager(nil)
	task, _ := tasks.Create("t", Scope{Domains: []string{"example.com"}, Subject: "s", Record: "r"}, Quota{})
	_ = tasks.Transition(task.ID, TaskRunning)
	coord := NewCoordinator(tasks)
	payload := map[string]any{"v": 1}
	_ = coord.Register(AgentAdvisor, func(ctx context.Context, task *Task, input map[string]any) ([]AgentEvent, error) {
		return []AgentEvent{{Type: "finding", EvidenceRef: "e1", Payload: payload}}, nil
	})
	ev, err := coord.Dispatch(context.Background(), task.ID, AgentAdvisor, nil)
	if err != nil || len(ev) != 1 {
		t.Fatalf("first dispatch %v %v", ev, err)
	}
	ev, _ = coord.Dispatch(context.Background(), task.ID, AgentAdvisor, nil)
	if len(ev) != 0 {
		t.Fatal("同载荷应去重")
	}
	payload = map[string]any{"v": 2}
	ev, _ = coord.Dispatch(context.Background(), task.ID, AgentAdvisor, nil)
	if len(ev) != 1 {
		t.Fatal("载荷变化应重处理")
	}
	if n := coord.ClearSeen(task.ID); n == 0 {
		t.Fatal("ClearSeen 应清除")
	}
	if err := ValidateDispatchInput(AgentAdvisor, map[string]any{"depth": "x"}); err == nil {
		t.Fatal("schema 应拒类型错位")
	}
}

func TestGatewayEntryConsumedAndBudget(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	defer upstream.Close()
	cfg := LLMConfig{
		Providers: []ProviderEntry{{Name: "p1", Kind: "openai", BaseURL: "http://127.0.0.1:1", Gateway: "gw1", Enabled: true}},
		Gateways:  []GatewayEntry{{Name: "gw1", Kind: "relay", BaseURL: upstream.URL, Enabled: true}},
		Models: []ModelEntry{{ID: "m1", Provider: "p1", UpstreamModel: "m1", Gateway: "gw1",
			Capabilities: []string{"chat"}, Enabled: true, InputPricePerM: 1, OutputPricePerM: 2}},
		Assignments:  []AssignmentEntry{{AgentKind: "advisor", ModelID: "m1", BudgetTokens: 10}},
		DefaultModel: "m1",
	}
	stack, err := BuildLLMStack(cfg, NewUsageTracker(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := stack.AgentClient(AgentAdvisor).Complete(context.Background(), Request{
		Messages: []Message{{Role: RoleUser, Content: "hi"}},
	})
	if err != nil || resp.Text != "ok" {
		t.Fatalf("网关 BaseURL 应被消费: %v %+v", err, resp)
	}
	if stack.Gateways["gw1"].Requests != 1 {
		t.Fatal("网关审计计数应记录")
	}
	// 预算 10 token 已花 15，下一轮阻断
	if _, err := stack.AgentClient(AgentAdvisor).Complete(context.Background(), Request{
		Messages: []Message{{Role: RoleUser, Content: "hi"}},
	}); err == nil || !strings.Contains(err.Error(), "预算") {
		t.Fatalf("BudgetGuard 应阻断: %v", err)
	}
}

func TestRealAdapters(t *testing.T) {
	out, _, err := assetImportReal(context.Background(), map[string]any{
		"source": "manual", "content": "a.example.com\nb.example.com\na.example.com"})
	if err != nil || out.(map[string]any)["count"] != 2 {
		t.Fatalf("asset_import %v %v", out, err)
	}
	out, _, err = reportGenerateReal(context.Background(), map[string]any{
		"format": "md", "title": "T", "content": "发现 SQL 注入证据完整"})
	if err != nil || !strings.Contains(out.(map[string]any)["report"].(string), "SQL 注入") {
		t.Fatalf("report %v %v", out, err)
	}
	out, findings, err := credentialAuditReal(context.Background(), map[string]any{
		"target": "cfg", "content": "user=admin\npassword=hunter2secret"})
	if err != nil || len(findings) != 1 || strings.Contains(out.(map[string]any)["findings"].([]any)[0].(map[string]any)["evidence"].(string), "hunter2") {
		t.Fatalf("credential_audit %v %v", out, err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.25")
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv.Close()
	_, findings, err = vulnScanReal(WithToolScope(context.Background(),
		Scope{CIDRs: []string{"127.0.0.0/8"}}), map[string]any{"target": srv.URL, "profile": "safe"})
	if err != nil || len(findings) == 0 {
		t.Fatalf("vuln_scan %v %v", findings, err)
	}
}

func TestClusterQueueLoop(t *testing.T) {
	reg := NewClusterRegistry()
	_ = reg.Register(Node{ID: "n1", Addr: "http://n1", Capacity: 1})
	q := NewClusterQueue(reg)
	task, err := q.Submit(ClusterTask{TaskID: "t1", Kind: "tool", Scope: Scope{Domains: []string{"example.com"}}, Payload: json.RawMessage(`{"tool":"dns_lookup"}`)})
	if err != nil || task.State != ClusterAssigned {
		t.Fatalf("submit %v %+v", err, task)
	}
	done, err := RunClusterWorker(context.Background(), q, "n1", nil,
		func(ctx context.Context, t ClusterTask) (json.RawMessage, error) {
			return json.RawMessage(`{"ok":true}`), nil
		})
	if err != nil || done != 1 {
		t.Fatalf("worker %d %v", done, err)
	}
	if reg.List()[0].Load != 0 {
		t.Fatal("Complete 应 Release 容量")
	}
	if err := q.Complete(task.ID, "n1", nil, ""); err == nil {
		t.Fatal("终态重复回报应拒")
	}
	if _, err := q.Submit(ClusterTask{TaskID: "t2", Kind: "tool", Scope: Scope{Domains: []string{"example.com"}},
		Payload: json.RawMessage(`{"password":"plainsecret"}`)}); err == nil {
		t.Fatal("明文凭据载荷应拒下发")
	}
}

func TestDiscoveryAndIntranetExtras(t *testing.T) {
	scope := Scope{Domains: []string{"example.com"}}
	assets := ExtractDiscovery(scope, "ev1", "visit api.example.com /api/v1/users /login admin.example.com")
	kinds := map[AssetKind]bool{}
	for _, a := range assets {
		kinds[a.Kind] = true
	}
	if !kinds[AssetSubdomain] || !kinds[AssetAPI] || !kinds[AssetLogin] {
		t.Fatalf("发现补齐 kinds=%v assets=%v", kinds, assets)
	}
	changes := DiffAssets(
		[]Asset{{Target: "a.example.com"}},
		[]Asset{{Target: "b.example.com"}})
	if len(changes) != 2 {
		t.Fatalf("diff %v", changes)
	}
	nodes, edges := DomainNodes([]HostAsset{{ID: "h1", Domain: "corp.local", Evidence: "e1"}})
	if len(nodes) != 1 || nodes[0].Kind != "domain" || len(edges) != 1 {
		t.Fatalf("domain nodes %v %v", nodes, edges)
	}
	if IntranetServiceKind(389, "") != "directory" || IntranetServiceKind(88, "") != "kerberos" ||
		IntranetServiceKind(3306, "") != "database" {
		t.Fatal("LDAP/Kerberos/DB 归类错误")
	}
}

func TestLegacyGateAndSafeRedirect(t *testing.T) {
	gate := &LegacyGate{Scope: Scope{Domains: []string{"example.com"}}}
	if err := gate.Check(context.Background(), "bash", "curl https://evil.com/x"); err == nil {
		t.Fatal("越界目标应拒")
	}
	if err := gate.Check(context.Background(), "bash", "curl https://a.example.com/x"); err != nil {
		t.Fatal(err)
	}
	if err := gate.Check(context.Background(), "bash", "mimikatz sekurlsa"); err == nil {
		t.Fatal("CRITICAL 模式默认应拒")
	}
	if err := ValidateRedirectChain(Scope{Domains: []string{"example.com"}},
		[]string{"https://a.example.com/", "https://evil.com/"}); err == nil {
		t.Fatal("重定向越界应拒")
	}
}

func TestPriceAndProjectAndJSONRetry(t *testing.T) {
	v, cur, err := ParsePrice("$2/M")
	if err != nil || v != 2 || cur != "USD" {
		t.Fatalf("price %v %s %v", v, cur, err)
	}
	if _, err := ConvertCurrency(1, "USD", "CNY"); err != nil {
		t.Fatal(err)
	}
	p := Project{Name: "x"}
	if p.Validate() == nil {
		t.Fatal("授权必填应校验")
	}
	calls := 0
	client := FuncClient(func(ctx context.Context, req Request) (Response, error) {
		calls++
		if calls == 1 {
			return Response{Text: "not json"}, nil
		}
		return Response{Text: `{"ok":true}`}, nil
	})
	obj, _, err := CompleteJSON(context.Background(), client, Request{}, 2)
	if err != nil || obj["ok"] != true || calls != 2 {
		t.Fatalf("json retry %v %v calls=%d", obj, err, calls)
	}
}

func TestFollowupPerTaskSeen(t *testing.T) {
	f := &Followup{Enabled: true}
	scope := Scope{Domains: []string{"example.com"}, Subject: "s", Record: "r"}
	in := FollowupInput{Findings: []Finding{{ID: "f1", Title: "x", Target: "a.example.com", EvidenceRef: "e1"}}}
	r1, err := f.Run(context.Background(), &Task{ID: "task-a", Scope: scope}, in)
	if err != nil || len(r1.Tasks) == 0 {
		t.Fatalf("task-a %v %+v", err, r1)
	}
	r2, err := f.Run(context.Background(), &Task{ID: "task-b", Scope: scope}, in)
	if err != nil || len(r2.Tasks) == 0 {
		t.Fatalf("跨任务不应污染去重: %v %+v", err, r2)
	}
}
