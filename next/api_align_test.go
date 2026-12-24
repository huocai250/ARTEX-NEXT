// 前后端 API 对齐 httptest 全链验证（终核轮）。作者：火柴(huocai250)，AGPL-3.0。
// 按 server/next_wire.go 同样组装 mux（无 PG、LLM 用 httptest 上游 mock），
// 以前端 next-api.ts 适配后实际发出的路径/字段逐一打通：建任务+启动、
// 三大 AI 开关、攻击面、参谋、续跳开关、内网、审批决定、工具执行、
// LLM 配置往返/连接测试、cluster 注册/心跳/节点/分发。
package next

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func alignMux(t *testing.T, upstreamURL string) http.Handler {
	t.Helper()
	tasks := NewTaskManager(nil)
	hub := NewContextHub(nil)
	approvals := NewApprovalManager(nil)
	reg := NewToolRegistry()
	reg.Approver = approvals.Approver()
	tools := NewToolSystem(reg)
	tools.Approvals = approvals
	if err := tools.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	surface := &AttackSurface{} // 无 LLM 规则降级
	advisor := &Advisor{Tools: reg}
	followup := &Followup{Tools: reg} // 默认开（第六轮）
	intranet := &Intranet{}
	coord := NewCoordinator(tasks)
	coord.Hub = hub
	coord.Approvals = approvals
	_ = coord.Register(AgentAttackSurface, surface.Handler())
	_ = coord.Register(AgentAdvisor, advisor.Handler())
	_ = coord.Register(AgentFollowup, followup.Handler())
	_ = coord.Register(AgentIntranet, intranet.Handler())

	cfg := LLMConfig{
		Providers:    []ProviderEntry{{Name: "local", Kind: "openai", BaseURL: upstreamURL, Enabled: true}},
		Models:       []ModelEntry{{ID: "m1", Provider: "local", UpstreamModel: "m1", Enabled: true}},
		DefaultModel: "m1",
	}
	stack, err := BuildLLMStack(cfg, NewUsageTracker(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	llmAdmin := &LLMAdminAPI{Stack: stack, Store: &MemoryLLMConfigStore{}, Usage: NewUsageTracker()}
	cluster := NewClusterRegistry()
	cluster.AuthToken = "test-cluster-token"

	inner := http.NewServeMux()
	inner.Handle("/api/next/attack-surface", (&AttackSurfaceAPI{Analyzer: surface, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/attack-surface/", (&AttackSurfaceAPI{Analyzer: surface, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/advisor", (&AdvisorAPI{Advisor: advisor, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/advisor/", (&AdvisorAPI{Advisor: advisor, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/followup", (&FollowupAPI{Followup: followup, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/followup/", (&FollowupAPI{Followup: followup, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/intranet", (&IntranetAPI{Intranet: intranet, Tasks: tasks, Coord: coord, Hub: hub}).Handler())
	inner.Handle("/api/next/intranet/", (&IntranetAPI{Intranet: intranet, Tasks: tasks, Coord: coord, Hub: hub}).Handler())
	inner.Handle("/api/next/tools", (&ToolAPI{Tools: tools, Tasks: tasks}).Handler())
	inner.Handle("/api/next/tools/", (&ToolAPI{Tools: tools, Tasks: tasks}).Handler())
	inner.Handle("/api/next/cluster/", cluster.Handler())
	(&QueryAPI{Tasks: tasks, Hub: hub}).Register(inner)
	llmAdmin.Register(inner)
	(&SystemAPI{
		Coord: coord, Tasks: tasks, Approvals: approvals, Tools: tools,
		Followup: followup, Surface: surface, Advisor: advisor, Hub: hub,
	}).Register(inner)
	// 审批预置一条待批计划（模拟参谋 HIGH 建议进队列），供 decide/execute 验证。
	seed := &alignSeed{approvals: approvals}
	inner.HandleFunc("POST /test/seed-approval", seed.handler)
	return APIMiddleware(inner, nil, func(*http.Request) APIRole { return RoleAdmin })
}

type alignSeed struct{ approvals *ApprovalManager }

func (s *alignSeed) handler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID string `json:"task_id"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	a, err := s.approvals.SubmitPlan(context.Background(), req.TaskID, PlanTask{
		TaskID: "plan-1", Action: "资产导入", Tool: "asset_import",
		Parameters: map[string]any{"source": "manual", "content": "a.example.com"},
		RiskLevel:  "LOW", Evidence: []string{"manual:operator-ui"},
	}, "advisor")
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"id": a.ID})
}

func call(t *testing.T, h http.Handler, method, path, body string, headers map[string]string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestFrontendBackendAPIAlignment(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"pong"}}],"usage":{"prompt_tokens":1,"completion_tokens":1}}`))
	}))
	defer upstream.Close()
	h := alignMux(t, upstream.URL)

	// 建任务（前端适配后字段）+ 启动。
	code, created := call(t, h, "POST", "/api/next/tasks",
		`{"title":"评估","scope":{"hosts":[],"domains":["example.com"],"cidrs":[],"subject":"测试单位","record":"AUTH-1"},"objective":"摸清攻击面"}`, nil)
	if code != 201 || created["id"] == "" {
		t.Fatalf("建任务失败 %d %v", code, created)
	}
	taskID := created["id"].(string)
	code, started := call(t, h, "POST", "/api/next/tasks/"+taskID+"/start", `{}`, nil)
	if code != 200 || started["state"] != "running" {
		t.Fatalf("启动任务失败 %d %v", code, started)
	}

	// 三大 AI 开关状态与切换（含关闭后真拒绝）。
	code, systems := call(t, h, "GET", "/api/next/systems", "", nil)
	if code != 200 || len(systems["systems"].([]any)) != 3 {
		t.Fatalf("systems 列表失败 %d %v", code, systems)
	}
	code, tog := call(t, h, "POST", "/api/next/systems/attack-surface/toggle", `{"enabled":false}`, nil)
	if code != 200 || tog["enabled"] != false {
		t.Fatalf("关攻击面失败 %d %v", code, tog)
	}
	code, _ = call(t, h, "POST", "/api/next/attack-surface",
		`{"task_id":"`+taskID+`","assets":[{"id":"ui-asset-1","kind":"domain","target":"example.com","evidence":"manual:operator-ui"}]}`, nil)
	if code != 409 {
		t.Fatalf("关闭后攻击面应 409，实际 %d", code)
	}
	code, tog = call(t, h, "POST", "/api/next/systems/attack-surface/toggle", `{"enabled":true}`, nil)
	if code != 200 || tog["enabled"] != true {
		t.Fatalf("开攻击面失败 %d %v", code, tog)
	}
	code, _ = call(t, h, "POST", "/api/next/systems/nope/toggle", `{"enabled":true}`, nil)
	if code != 404 {
		t.Fatalf("未知子系统应 404，实际 %d", code)
	}

	// 攻击面运行（无 LLM 降级出条目）。
	code, surf := call(t, h, "POST", "/api/next/attack-surface",
		`{"task_id":"`+taskID+`","assets":[{"id":"ui-asset-1","kind":"login-entry","target":"login.example.com","evidence":"manual:operator-ui"}]}`, nil)
	if code != 200 || len(surf["entries"].([]any)) == 0 {
		t.Fatalf("攻击面运行失败 %d %v", code, surf)
	}
	entries := surf["entries"]

	// 参谋运行（带攻击面条目作证据）。
	entriesJSON, _ := json.Marshal(entries)
	code, adv := call(t, h, "POST", "/api/next/advisor",
		`{"task_id":"`+taskID+`","input":{"objective":"摸清攻击面","entries":`+string(entriesJSON)+`}}`, nil)
	if code != 200 || adv["recommendations"] == nil {
		t.Fatalf("参谋运行失败 %d %v", code, adv)
	}
	// 参谋开关关闭后拒绝。
	_, _ = call(t, h, "POST", "/api/next/systems/advisor/toggle", `{"enabled":false}`, nil)
	code, _ = call(t, h, "POST", "/api/next/advisor",
		`{"task_id":"`+taskID+`","input":{"objective":"x","entries":`+string(entriesJSON)+`}}`, nil)
	if code != 409 {
		t.Fatalf("关闭后参谋应 409，实际 %d", code)
	}
	_, _ = call(t, h, "POST", "/api/next/systems/advisor/toggle", `{"enabled":true}`, nil)

	// 续跳开关（followup/enabled 与 systems/followup 同源）。
	code, fu := call(t, h, "POST", "/api/next/followup/enabled", `{"enabled":true}`, nil)
	if code != 200 || fu["enabled"] != true {
		t.Fatalf("续跳开启失败 %d %v", code, fu)
	}
	code, health := call(t, h, "GET", "/api/next/followup/health", "", nil)
	if code != 200 || health["enabled"] != true {
		t.Fatalf("续跳健康应 enabled=true %d %v", code, health)
	}

	// 内网分析。
	code, intra := call(t, h, "POST", "/api/next/intranet",
		`{"task_id":"`+taskID+`","input":{"hosts":[{"id":"ui-host-1","hostname":"login.example.com","evidence":"manual:operator-ui"}]}}`, nil)
	if code != 200 || intra["nodes"] == nil {
		t.Fatalf("内网分析失败 %d %v", code, intra)
	}

	// 审批：预置 -> 列表 -> decide 批准 -> execute 真执行低风险工具。
	code, seed := call(t, h, "POST", "/test/seed-approval", `{"task_id":"`+taskID+`"}`, nil)
	if code != 200 {
		t.Fatalf("预置审批失败 %d %v", code, seed)
	}
	apprID := seed["id"].(string)
	code, list := call(t, h, "GET", "/api/next/approvals?status=pending&task_id="+taskID, "", nil)
	if code != 200 || len(list["approvals"].([]any)) == 0 {
		t.Fatalf("审批列表失败 %d %v", code, list)
	}
	code, decided := call(t, h, "POST", "/api/next/approvals/"+apprID+"/decide",
		`{"approve":true,"decided_by":"admin","reason":"ok"}`, nil)
	if code != 200 || decided["status"] != "approved" {
		t.Fatalf("审批决定失败 %d %v", code, decided)
	}
	code, execRes := call(t, h, "POST", "/api/next/approvals/"+apprID+"/execute", `{}`, nil)
	if code != 200 || execRes["execution_status"] != "ok" {
		t.Fatalf("批准后执行失败 %d %v", code, execRes)
	}

	// 工具手动执行（suggestion 形态）。
	code, toolRes := call(t, h, "POST", "/api/next/tools/execute",
		`{"task_id":"`+taskID+`","suggestion":{"source":"manual","tool":"asset_import","args":{"source":"manual","content":"a.example.com"},"evidence_refs":["manual:operator-ui"]}}`, nil)
	if code != 200 || toolRes["execution_status"] != "ok" {
		t.Fatalf("工具执行失败 %d %v", code, toolRes)
	}

	// LLM 配置往返（含网关/备用/分配预算等管理中心字段）+ 连接测试。
	put := `{"providers":[{"name":"local","kind":"openai","base_url":"` + upstream.URL + `","enabled":true,` +
		`"source_type":"local","protocol":"openai-compatible","api_key_env":"LOCAL_LLM_KEY"}],` +
		`"gateways":[{"id":"gw1","name":"relay1","kind":"relay","base_url":"http://127.0.0.1:9","auth_env":"RELAY_KEY","enabled":true}],` +
		`"models":[{"id":"m1","provider":"local","upstream_model":"m1","name":"m1","gateway":"relay1",` +
		`"input_price_per_m":1,"output_price_per_m":2,"price_effective_at":"2026-12-24","enabled":true}],` +
		`"assignments":[{"agent_kind":"advisor","model_id":"m1","budget_tokens":1000,"fallbacks":["m1"]}],` +
		`"default_model":"m1","fallback_model":"m1","failover_enabled":true}`
	code, putRes := call(t, h, "PUT", "/api/next/llm/config", put, nil)
	if code != 200 || putRes["ok"] != true {
		t.Fatalf("LLM 配置保存失败 %d %v", code, putRes)
	}
	code, got := call(t, h, "GET", "/api/next/llm/config", "", nil)
	cfg, _ := got["config"].(map[string]any)
	if code != 200 || cfg["fallback_model"] != "m1" || len(cfg["gateways"].([]any)) != 1 {
		t.Fatalf("LLM 配置回显不全 %d %v", code, got)
	}
	code, testRes := call(t, h, "POST", "/api/next/llm/test", `{"provider":"local","model":"m1"}`, nil)
	if code != 200 || testRes["ok"] != true {
		t.Fatalf("LLM 连接测试失败 %d %v", code, testRes)
	}

	// cluster（第五轮 M2）：admin JWT（本 mux 角色恒 admin）无集群
	// token 可用；带 token 注册/心跳/节点/分发全通。非 admin 无
	// token 的 401 在 cluster_test 覆盖。
	code, _ = call(t, h, "POST", "/api/next/cluster/register", `{"id":"w1","addr":"http://w1:8787","capacity":2}`, nil)
	if code != 200 {
		t.Fatalf("cluster admin JWT 无 token 应 200，实际 %d", code)
	}
	hdr := map[string]string{"X-Cluster-Token": "test-cluster-token"}
	code, regRes := call(t, h, "POST", "/api/next/cluster/register",
		`{"id":"w1","addr":"http://w1:8787","capacity":2,"labels":{"zone":"compose"}}`, hdr)
	if code != 200 || regRes["ok"] != true {
		t.Fatalf("cluster 注册失败 %d %v", code, regRes)
	}
	code, _ = call(t, h, "POST", "/api/next/cluster/heartbeat", `{"id":"w1"}`, hdr)
	if code != 200 {
		t.Fatalf("cluster 心跳失败 %d", code)
	}
	code, nodes := call(t, h, "GET", "/api/next/cluster/nodes", "", hdr)
	if code != 200 || len(nodes["nodes"].([]any)) != 1 {
		t.Fatalf("cluster 节点列表失败 %d %v", code, nodes)
	}
	code, disp := call(t, h, "POST", "/api/next/cluster/dispatch",
		`{"task_id":"`+taskID+`","required_labels":{"zone":"compose"}}`, hdr)
	if code != 200 || disp["node"] == nil {
		t.Fatalf("cluster 分发失败 %d %v", code, disp)
	}
}
