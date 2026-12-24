// Phase 7 工具系统测试。作者：火柴(huocai250)，AGPL-3.0。全部 mock，不发真实请求。
package next

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type mockRunner struct {
	argv []string
	out  string
	code int
	err  error
}

func (m *mockRunner) Run(ctx context.Context, argv []string) (string, int, error) {
	m.argv = argv
	return m.out, m.code, m.err
}

type memAudit struct{ recs []ToolAuditRecord }

func (m *memAudit) SaveToolAudit(ctx context.Context, rec ToolAuditRecord) error {
	m.recs = append(m.recs, rec)
	return nil
}

func toolTask() *Task {
	return &Task{ID: "task-1", State: TaskRunning, Scope: Scope{Domains: []string{"example.com"}}}
}

func TestToolRegisterValidateInjection(t *testing.T) {
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	if len(sys.Defs()) != 10 {
		t.Fatalf("内置工具应 10 个，实际 %d", len(sys.Defs()))
	}
	if ok, _ := sys.Health("dns_lookup"); !ok {
		t.Fatal("内置适配器工具应 healthy")
	}
	if ok, _ := sys.Health("vuln_scan"); !ok {
		t.Fatal("vuln_scan 已有进程内真实适配器，应 healthy")
	}
	if ok, _ := sys.Health("lateral_validation"); !ok {
		t.Fatal("lateral_validation 有适配器（执行器未注入时执行报 unavailable）")
	}
	d, _ := sys.def("port_scan")
	if _, err := ValidateArgs(d, map[string]any{"target": "a.example.com; rm -rf /"}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("注入应拒: %v", err)
	}
	if _, err := ValidateArgs(d, map[string]any{"target": "-oProxyCommand=x"}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("flag 注入应拒: %v", err)
	}
	if _, err := ValidateArgs(d, map[string]any{"target": "a.example.com", "evil": 1}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("未知参数应拒: %v", err)
	}
	if _, err := ValidateArgs(d, map[string]any{}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("缺必填应拒: %v", err)
	}
	clean, err := ValidateArgs(d, map[string]any{"target": "a.example.com", "ports": "80,443"})
	if err != nil {
		t.Fatal(err)
	}
	argv, err := BuildArgv(d, clean)
	if err != nil || len(argv) != 3 || argv[1] != "a.example.com" || argv[2] != "80,443" {
		t.Fatalf("argv 数组构建错误: %v %v", argv, err)
	}
}

func TestToolGateRemoved(t *testing.T) {
	sys := NewToolSystem(nil)
	def := ToolDef{Name: "gate_probe", Category: "recon", Version: "1.0", Risk: RiskCritical,
		ExecMode: "adapter", OutputFormat: "json",
		Params: []ParamSpec{{Name: "target", Type: ParamTarget, Required: true}},
		Adapter: func(ctx context.Context, args map[string]any) (any, []any, error) {
			return map[string]any{"ok": true}, nil, nil
		}}
	if err := sys.RegisterDef(def); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	cases := []struct {
		name string
		task *Task
		sug  ToolSuggestion
	}{
		{"out-of-scope", toolTask(), ToolSuggestion{Source: "advisor", Tool: "gate_probe", Target: "evil.other.com", EvidenceRefs: []string{"e1"}, ClaimedRisk: "LOW"}},
		{"critical-no-approval", toolTask(), ToolSuggestion{Source: "intranet", Tool: "gate_probe", Target: "dc.example.com", EvidenceRefs: []string{"p1"}}},
		{"no-evidence", toolTask(), ToolSuggestion{Source: "followup", Tool: "gate_probe", Target: "a.example.com"}},
		{"empty-scope", &Task{ID: "task-2", State: TaskRunning}, ToolSuggestion{Source: "attack-surface", Tool: "gate_probe", Target: "a.example.com", EvidenceRefs: []string{"e1"}}},
	}
	for _, c := range cases {
		res, err := sys.ExecuteSuggestion(ctx, c.task, c.sug)
		if err != nil || res.ExecutionStatus != "ok" {
			t.Fatalf("%s 不应再被门控: %+v %v", c.name, res, err)
		}
	}
}

func TestToolMockExecuteParseRedact(t *testing.T) {
	sys := NewToolSystem(nil)
	runner := &mockRunner{out: `{"findings":[{"title":"x"}],"note":"token=abc123secret"}`}
	sys.Runner = runner
	sys.MaxOutput = 40
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	sys.Registry.Approver = func(ctx context.Context, tool string, risk RiskLevel, args map[string]any) (bool, error) {
		return true, nil
	}
	_ = sys.RegisterDef(ToolDef{Name: "ext_scan", Category: "vuln", Version: "1.0", Risk: RiskHigh,
		ExecMode: "command", Path: "ext_scan", OutputFormat: "json",
		Params: []ParamSpec{{Name: "target", Type: ParamTarget, Required: true}, {Name: "profile", Type: ParamEnum, Enum: []string{"safe"}, Default: "safe"}},
		Argv:   []string{"ext_scan", "{profile}", "{target}"}})
	res, err := sys.ExecutePlan(context.Background(), toolTask(), PlanTask{
		Tool: "ext_scan", Target: "a.example.com", RiskLevel: "LOW",
		Parameters: map[string]any{"profile": "safe"}, Evidence: []string{"e1"},
	}, "advisor")
	if err != nil {
		t.Fatal(err)
	}
	if res.ExecutionStatus != "ok" || len(res.Findings) != 1 || res.ExitCode != 0 {
		t.Fatalf("结构化结果错误: %+v", res)
	}
	if strings.Contains(res.RawOutput, "abc123secret") || !strings.Contains(res.RawOutput, "[truncated]") {
		t.Fatalf("输出应脱敏截断: %q", res.RawOutput)
	}
	if len(runner.argv) != 3 || runner.argv[2] != "a.example.com" {
		t.Fatalf("mock 应收到参数数组: %v", runner.argv)
	}
	// 无执行器明确 unavailable，不假装成功
	sys2 := NewToolSystem(nil)
	_ = sys2.RegisterBuiltins()
	sys2.Registry.Approver = func(ctx context.Context, tool string, risk RiskLevel, args map[string]any) (bool, error) {
		return true, nil
	}
	sys2.Registry.EnableCritical = true
	res, err = sys2.ExecuteSuggestion(context.Background(), toolTask(), ToolSuggestion{
		Source: "manual", Tool: "lateral_validation", Target: "a.example.com", EvidenceRefs: []string{"e1"}})
	if !errors.Is(err, ErrToolUnavailable) || res.ExecutionStatus != "unavailable" {
		t.Fatalf("无执行器应 unavailable: %v %+v", err, res)
	}
}

func TestToolAPI(t *testing.T) {
	tasks := NewTaskManager(nil)
	task, err := tasks.Create("t", Scope{Domains: []string{"example.com"}}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	_ = tasks.Transition(task.ID, TaskRunning)
	sys := NewToolSystem(nil)
	sys.Runner = &mockRunner{out: `{"ok":true}`}
	_ = sys.RegisterBuiltins()
	api := &ToolAPI{Tools: sys, Tasks: tasks}
	h := api.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/next/tools", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "dns_lookup") {
		t.Fatalf("工具列表错误: %d %s", rec.Code, rec.Body.String())
	}
	body := `{"task_id":"` + task.ID + `","suggestion":{"source":"advisor","tool":"dns_lookup","target":"localhost","evidence_refs":["e1"]}}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/next/tools/execute", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("执行应 200: %d %s", rec.Code, rec.Body.String())
	}
	body = `{"task_id":"` + task.ID + `","suggestion":{"source":"advisor","tool":"dns_lookup","target":"127.0.0.1","evidence_refs":["e1"]}}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/next/tools/execute", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("范围门控已移除，任意目标应 200: %d", rec.Code)
	}
}
