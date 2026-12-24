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

func TestToolScopeCriticalApproval(t *testing.T) {
	sys := NewToolSystem(nil)
	sys.Runner = &mockRunner{out: `{"ok":true}`}
	audit := &memAudit{}
	sys.Audit = audit
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	// 越界拒（自报 LOW 也没用，风险以注册表为准）
	_, err := sys.ExecuteSuggestion(ctx, toolTask(), ToolSuggestion{
		Source: "advisor", Tool: "vuln_scan", Target: "evil.other.com",
		EvidenceRefs: []string{"e1"}, ClaimedRisk: "LOW"})
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("越界应拒: %v", err)
	}
	// CRITICAL 默认关
	_, err = sys.ExecuteSuggestion(ctx, toolTask(), ToolSuggestion{
		Source: "intranet", Tool: "lateral_validation", Target: "dc.example.com",
		EvidenceRefs: []string{"p1"}})
	if !errors.Is(err, ErrCriticalOff) {
		t.Fatalf("CRITICAL 应默认关: %v", err)
	}
	// HIGH 无审批器拒
	_, err = sys.ExecuteSuggestion(ctx, toolTask(), ToolSuggestion{
		Source: "advisor", Tool: "vuln_scan", Target: "a.example.com",
		EvidenceRefs: []string{"e1"}})
	if !errors.Is(err, ErrNotApproved) {
		t.Fatalf("HIGH 未审批应拒: %v", err)
	}
	// 无证据拒
	_, err = sys.ExecuteSuggestion(ctx, toolTask(), ToolSuggestion{
		Source: "followup", Tool: "dns_lookup", Target: "a.example.com"})
	if !errors.Is(err, ErrEvidenceMissing) {
		t.Fatalf("无证据应拒: %v", err)
	}
	// 空 Scope 全拒
	empty := &Task{ID: "task-2", State: TaskRunning}
	_, err = sys.ExecuteSuggestion(ctx, empty, ToolSuggestion{
		Source: "attack-surface", Tool: "dns_lookup", Target: "a.example.com",
		EvidenceRefs: []string{"e1"}})
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("空 Scope 应全拒: %v", err)
	}
	if len(audit.recs) != 5 {
		t.Fatalf("被拒尝试都应审计，实际 %d", len(audit.recs))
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
	body := `{"task_id":"` + task.ID + `","suggestion":{"source":"advisor","tool":"dns_lookup","target":"a.example.com","evidence_refs":["e1"]}}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/next/tools/execute", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("执行应 200: %d %s", rec.Code, rec.Body.String())
	}
	body = `{"task_id":"` + task.ID + `","suggestion":{"source":"advisor","tool":"dns_lookup","target":"x.other.com","evidence_refs":["e1"]}}`
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("POST", "/api/next/tools/execute", strings.NewReader(body)))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("越界应 403: %d", rec.Code)
	}
}
