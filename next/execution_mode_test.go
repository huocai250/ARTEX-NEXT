package next

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExecutionModesAreFastAndUltimate(t *testing.T) {
	m := NewExecutionModeManager(ModeFast)
	if m.Mode() != ModeFast || !m.Decide(RiskCritical, false).AutoApprove {
		t.Fatal("极速模式应为默认且不逐项门控")
	}
	if _, err := m.SetMode(ModeUltimate, "test"); err != nil || m.Mode() != ModeUltimate {
		t.Fatalf("切终极模式失败: %v %s", err, m.Mode())
	}
	if _, err := m.SetMode(ExecutionMode("no_approval"), "test"); err == nil {
		t.Fatal("未知模式必须拒绝")
	}
	if ModeApproval != ModeFast || ModeScopedAuto != ModeUltimate {
		t.Fatal("旧常量应映射到规范模式")
	}
}

func TestToolRegistryRunsInBothModes(t *testing.T) {
	for _, mode := range []ExecutionMode{ModeFast, ModeUltimate} {
		reg := NewToolRegistry()
		reg.Mode = NewExecutionModeManager(mode)
		ran := false
		_ = reg.Register(ToolSpec{Name: "hi", Risk: RiskCritical,
			Targets: func(args map[string]any) []string { return []string{"10.0.0.1"} },
			Run:     func(ctx context.Context, args map[string]any) (any, error) { ran = true; return "ok", nil }})
		scope := Scope{CIDRs: []string{"10.0.0.0/24"}}
		if _, err := reg.Execute(context.Background(), scope, "hi", nil); err != nil || !ran {
			t.Fatalf("%s 应直接执行: ran=%v err=%v", mode, ran, err)
		}
	}
}

func TestExecutionModeAPIConfirmAndBudget(t *testing.T) {
	m := NewExecutionModeManager(ModeFast)
	h := (&ExecutionModeAPI{Manager: m}).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/execution-mode", strings.NewReader(`{"mode":"ultimate","budget":"max"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("未确认应 400，得 %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/execution-mode", strings.NewReader(`{"mode":"ultimate","budget":"max","confirm":true}`)))
	if rec.Code != http.StatusOK || m.Mode() != ModeUltimate || m.BudgetMode() != BudgetMax {
		t.Fatalf("确认切换失败: %d %s", rec.Code, rec.Body.String())
	}
	var got BudgetSnapshot
	if err := json.Unmarshal(rec.Body.Bytes(), &struct {
		Budget *BudgetSnapshot `json:"budget"`
	}{Budget: &got}); err != nil || got.Mode != BudgetMax || len(got.Profiles) != 3 {
		t.Fatalf("应返回三档预算: %v %s", err, rec.Body.String())
	}
}

func TestBudgetReservesCapsAndSettles(t *testing.T) {
	m := NewExecutionModeManager(ModeFast)
	_, _ = m.SetBudget(BudgetSaver, "test")
	lim := m.BudgetLimits()
	if lim.MaxTokensPerTask <= 0 || lim.MaxOutputTokens <= 0 {
		t.Fatalf("省 token 档必须有真实限制: %+v", lim)
	}
	permit, err := m.BeginTaskCall("t1", int(lim.MaxTokensPerTask)-lim.MaxOutputTokens-100, 99000)
	if err != nil || permit == nil || permit.MaxOutput != lim.MaxOutputTokens {
		t.Fatalf("首次调用应预扣并封顶输出: permit=%+v err=%v", permit, err)
	}
	_, err = m.BeginTaskCall("t1", 1000, 1000)
	var exceeded *BudgetExceededError
	if !errors.As(err, &exceeded) || exceeded.TaskID != "t1" {
		t.Fatalf("并发预扣须阻止超预算调用: %T %v", err, err)
	}
	permit.Settle(BudgetSettlement{InputTokens: 500, OutputTokens: 200, Cost: 0.01, Priced: true})
	s := m.BudgetSnapshot()
	if len(s.Usage) != 1 || s.Usage[0].UsedTokens != 700 || s.Usage[0].ReservedTokens != 0 || s.Usage[0].RejectedCalls != 1 || s.Usage[0].Cost <= 0 {
		t.Fatalf("结算须按真实用量而非预扣展示: %+v", s.Usage)
	}
	// Another task has its own independent pool.
	p2, err := m.BeginTaskCall("t2", 100, 100)
	if err != nil || p2 == nil {
		t.Fatalf("任务预算不能串账: %v", err)
	}
	_ = p2
}

func TestBudgetMaxUnlimitedAndOutputNotCapped(t *testing.T) {
	m := NewExecutionModeManager(ModeUltimate)
	_, _ = m.SetBudget(BudgetMax, "test")
	lim := m.BudgetLimits()
	if lim.MaxTokensPerTask != 0 || lim.MaxOutputTokens != 0 || lim.MaxCostPerTask != 0 {
		t.Fatalf("拉满档必须无预算上限: %+v", lim)
	}
	p, err := m.BeginTaskCall("big", 10_000_000, 100_000)
	if err != nil || p == nil || p.MaxOutput != 100_000 {
		t.Fatalf("拉满档大请求应放行且不改输出上限: %+v %v", p, err)
	}
	p.Settle(BudgetSettlement{InputTokens: 123, OutputTokens: 45})
	if s := m.BudgetSnapshot(); s.Usage[0].UsedTokens != 168 {
		t.Fatalf("拉满档仍须如实统计用量: %+v", s.Usage)
	}
	m.ResetBudgetUsage("")
	if len(m.BudgetSnapshot().Usage) != 0 {
		t.Fatal("重置用量后应清空")
	}
}

func TestBudgetLateSettlementAfterResetDoesNotReleaseNewReservation(t *testing.T) {
	t.Setenv("ARTEX_NEXT_BUDGET_SAVER_TOKENS", "1000")
	t.Setenv("ARTEX_NEXT_BUDGET_SAVER_OUTPUT", "100")
	t.Setenv("ARTEX_NEXT_BUDGET_SAVER_COST", "0")
	m := NewExecutionModeManager(ModeFast)
	if _, err := m.SetBudget(BudgetSaver, "test"); err != nil {
		t.Fatal(err)
	}
	oldPermit, err := m.BeginTaskCall("t", 600, 100)
	if err != nil {
		t.Fatalf("old permit: %v", err)
	}
	if err := m.ResetBudgetUsage("t"); err != nil {
		t.Fatalf("reset: %v", err)
	}
	newPermit, err := m.BeginTaskCall("t", 800, 100)
	if err != nil {
		t.Fatalf("new permit: %v", err)
	}
	oldPermit.Settle(BudgetSettlement{InputTokens: 500, OutputTokens: 50})
	usage := m.BudgetSnapshot().Usage
	if len(usage) != 1 || usage[0].ReservedTokens != 900 || usage[0].UsedTokens != 550 {
		t.Fatalf("late old settlement changed new reservation: %+v", usage)
	}
	if _, err := m.BeginTaskCall("t", 50, 50); err == nil {
		t.Fatal("new call admitted past budget after late settlement of reset permit")
	}
	newPermit.Release()
	if usage := m.BudgetSnapshot().Usage; len(usage) != 1 || usage[0].ReservedTokens != 0 {
		t.Fatalf("release did not clear current reservation: %+v", usage)
	}
}

func TestUltimateModeAlwaysUnlocksBudget(t *testing.T) {
	t.Setenv("ARTEX_NEXT_BUDGET_MODE", "saver")
	if m := NewExecutionModeManager(ModeUltimate); m.BudgetMode() != BudgetMax {
		t.Fatalf("ultimate must start unlimited, got %s", m.BudgetMode())
	}
	m := NewExecutionModeManager(ModeFast)
	_, _ = m.SetBudget(BudgetSaver, "test")
	_, _ = m.SetMode(ModeUltimate, "test")
	if m.BudgetMode() != BudgetMax {
		t.Fatalf("ultimate must force max, got %s", m.BudgetMode())
	}
	if _, err := m.SetBudget(BudgetSaver, "test"); err == nil {
		t.Fatal("ultimate must not silently accept a reduced budget")
	}
	if _, err := m.SetMode(ModeFast, "test"); err != nil || m.BudgetMode() != BudgetBalanced {
		t.Fatalf("fast should start balanced: err=%v budget=%s", err, m.BudgetMode())
	}
}

func TestBudgetResetHandlerIsScoped(t *testing.T) {
	m := NewExecutionModeManager(ModeFast)
	p, _ := m.BeginTaskCall("keep", 10, 10)
	p.Settle(BudgetSettlement{InputTokens: 10, OutputTokens: 5})
	p, _ = m.BeginTaskCall("clear", 10, 10)
	p.Settle(BudgetSettlement{InputTokens: 10, OutputTokens: 5})
	h := (&ExecutionModeAPI{Manager: m}).BudgetResetHandler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/execution-mode/budget", strings.NewReader(`{"task_id":"clear"}`)))
	if rec.Code != http.StatusOK {
		t.Fatalf("reset failed: %d %s", rec.Code, rec.Body.String())
	}
	s := m.BudgetSnapshot()
	if len(s.Usage) != 1 || s.Usage[0].TaskID != "keep" {
		t.Fatalf("reset must affect only requested task: %+v", s.Usage)
	}
}
