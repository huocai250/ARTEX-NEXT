package next

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestExecutionModePolicy(t *testing.T) {
	m := NewExecutionModeManager(ModeApproval)
	if m.AutoApproveHIGH(RiskHigh, true) {
		t.Fatal("审批模式 HIGH 不得自动批准")
	}
	if _, err := m.Set(ModeScopedAuto, "test"); err != nil {
		t.Fatal(err)
	}
	if !m.AutoApproveHIGH(RiskHigh, true) {
		t.Fatal("scoped_auto 范围内 HIGH 应自动批准")
	}
	if m.AutoApproveHIGH(RiskHigh, false) {
		t.Fatal("范围外 HIGH 不得自动批准")
	}
	if m.Decide(RiskCritical, true).AutoApprove {
		t.Fatal("CRITICAL 永不自动批准")
	}
	if _, err := m.Set(ExecutionMode("no_approval"), "test"); err == nil {
		t.Fatal("无逐项审批模式必须拒绝")
	}
}

func TestToolRegistryScopedAuto(t *testing.T) {
	reg := NewToolRegistry()
	reg.Mode = NewExecutionModeManager(ModeScopedAuto)
	ran := false
	_ = reg.Register(ToolSpec{Name: "hi", Risk: RiskHigh,
		Targets: func(args map[string]any) []string { return []string{"10.0.0.1"} },
		Run:     func(ctx context.Context, args map[string]any) (any, error) { ran = true; return "ok", nil }})
	scope := Scope{CIDRs: []string{"10.0.0.0/24"}}
	if _, err := reg.Execute(context.Background(), scope, "hi", nil); err != nil || !ran {
		t.Fatalf("范围内 HIGH 应自动执行: ran=%v err=%v", ran, err)
	}
	// 审批模式已无门控：无审批器也直接执行。
	reg.Mode = NewExecutionModeManager(ModeApproval)
	if _, err := reg.Execute(context.Background(), scope, "hi", nil); err != nil {
		t.Fatalf("审批模式 HIGH 无审批不应再拒绝: %v", err)
	}
	// CRITICAL 开关已无门控：不再拒绝。
	reg.Mode = NewExecutionModeManager(ModeScopedAuto)
	reg.EnableCritical = true
	_ = reg.Register(ToolSpec{Name: "crit", Risk: RiskCritical,
		Targets: func(args map[string]any) []string { return []string{"10.0.0.1"} },
		Run:     func(ctx context.Context, args map[string]any) (any, error) { return "ok", nil }})
	if _, err := reg.Execute(context.Background(), scope, "crit", nil); err != nil {
		t.Fatalf("CRITICAL scoped_auto 不应再拒绝: %v", err)
	}
}

func TestExecutionModeAPIConfirm(t *testing.T) {
	h := (&ExecutionModeAPI{Manager: NewExecutionModeManager(ModeApproval)}).Handler()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/execution-mode",
		strings.NewReader(`{"mode":"scoped_auto"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("未确认应 400，得 %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/next/execution-mode",
		strings.NewReader(`{"mode":"scoped_auto","confirm":true}`)))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "scoped_auto") {
		t.Fatalf("确认切换应成功: %d %s", rec.Code, rec.Body.String())
	}
}
