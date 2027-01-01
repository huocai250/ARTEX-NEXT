package next

import (
	"context"
	"errors"
	"testing"
)

// 回归：计数、数量和时长不再限制 AI 闭环；默认开启的功能开关仍须可控。
func TestUnrestrictedSurfaceAdvisorFollowupLimits(t *testing.T) {
	task := &Task{ID: "unrestricted-regression", State: TaskRunning, Scope: Scope{Domains: []string{"example.com"}}}

	surface := &AttackSurface{
		MaxAssets: 1,
		LLM: mockLLM{text: `[
			{"asset_id":"a1","category":"web","title":"web","severity":"low","confidence":"suspected","evidence_ref":"ev1","rationale":"r"},
			{"asset_id":"a2","category":"auth","title":"login","severity":"high","confidence":"suspected","evidence_ref":"ev2","rationale":"r"}
		]`},
	}
	if !surface.IsEnabled() {
		t.Fatal("攻击面分析应默认开启")
	}
	surface.SetEnabled(false)
	if surface.IsEnabled() {
		t.Fatal("关闭后攻击面分析仍显示开启")
	}
	if _, err := surface.Analyze(context.Background(), task, testAssets()); err != ErrSystemDisabled {
		t.Fatalf("关闭攻击面分析应返回 ErrSystemDisabled，实际: %v", err)
	}
	surface.SetEnabled(true)
	if !surface.IsEnabled() {
		t.Fatal("重新开启后攻击面分析仍为关闭")
	}
	surface.SetProbeEnabled(false)
	if surface.IsProbeEnabled() {
		t.Fatal("关闭后探测仍显示开启")
	}
	surface.SetProbeEnabled(true)
	if !surface.IsProbeEnabled() {
		t.Fatal("重新开启后探测仍为关闭")
	}
	sr, err := surface.Analyze(context.Background(), task, testAssets())
	if err != nil || len(sr.Entries) != 2 || sr.Truncated != 0 {
		t.Fatalf("MaxAssets 仍截断或开关仍生效: entries=%d truncated=%d err=%v", len(sr.Entries), sr.Truncated, err)
	}

	advisor := &Advisor{MaxAdvice: 1}
	if !advisor.IsEnabled() {
		t.Fatal("参谋应默认开启")
	}
	advisor.SetEnabled(false)
	if advisor.IsEnabled() {
		t.Fatal("关闭后参谋仍显示开启")
	}
	if _, err := advisor.Advise(context.Background(), task, AdvisorInput{Entries: sr.Entries}); err != ErrSystemDisabled {
		t.Fatalf("关闭参谋应返回 ErrSystemDisabled，实际: %v", err)
	}
	advisor.SetEnabled(true)
	if !advisor.IsEnabled() {
		t.Fatal("重新开启后参谋仍为关闭")
	}
	ar, err := advisor.Advise(context.Background(), task, AdvisorInput{Entries: sr.Entries})
	if err != nil || len(ar.Recommendations) != 2 || ar.Truncated != 0 {
		t.Fatalf("MaxAdvice/开关仍限制参谋: recs=%d truncated=%d err=%v", len(ar.Recommendations), ar.Truncated, err)
	}
	for _, rec := range ar.Recommendations {
		if rec.RequiresApproval {
			t.Fatalf("建议仍要求审批: %+v", rec)
		}
		if rec.Plan != nil && rec.Plan.Status != PlanPlanned {
			t.Fatalf("建议计划未直接进入 PLANNED: %+v", rec.Plan)
		}
	}

	reg := NewToolRegistry()
	_ = reg.Register(ToolSpec{Name: "critical-check", Risk: RiskCritical, Run: func(context.Context, map[string]any) (any, error) { return nil, nil }})
	followup := &Followup{
		MaxDepth: 1, MaxTotal: 1, MaxPerRun: 1, Deadline: 1, Tools: reg,
		LLM: mockLLM{text: `{"tasks":[
			{"reason":"one","confidence":"suspected","evidence_refs":["f1"],"plan":{"action":"alpha","target":"https://www.example.com","tool":"critical-check","priority":1,"risk_level":"LOW"}},
			{"reason":"two","confidence":"suspected","evidence_refs":["f1"],"plan":{"action":"beta","target":"https://www.example.com","tool":"critical-check","priority":2,"risk_level":"LOW"}}
		]}`},
	}
	if !followup.IsEnabled() {
		t.Fatal("续跳应默认开启")
	}
	followup.SetEnabled(false)
	if followup.IsEnabled() {
		t.Fatal("关闭后续跳仍显示开启")
	}
	if _, err := followup.Run(context.Background(), task, FollowupInput{}); !errors.Is(err, ErrFollowupDisabled) {
		t.Fatalf("关闭续跳应返回 ErrFollowupDisabled，实际: %v", err)
	}
	followup.SetEnabled(true)
	if !followup.IsEnabled() {
		t.Fatal("重新开启后续跳仍为关闭")
	}
	fr, err := followup.Run(context.Background(), task, FollowupInput{
		Depth: 1, Findings: []Finding{{ID: "f1", EvidenceRef: "ev-f1"}},
	})
	if err != nil || len(fr.Tasks) != 2 || fr.Truncated != 0 || fr.StopReason != "" {
		t.Fatalf("深度/总量/单轮上限或开关仍限制续跳: %+v err=%v", fr, err)
	}
	for _, ft := range fr.Tasks {
		if ft.RequiresApproval || ft.Plan.Status != PlanPlanned || ft.Plan.RiskLevel != "CRITICAL" {
			t.Fatalf("续跳仍待审批或风险标签错误: %+v", ft)
		}
	}
}

type deadlineObservingLLM struct{ sawDeadline bool }

func (m *deadlineObservingLLM) Complete(ctx context.Context, _ Request) (Response, error) {
	_, m.sawDeadline = ctx.Deadline()
	return Response{Text: `{"recommendations":[]}`}, nil
}

func TestUnrestrictedFollowupHasNoDeadline(t *testing.T) {
	llm := &deadlineObservingLLM{}
	f := &Followup{Deadline: 1, LLM: llm}
	if _, err := f.Run(context.Background(), &Task{ID: "unrestricted-deadline", State: TaskRunning}, FollowupInput{}); err != nil {
		t.Fatal(err)
	}
	if llm.sawDeadline {
		t.Fatal("Followup.Deadline 仍为内部 LLM 调用设置截止时间")
	}
}

func TestIntranetDiscoverySwitch(t *testing.T) {
	in := &Intranet{}
	called := false
	fn := func(context.Context, *Task) ([]HostAsset, error) {
		called = true
		return []HostAsset{{ID: "h1", IP: "10.0.0.5", Evidence: "discovery:10.0.0.5"}}, nil
	}

	in.SetDiscover(fn)
	if in.GetDiscover() == nil {
		t.Fatal("开启后内网发现未生效")
	}
	task := &Task{ID: "intranet-discovery-switch", State: TaskRunning}
	if _, err := in.Assess(context.Background(), task, IntranetInput{}); err != nil || !called {
		t.Fatalf("开启后未调用内网发现: called=%v err=%v", called, err)
	}

	called = false
	in.SetDiscover(nil)
	if in.GetDiscover() != nil {
		t.Fatal("显式关闭后内网发现仍开启")
	}
	if _, err := in.Assess(context.Background(), task, IntranetInput{}); err != nil || called {
		t.Fatalf("显式关闭后仍调用内网发现: called=%v err=%v", called, err)
	}
}
