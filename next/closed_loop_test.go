package next

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func newLoopHarness(t *testing.T, initial ExecutionMode, budget BudgetMode) (*Coordinator, *Task, *ExecutionModeManager) {
	t.Helper()
	tasks := NewTaskManager(nil)
	task, err := tasks.Create("loop", Scope{Domains: []string{"example.com"}}, Quota{})
	if err != nil {
		t.Fatal(err)
	}
	if err := tasks.Transition(task.ID, TaskRunning); err != nil {
		t.Fatal(err)
	}
	mgr := NewExecutionModeManager(initial)
	if initial != ModeUltimate {
		if _, _, err := mgr.UpdatePolicy(initial, &budget, "test"); err != nil {
			t.Fatal(err)
		}
	}
	c := NewCoordinator(tasks)
	c.Hub = NewContextHub(nil)
	c.Tools = NewToolSystem(NewToolRegistry())
	c.Approvals = NewApprovalManager(nil)
	c.Mode = mgr
	if err := c.Register(AgentAttackSurface, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	return c, task, mgr
}

func registerLoopTool(t *testing.T, c *Coordinator, name string, adapter ToolAdapter) {
	t.Helper()
	def := ToolDef{
		Name: name, Category: "probe", Description: "closed-loop test probe",
		Version: "1", ExecMode: "adapter", Risk: RiskLow, OutputFormat: "json",
		Params:  []ParamSpec{{Name: "target", Type: ParamTarget, Required: true}},
		Adapter: adapter,
	}
	if err := c.Tools.RegisterDef(def); err != nil {
		t.Fatalf("register %s: %v", name, err)
	}
}

func loopPlanEvent(id, tool string) AgentEvent {
	return AgentEvent{
		Type: "recommendation",
		Payload: map[string]any{"recommendation": Recommendation{
			ID: id, Kind: AdviceTool, Title: "next controlled step", RiskLevel: "LOW",
			EvidenceRefs: []string{"evidence:" + id}, Confidence: ConfConfirmed,
			Plan: &PlanTask{
				TaskID: id, Target: "example.com", Action: "test " + tool, Tool: tool,
				Parameters: map[string]any{"target": "example.com"},
				Priority:   1, RiskLevel: "LOW", Evidence: []string{"evidence:" + id},
				Status: PlanPending,
			},
		}},
	}
}

func TestRunClosedLoopFeedsExecutionBackThenStopsOnVerifiedControl(t *testing.T) {
	c, task, _ := newLoopHarness(t, ModeFast, BudgetBalanced)
	registerLoopTool(t, c, "loop_progress", func(context.Context, map[string]any) (any, []any, error) {
		return map[string]any{"changed": true}, []any{map[string]any{
			"title": "new attack surface", "severity": "info", "evidence": "artifact://step-one",
		}}, nil
	})
	registerLoopTool(t, c, "loop_verify", func(context.Context, map[string]any) (any, []any, error) {
		return map[string]any{
			"control_verified": true, "evidence_refs": []string{"artifact://proof-1"},
		}, nil, nil
	})
	calls, feedbackSeen := 0, false
	if err := c.Register(AgentAdvisor, func(_ context.Context, task *Task, _ map[string]any) ([]AgentEvent, error) {
		calls++
		if calls == 1 {
			return []AgentEvent{loopPlanEvent("advice-progress", "loop_progress")}, nil
		}
		if calls == 2 {
			shared := c.Hub.Get(context.Background(), task.ID)
			for _, h := range shared.History {
				if strings.Contains(h, "output=") && strings.Contains(h, `"changed":true`) {
					feedbackSeen = true
				}
			}
			feedbackSeen = feedbackSeen && len(shared.Findings) > 0
			return []AgentEvent{loopPlanEvent("advice-verify", "loop_verify")}, nil
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}

	res, err := c.RunClosedLoop(context.Background(), task.ID, "verify control with evidence", nil)
	if err != nil {
		t.Fatalf("closed loop: %v", err)
	}
	if !res.Achieved || res.StopReason != AutomationObjectiveVerified {
		t.Fatalf("expected evidence-backed success, got achieved=%v reason=%s note=%s", res.Achieved, res.StopReason, res.StopNote)
	}
	if calls != 2 || res.Rounds != 2 || len(res.Executions) != 2 {
		t.Fatalf("expected two executed rounds/calls, calls=%d rounds=%d executions=%d", calls, res.Rounds, len(res.Executions))
	}
	if !feedbackSeen {
		t.Fatal("second planning round did not receive real tool history/findings")
	}
	if len(res.RoundTrace) != 2 || res.RoundTrace[0].Executed != 1 || res.RoundTrace[0].Succeeded != 1 ||
		res.RoundTrace[0].NewFindings != 1 || res.RoundTrace[1].Executed != 1 {
		t.Fatalf("unexpected round accounting: %+v", res.RoundTrace)
	}
	if len(res.VerifiedEvidence) != 1 || !strings.Contains(res.VerifiedEvidence[0], "artifact://proof-1") {
		t.Fatalf("proof reference not preserved: %v", res.VerifiedEvidence)
	}
}

func TestRunClosedLoopStopsAtStableFrontierWithoutRepeatingTool(t *testing.T) {
	c, task, _ := newLoopHarness(t, ModeFast, BudgetBalanced)
	var toolCalls int
	registerLoopTool(t, c, "loop_progress", func(context.Context, map[string]any) (any, []any, error) {
		toolCalls++
		return map[string]any{"changed": false}, nil, nil
	})
	var adviceCalls int
	if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		adviceCalls++
		// Fresh advice IDs make these new events. The identical tool, target and
		// parameters must still be suppressed by the execution frontier.
		return []AgentEvent{loopPlanEvent("advice-same-"+string(rune('a'+adviceCalls)), "loop_progress")}, nil
	}); err != nil {
		t.Fatal(err)
	}

	res, err := c.RunClosedLoop(context.Background(), task.ID, "keep trying the same action", nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Achieved || res.StopReason != AutomationFrontierExhausted {
		t.Fatalf("expected frontier stop, got achieved=%v reason=%s", res.Achieved, res.StopReason)
	}
	if adviceCalls != 2 || toolCalls != 1 || res.Deduped != 1 || len(res.Executions) != 1 || res.Rounds != 2 {
		t.Fatalf("unexpected stable-frontier counts: advice=%d tool=%d dedup=%d executions=%d rounds=%d",
			adviceCalls, toolCalls, res.Deduped, len(res.Executions), res.Rounds)
	}
}

func TestRunClosedLoopBudgetStopsNormalButNotUnlimited(t *testing.T) {
	for _, tc := range []struct {
		name     string
		mode     ExecutionMode
		budget   BudgetMode
		stop     AutomationStopReason
		achieved bool
		rounds   int
	}{
		{name: "normal stops", mode: ModeFast, budget: BudgetSaver, stop: AutomationBudgetExhausted, rounds: 1},
		{name: "ultimate continues", mode: ModeUltimate, stop: AutomationObjectiveVerified, achieved: true, rounds: 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, task, mgr := newLoopHarness(t, tc.mode, tc.budget)
			registerLoopTool(t, c, "loop_spend", func(context.Context, map[string]any) (any, []any, error) {
				permit, err := mgr.BeginTaskCall(task.ID, 1_000_000, 1024)
				if permit != nil {
					permit.Settle(BudgetSettlement{InputTokens: 1, OutputTokens: 1})
				}
				return map[string]any{"admitted": err == nil}, nil, nil
			})
			registerLoopTool(t, c, "loop_verify", func(context.Context, map[string]any) (any, []any, error) {
				return map[string]any{
					"control_verified": true, "evidence_refs": []string{"artifact://proof-budget"},
				}, nil, nil
			})
			calls := 0
			if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
				calls++
				if calls == 1 {
					return []AgentEvent{loopPlanEvent("advice-spend", "loop_spend")}, nil
				}
				return []AgentEvent{loopPlanEvent("advice-verify", "loop_verify")}, nil
			}); err != nil {
				t.Fatal(err)
			}

			res, err := c.RunClosedLoop(context.Background(), task.ID, "hit budget or obtain proof", nil)
			if err != nil {
				t.Fatal(err)
			}
			if res.StopReason != tc.stop || res.Achieved != tc.achieved || res.Rounds != tc.rounds || calls != tc.rounds {
				t.Fatalf("got reason=%s achieved=%v rounds=%d calls=%d, want reason=%s achieved=%v rounds=%d",
					res.StopReason, res.Achieved, res.Rounds, calls, tc.stop, tc.achieved, tc.rounds)
			}
			if tc.mode == ModeFast {
				usage := automationUsage(task.ID, mgr)
				if usage.RejectedCalls == 0 || len(res.Executions) != 1 || len(res.VerifiedEvidence) != 0 {
					t.Fatalf("normal mode must stop for the real rejection without fake proof: usage=%+v executions=%d evidence=%v",
						usage, len(res.Executions), res.VerifiedEvidence)
				}
			} else if len(res.VerifiedEvidence) != 1 || len(res.Executions) != 2 || automationUsage(task.ID, mgr).RejectedCalls != 0 {
				t.Fatalf("ultimate mode should continue to real proof: executions=%d evidence=%v usage=%+v",
					len(res.Executions), res.VerifiedEvidence, automationUsage(task.ID, mgr))
			}
		})
	}
}

func TestVerifiedControlRejectsClaimsWithoutProof(t *testing.T) {
	res := &PipelineResult{Executions: []ToolResult{
		{ToolName: "banner", Target: "example.com", ExecutionStatus: "ok", ExitCode: 0,
			ParsedOutput: map[string]any{"auth_validated": true, "control_verified": true, "evidence_refs": []string{}}},
		{ToolName: "failed-check", Target: "example.com", ExecutionStatus: "error", ExitCode: 1,
			ParsedOutput: map[string]any{"control_verified": true, "evidence_refs": []string{"artifact://untrusted-failure"}}},
	}}
	if got := verifiedControlEvidence(res); len(got) != 0 {
		t.Fatalf("must not infer control from a banner or failed check: %v", got)
	}
	res.Shared = &SharedContext{Paths: []AttackPath{
		{ID: "p1", Target: "example.com", Kind: PathConfirmedConfig, Status: "COMPLETED", Evidence: []string{"config"}},
	}}
	if got := verifiedControlEvidence(res); len(got) != 0 {
		t.Fatalf("config confirmation is not control: %v", got)
	}
	res.Shared.Paths = append(res.Shared.Paths, AttackPath{ID: "p2", Target: "example.com", Kind: PathControlled, Status: "COMPLETED", Evidence: []string{"artifact://path-proof"}})
	if got := verifiedControlEvidence(res); len(got) != 1 || !strings.Contains(got[0], "artifact://path-proof") {
		t.Fatalf("explicit controlled path proof was not recognized: %v", got)
	}
}

// A planner/advisor failure is a normal stop path, not a reason to panic when
// the coordinator is used without a context hub (for example an embedded runner).
func TestFailLoopRoundWithoutHubPreservesError(t *testing.T) {
	c := &Coordinator{}
	res := &PipelineResult{TaskID: "task-without-hub"}
	cause := errors.New("planner dispatch failed")
	got, err := c.failLoopRound(res, 1, 0, 0, 0, cause)
	if !errors.Is(err, cause) || got.StopReason != AutomationStageError || len(got.RoundTrace) != 1 || got.Shared != nil {
		t.Fatalf("unexpected failed-round result: res=%+v err=%v", got, err)
	}
}
