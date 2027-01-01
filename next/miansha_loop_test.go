package next

import (
	"context"
	"strings"
	"testing"
	"time"
)

func mianshaLoopPlanEvent(id, target string, params map[string]any) AgentEvent {
	return AgentEvent{
		Type: "recommendation",
		Payload: map[string]any{"recommendation": Recommendation{
			ID: id, Kind: AdviceTool, Title: "MianSha automation step", RiskLevel: "HIGH",
			EvidenceRefs: []string{"miansha-evidence:" + id}, Confidence: ConfConfirmed,
			Plan: &PlanTask{
				TaskID: id, Target: target, Action: "miansha " + id, Tool: "miansha_control",
				Parameters: params, Priority: 1, RiskLevel: "HIGH",
				Evidence: []string{"miansha-evidence:" + id}, Status: PlanPending,
			},
		}},
	}
}

func TestClosedLoopUsesMianshaEndpointAndOnlyTrustsSuccessfulReceipt(t *testing.T) {
	for _, tc := range []struct {
		name         string
		execResult   MianshaResult
		wantAchieved bool
	}{
		{
			name:         "authenticated exec completes requested outcome",
			execResult:   MianshaResult{OK: true, Output: "miansha-win-user\r\n"},
			wantAchieved: true,
		},
		{
			name:         "failed exec never completes objective",
			execResult:   MianshaResult{OK: false, ExitCode: 7, Output: "denied"},
			wantAchieved: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			tasks := NewTaskManager(nil)
			task, err := tasks.Create("miansha closed loop", Scope{Domains: []string{"win-tool.local"}}, Quota{})
			if err != nil {
				t.Fatal(err)
			}
			if err := tasks.Transition(task.ID, TaskRunning); err != nil {
				t.Fatal(err)
			}
			mode := NewExecutionModeManager(ModeFast)
			budget := BudgetBalanced
			if _, _, err := mode.UpdatePolicy(ModeFast, &budget, "test"); err != nil {
				t.Fatal(err)
			}
			c := NewCoordinator(tasks)
			c.Hub = NewContextHub(nil)
			c.Tools = NewToolSystem(nil)
			if err := c.Tools.RegisterBuiltins(); err != nil {
				t.Fatal(err)
			}
			c.Approvals = NewApprovalManager(nil)
			c.Mode = mode
			if err := c.Register(AgentAttackSurface, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
				return nil, nil
			}); err != nil {
				t.Fatal(err)
			}
			hub := c.Tools.Miansha
			agentID, token, err := hub.Register(MianshaRegistration{Name: "win-loop", Hostname: "win-loop", OS: "windows", Arch: "amd64", Version: "test"})
			if err != nil {
				t.Fatal(err)
			}

			agentErr := make(chan error, 1)
			go func() {
				ticker := time.NewTicker(5 * time.Millisecond)
				defer ticker.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-ticker.C:
						commands, err := hub.Poll(agentID, token)
						if err != nil {
							select {
							case agentErr <- err:
							default:
							}
							return
						}
						for _, command := range commands {
							result := MianshaResult{CommandID: command.ID, OK: true}
							switch command.Action {
							case "ping":
								result.Output = "pong"
							case "exec":
								result = tc.execResult
								result.CommandID = command.ID
							default:
								result = MianshaResult{CommandID: command.ID, OK: false, Error: "unexpected fixture action " + command.Action}
							}
							if err := hub.SubmitResult(agentID, token, result); err != nil {
								select {
								case agentErr <- err:
								default:
								}
								return
							}
						}
					}
				}
			}()

			calls := 0
			if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
				calls++
				switch calls {
				case 1:
					return []AgentEvent{mianshaLoopPlanEvent("control-ping", "miansha:"+agentID, map[string]any{
						"action": "run", "agent_id": agentID, "operation": "ping", "wait_sec": 2,
					})}, nil
				case 2:
					return []AgentEvent{mianshaLoopPlanEvent("followup-exec", "miansha:"+agentID, map[string]any{
						"action": "run", "agent_id": agentID, "operation": "exec", "command": "whoami", "wait_sec": 2,
					})}, nil
				default:
					return nil, nil
				}
			}); err != nil {
				t.Fatal(err)
			}
			res, err := c.RunClosedLoop(ctx, task.ID, "接管后执行 whoami 并返回命令回显", nil)
			if err != nil {
				t.Fatalf("closed loop: %v", err)
			}
			select {
			case err := <-agentErr:
				t.Fatalf("fixture agent: %v", err)
			default:
			}
			joined := strings.Join(res.VerifiedEvidence, "\n")
			if !strings.Contains(joined, "tool:miansha_control@miansha:"+agentID+"#miansha-ping:") {
				t.Fatalf("control ping evidence missing: %v", res.VerifiedEvidence)
			}
			history := strings.Join(c.Hub.Get(ctx, task.ID).History, "\n")
			if tc.wantAchieved {
				if !res.Achieved || res.StopReason != AutomationObjectiveVerified || calls != 2 || res.Rounds != 2 || len(res.Executions) != 2 {
					t.Fatalf("requested MianSha outcome not verified: achieved=%v reason=%s calls=%d rounds=%d executions=%d note=%s",
						res.Achieved, res.StopReason, calls, res.Rounds, len(res.Executions), res.StopNote)
				}
				if !strings.Contains(joined, "followup:miansha_control@miansha:"+agentID+"#action=exec;sha256=") {
					t.Fatalf("successful receipt evidence missing: %v", res.VerifiedEvidence)
				}
				if !strings.Contains(history, "miansha-win-user") {
					t.Fatalf("shared history lacks authenticated endpoint output: %s", history)
				}
			} else {
				if res.Achieved || res.StopReason != AutomationFrontierExhausted || calls != 3 || len(res.Executions) != 2 {
					t.Fatalf("failed MianSha exec was falsely treated as objective proof: achieved=%v reason=%s calls=%d executions=%d note=%s",
						res.Achieved, res.StopReason, calls, len(res.Executions), res.StopNote)
				}
				if strings.Contains(joined, "action=exec;sha256=") {
					t.Fatalf("failed command leaked into follow-up evidence: %v", res.VerifiedEvidence)
				}
			}
		})
	}
}
