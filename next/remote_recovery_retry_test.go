package next

import (
	"context"
	"strings"
	"testing"
)

func TestClosedLoopRetriesFailedRemoteActionOnlyAfterVerifiedRecovery(t *testing.T) {
	c, task, _ := newLoopHarness(t, ModeUltimate, BudgetBalanced)
	const (
		sessionID = "0123456789abcdef01234567"
		target    = "https://target.example/art_fixture.php"
	)
	c.Tools.Remotes.mu.Lock()
	c.Tools.Remotes.sessions[sessionID] = &remoteRecord{
		session: RemoteSession{ID: sessionID, Target: target, TaskID: task.ID, Online: false},
		token:   "fixture-secret-never-in-evidence",
	}
	c.Tools.Remotes.mu.Unlock()

	execCalls, pingCalls := 0, 0
	def := ToolDef{
		Name: "remote_session", Category: "remote", Description: "recovery retry fixture",
		Version: "1", ExecMode: "adapter", Risk: RiskHigh, OutputFormat: "json",
		Params: []ParamSpec{
			{Name: "target", Type: ParamTarget, Required: true},
			{Name: "action", Type: ParamString, Required: true},
			{Name: "session_id", Type: ParamString, Required: true},
			{Name: "command", Type: ParamString},
		},
		Adapter: func(_ context.Context, args map[string]any) (any, []any, error) {
			switch argString(args, "action") {
			case "exec":
				execCalls++
				if execCalls == 1 {
					return nil, nil, ErrRemoteOffline
				}
				return map[string]any{
					"ok": true, "action": "exec",
					"result":  map[string]any{"exit_code": int64(0), "output_bytes": int64(9)},
					"session": RemoteSession{ID: sessionID, Target: target, TaskID: task.ID, Online: true},
				}, nil, nil
			case "ping":
				pingCalls++
				c.Tools.Remotes.mu.Lock()
				c.Tools.Remotes.sessions[sessionID].session.Online = true
				c.Tools.Remotes.mu.Unlock()
				return map[string]any{
					"ok": true, "action": "ping", "control_verified": true,
					"evidence_refs": []string{"artifact://recovered-ping"},
					"result":        map[string]any{"evidence_refs": []string{"artifact://recovered-ping"}},
					"session":       RemoteSession{ID: sessionID, Target: target, TaskID: task.ID, Online: true},
				}, nil, nil
			default:
				t.Fatalf("unexpected action %q", argString(args, "action"))
				return nil, nil, nil
			}
		},
	}
	if err := c.Tools.registerBuiltinDef(def); err != nil {
		t.Fatalf("register fixture: %v", err)
	}

	execParams := map[string]any{"action": "exec", "session_id": sessionID, "command": "whoami"}
	pingParams := map[string]any{"action": "ping", "session_id": sessionID}
	calls := 0
	if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		calls++
		switch calls {
		case 1:
			return []AgentEvent{automationPlanEvent("exec-offline", "remote_session", target, execParams)}, nil
		case 2:
			return []AgentEvent{automationPlanEvent("recover-ping", "remote_session", target, pingParams)}, nil
		case 3:
			// Deliberately identical to the failed first attempt. The recovery
			// must reopen this exact key, without bypassing normal dedupe for
			// successful attempts or nonzero command exits.
			return []AgentEvent{automationPlanEvent("exec-after-recovery", "remote_session", target, execParams)}, nil
		default:
			return nil, nil
		}
	}); err != nil {
		t.Fatal(err)
	}

	res, err := c.RunClosedLoop(context.Background(), task.ID, "接管后执行 whoami 并返回命令回显", nil)
	if err != nil {
		t.Fatalf("closed loop: %v", err)
	}
	if !res.Achieved || res.StopReason != AutomationObjectiveVerified || calls != 3 ||
		execCalls != 2 || pingCalls != 1 || res.Deduped != 0 || len(res.Executions) != 3 {
		t.Fatalf("recovery retry failed: achieved=%v reason=%s note=%s calls=%d exec=%d ping=%d deduped=%d executions=%d",
			res.Achieved, res.StopReason, res.StopNote, calls, execCalls, pingCalls, res.Deduped, len(res.Executions))
	}
	if len(res.RoundTrace) != 3 || res.RoundTrace[0].Failed != 1 || res.RoundTrace[1].Succeeded != 1 || res.RoundTrace[2].Succeeded != 1 {
		t.Fatalf("unexpected recovery round accounting: %+v", res.RoundTrace)
	}
	if len(res.VerifiedEvidence) < 2 || !evidenceContains(res.VerifiedEvidence, "followup:remote_session@") ||
		!evidenceContains(res.VerifiedEvidence, "artifact://recovered-ping") {
		t.Fatalf("missing follow-up or recovery evidence: %v", res.VerifiedEvidence)
	}
}

func evidenceContains(values []string, fragment string) bool {
	for _, value := range values {
		if strings.Contains(value, fragment) {
			return true
		}
	}
	return false
}

func TestRemoteRecoveryRequiresRealStateTransition(t *testing.T) {
	ping := PlanTask{Tool: "remote_session", Parameters: map[string]any{"action": "ping", "session_id": "fixture"}}
	pingOK := ToolResult{ToolName: "remote_session", ExecutionStatus: "ok", ExitCode: 0,
		ParsedOutput: map[string]any{"ok": true, "action": "ping", "control_verified": true}}
	if remoteSessionRecovered(ping, false, pingOK) {
		t.Fatal("pinging an already-online session must not reopen failed actions")
	}
	if !remoteSessionRecovered(ping, true, pingOK) {
		t.Fatal("verified offline-to-online ping was not recognized")
	}
	failedPing := pingOK
	failedPing.ExecutionStatus = "error"
	if remoteSessionRecovered(ping, true, failedPing) {
		t.Fatal("failed ping was treated as recovery")
	}
	reconnect := PlanTask{Tool: "remote_session", Parameters: map[string]any{"action": "reconnect_offline"}}
	noChange := ToolResult{ToolName: "remote_session", ExecutionStatus: "ok", ExitCode: 0,
		ParsedOutput: map[string]any{"ok": true, "action": "reconnect_offline", "online": int64(0), "attempted": int64(0),
			"report": map[string]any{"attempted": 0, "online": 0, "results": []any{}}}}
	if remoteSessionRecovered(reconnect, false, noChange) {
		t.Fatal("no-op reconnect must not reopen failed actions")
	}
	recovered := noChange
	recovered.ParsedOutput = map[string]any{"ok": true, "action": "reconnect_offline", "online": int64(1), "attempted": int64(1),
		"report": map[string]any{"attempted": 1, "online": 1, "results": []any{map[string]any{"id": "fixture", "online": true}}}}
	if !remoteSessionRecovered(reconnect, false, recovered) {
		t.Fatal("reconnect that restored a real session was not recognized")
	}
}

func TestRemoteRecoveryReopensOnlyTheRecoveredSessionsFailedAction(t *testing.T) {
	reconnect := PlanTask{Tool: "remote_session", Parameters: map[string]any{"action": "reconnect_offline"}}
	result := ToolResult{ToolName: "remote_session", ExecutionStatus: "ok", ExitCode: 0,
		ParsedOutput: map[string]any{"ok": true, "action": "reconnect_offline", "online": int64(1), "attempted": int64(2),
			"report": map[string]any{"attempted": 2, "online": 1, "results": []any{
				map[string]any{"id": "session-other", "online": true},
				map[string]any{"id": "session-ours", "online": false, "error": "still offline"},
			}}}}
	recovered := recoveredRemoteSessionIDs(reconnect, false, result)
	if len(recovered) != 1 {
		t.Fatalf("expected only the genuinely recovered session, got %v", recovered)
	}
	if _, ok := recovered["session-other"]; !ok {
		t.Fatalf("recovered other session missing: %v", recovered)
	}
	if _, ok := recovered["session-ours"]; ok {
		t.Fatalf("still-offline session was reported recovered: %v", recovered)
	}

	ourKey := planExecutionKey(PlanTask{Tool: "remote_session", Parameters: map[string]any{"action": "exec", "session_id": "session-ours", "command": "id"}})
	otherKey := planExecutionKey(PlanTask{Tool: "remote_session", Parameters: map[string]any{"action": "exec", "session_id": "session-other", "command": "id"}})
	executed := map[string]bool{ourKey: true, otherKey: true}
	failed := map[string]string{ourKey: "session-ours", otherKey: "session-other"}
	if reopened := reopenRecoveredRemoteActions(executed, failed, recovered); reopened != 1 {
		t.Fatalf("expected exactly one reopened failed action, got %d", reopened)
	}
	if !executed[ourKey] || failed[ourKey] != "session-ours" {
		t.Fatal("recovering another task's session reopened our still-offline action")
	}
	if executed[otherKey] {
		t.Fatal("failed action belonging to the recovered session was not reopened")
	}
	if _, exists := failed[otherKey]; exists {
		t.Fatal("recovered session's failed marker was not cleared")
	}
}
