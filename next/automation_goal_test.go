package next

import (
	"context"
	"encoding/base64"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClassifyAutomationGoal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		objective string
		followup  bool
		kinds     []automationGoalKind
	}{
		{name: "deploy control only", objective: "deploy and obtain verified control"},
		{name: "verify control", objective: "验证漏洞并确认已取得目标控制权限"},
		{name: "vulnerability verification is not command execution", objective: "verify command injection vulnerability"},
		{name: "remote command execution vulnerability verification", objective: "验证远程命令执行漏洞是否存在"},
		{name: "english command execution vulnerability verification", objective: "verify remote command execution vulnerability"},
		{name: "execute command", objective: "接管后执行 whoami 并返回命令回显", followup: true, kinds: []automationGoalKind{goalRemoteExec}},
		{name: "english command", objective: "run a command and return its output", followup: true, kinds: []automationGoalKind{goalRemoteExec}},
		{name: "host identity command", objective: "获取目标主机信息、主机名和当前用户", followup: true, kinds: []automationGoalKind{goalRemoteExec}},
		{name: "process inventory command", objective: "查看进程列表和端口监听", followup: true, kinds: []automationGoalKind{goalRemoteExec}},
		{name: "english host inventory", objective: "gather host information and list running processes", followup: true, kinds: []automationGoalKind{goalRemoteExec}},
		{name: "read file", objective: "读取 /etc/passwd 文件内容", followup: true, kinds: []automationGoalKind{goalRemoteRead}},
		{name: "list directory", objective: "列出目标 /srv/app 目录内容", followup: true, kinds: []automationGoalKind{goalRemoteList}},
		{name: "upload file", objective: "上传文件到目标主机", followup: true, kinds: []automationGoalKind{goalRemoteWrite}},
		// The remote adapter has no file-delete action. A successful write or
		// unrelated command must never be promoted to proof of deletion.
		{name: "delete file is not write proof", objective: "接管后删除文件 /srv/app/obsolete.lock", followup: true},
		{name: "english delete file is not write proof", objective: "delete a file after obtaining control", followup: true},
		{name: "multiple concrete outcomes", objective: "执行命令 whoami 并读取 /etc/passwd", followup: true,
			kinds: []automationGoalKind{goalRemoteExec, goalRemoteRead}},
		{name: "broad escalation is never auto proven", objective: "获取 root 权限并完成提权", followup: true},
		{name: "capture flag keeps following up", objective: "利用漏洞获取flag", followup: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := classifyAutomationGoal(tc.objective)
			if profile.requiresFollowup != tc.followup {
				t.Fatalf("requiresFollowup=%v, want %v (kinds=%v)", profile.requiresFollowup, tc.followup, profile.kinds)
			}
			if len(profile.kinds) != len(tc.kinds) {
				t.Fatalf("kinds=%v, want %v", profile.kinds, tc.kinds)
			}
			for i, kind := range tc.kinds {
				if profile.kinds[i] != kind {
					t.Fatalf("kinds=%v, want %v", profile.kinds, tc.kinds)
				}
			}
		})
	}
}

func TestVerifiedFollowupEvidenceRequiresCompleteSuccessfulResults(t *testing.T) {
	result := func(action string, values map[string]any) ToolResult {
		return ToolResult{ToolName: "remote_session", Target: "https://planner-claimed.example/shell.php",
			ExecutionStatus: "ok", ExitCode: 0,
			ParsedOutput: map[string]any{"ok": true, "action": action, "result": values,
				"session": RemoteSession{ID: "0123456789abcdef01234567", Target: "https://target.example/shell.php"}}}
	}
	readHash := strings.Repeat("a", 64)
	valid := &PipelineResult{Executions: []ToolResult{
		result("exec", map[string]any{"exit_code": int64(0), "output_bytes": int64(12), "output_text": "fixture-user"}),
		result("read_file", map[string]any{"bytes": int64(4), "sha256": readHash}),
		result("list_files", map[string]any{"entries": []any{map[string]any{"name": "a"}}, "entry_count": int64(1)}),
		result("write_file", map[string]any{"bytes_written": int64(3)}),
	}}
	evidence := verifiedFollowupEvidence(valid)
	for _, kind := range automationGoalKindOrder {
		if len(evidence[kind]) != 1 || !strings.Contains(evidence[kind][0], "followup:remote_session@") ||
			!strings.Contains(evidence[kind][0], "action="+string(kind)) || !strings.Contains(evidence[kind][0], ";sha256=") {
			t.Fatalf("missing structural evidence for %s: %#v", kind, evidence)
		}
	}
	failedExit := result("exec", map[string]any{"exit_code": int64(7), "output_bytes": int64(12)})
	missingBytes := result("exec", map[string]any{"exit_code": int64(0)})
	shortHash := result("read_file", map[string]any{"bytes": int64(4), "sha256": "abc"})
	noEntries := result("list_files", map[string]any{"entry_count": int64(0)})
	zeroWrite := result("write_file", map[string]any{"bytes_written": int64(0)})
	otherTool := result("exec", map[string]any{"exit_code": int64(0), "output_bytes": int64(12)})
	otherTool.ToolName = "not_remote_session"
	errorStatus := result("exec", map[string]any{"exit_code": int64(0), "output_bytes": int64(12)})
	errorStatus.ExecutionStatus = "error"
	rejected := &PipelineResult{Executions: []ToolResult{failedExit, missingBytes, shortHash, noEntries, zeroWrite, otherTool, errorStatus}}
	if got := verifiedFollowupEvidence(rejected); len(got) != 0 {
		t.Fatalf("incomplete or failed results were accepted as follow-up evidence: %#v", got)
	}
	for _, refs := range evidence {
		for _, ref := range refs {
			if !strings.Contains(ref, "followup:remote_session@target.example#") ||
				strings.Contains(ref, "planner-claimed.example") {
				t.Fatalf("follow-up evidence trusted planner target instead of server-owned session target: %s", ref)
			}
		}
	}
	missingSession := result("exec", map[string]any{"exit_code": int64(0), "output_bytes": int64(12)})
	delete(missingSession.ParsedOutput.(map[string]any), "session")
	if got := verifiedFollowupEvidence(&PipelineResult{Executions: []ToolResult{missingSession}}); len(got) != 0 {
		t.Fatalf("remote receipt without a server-owned session target became evidence: %#v", got)
	}
}

func TestVerifiedFollowupEvidenceAcceptsAuthenticatedWebshellSession(t *testing.T) {
	direct := func(action string, values map[string]any) ToolResult {
		payload := map[string]any{
			"ok": true, "authenticated": true, "http_status": 200, "action": action,
			"endpoint": "https://target.example/art_fixture.php",
		}
		for key, value := range values {
			payload[key] = value
		}
		return ToolResult{ToolName: "webshell_session", Target: "https://planner-claimed.example/art_fixture.php",
			ExecutionStatus: "ok", ExitCode: 0, ParsedOutput: payload}
	}
	readHash := strings.Repeat("b", 64)
	valid := &PipelineResult{Executions: []ToolResult{
		direct("exec", map[string]any{"exit_code": 0, "output_bytes": 9}),
		direct("read", map[string]any{"bytes": 4, "sha256": readHash}),
		direct("list", map[string]any{"entries": []any{map[string]any{"name": "a"}}, "entry_count": 1}),
		direct("write", map[string]any{"bytes_written": 5}),
	}}
	evidence := verifiedFollowupEvidence(valid)
	for _, kind := range automationGoalKindOrder {
		if len(evidence[kind]) != 1 || !strings.Contains(evidence[kind][0], "followup:webshell_session@") ||
			!strings.Contains(evidence[kind][0], "action="+string(kind)) || !strings.Contains(evidence[kind][0], ";sha256=") {
			t.Fatalf("missing authenticated single-shot evidence for %s: %#v", kind, evidence)
		}
	}

	unauthenticated := direct("exec", map[string]any{"exit_code": 0, "output_bytes": 9})
	unauthenticated.ParsedOutput.(map[string]any)["authenticated"] = false
	reportedFailure := direct("exec", map[string]any{"exit_code": 0, "output_bytes": 9})
	reportedFailure.ParsedOutput.(map[string]any)["ok"] = false
	failedExec := direct("exec", map[string]any{"exit_code": 2, "output_bytes": 9})
	missingOutputSize := direct("exec", map[string]any{"exit_code": 0})
	shortHash := direct("read", map[string]any{"bytes": 4, "sha256": "abc"})
	missingEntries := direct("list", map[string]any{"entry_count": 0})
	zeroWrite := direct("write", map[string]any{"bytes_written": 0})
	errorStatus := direct("exec", map[string]any{"exit_code": 0, "output_bytes": 9})
	errorStatus.ExecutionStatus = "error"
	rejected := &PipelineResult{Executions: []ToolResult{
		unauthenticated, reportedFailure, failedExec, missingOutputSize, shortHash, missingEntries, zeroWrite, errorStatus,
	}}
	if got := verifiedFollowupEvidence(rejected); len(got) != 0 {
		t.Fatalf("unauthenticated or incomplete single-shot results were accepted as evidence: %#v", got)
	}

	achieved := &PipelineResult{Executions: []ToolResult{direct("exec", map[string]any{"exit_code": 0, "output_bytes": 9})}}
	if !automationGoalVerified(achieved, classifyAutomationGoal("接管后执行 whoami 并返回命令回显")) || !achieved.Achieved ||
		len(achieved.VerifiedEvidence) != 1 || !strings.Contains(achieved.VerifiedEvidence[0], "followup:webshell_session@") {
		t.Fatalf("successful authenticated command receipt did not satisfy the objective: achieved=%v evidence=%v",
			achieved.Achieved, achieved.VerifiedEvidence)
	}
	if strings.Contains(strings.Join(achieved.VerifiedEvidence, "\n"), "planner-claimed.example") {
		t.Fatalf("webshell evidence trusted planner target over adapter endpoint: %v", achieved.VerifiedEvidence)
	}
}

func TestControlEvidenceUsesServerOwnedTargets(t *testing.T) {
	ping := ToolResult{ToolName: "remote_session", Target: "https://planner-claimed.example/shell.php",
		ExecutionStatus: "ok", ExitCode: 0, ParsedOutput: map[string]any{
			"control_verified": true, "evidence_refs": []string{"webshell-ping:hmac-sha256:fixture"},
			"session": RemoteSession{ID: "0123456789abcdef01234567", Target: "https://actual-session.example/shell.php"},
		}}
	evidence := verifiedControlEvidence(&PipelineResult{Executions: []ToolResult{ping}})
	if len(evidence) != 1 || !strings.HasPrefix(evidence[0], "tool:remote_session@actual-session.example#") {
		t.Fatalf("control proof was attributed to planner target: %v", evidence)
	}
	missingSession := ping
	missingSession.ParsedOutput = map[string]any{"control_verified": true, "evidence_refs": []string{"webshell-ping:hmac-sha256:fixture"}}
	if got := verifiedControlEvidence(&PipelineResult{Executions: []ToolResult{missingSession}}); len(got) != 0 {
		t.Fatalf("control proof without manager-owned session target was accepted: %v", got)
	}
	direct := ToolResult{ToolName: "webshell_session", Target: "https://planner-claimed.example/shell.php",
		ExecutionStatus: "ok", ExitCode: 0, ParsedOutput: map[string]any{
			"control_verified": true, "evidence_refs": []string{"webshell-ping:hmac-sha256:direct"},
			"endpoint": "https://actual-endpoint.example/shell.php",
		}}
	evidence = verifiedControlEvidence(&PipelineResult{Executions: []ToolResult{direct}})
	if len(evidence) != 1 || !strings.HasPrefix(evidence[0], "tool:webshell_session@actual-endpoint.example#") {
		t.Fatalf("direct control proof was attributed to planner target: %v", evidence)
	}
	directMissingEndpoint := direct
	directMissingEndpoint.ParsedOutput = map[string]any{
		"control_verified": true, "evidence_refs": []string{"webshell-ping:hmac-sha256:missing-endpoint"},
	}
	if got := verifiedControlEvidence(&PipelineResult{Executions: []ToolResult{directMissingEndpoint}}); len(got) != 0 {
		t.Fatalf("direct control proof without adapter endpoint was accepted: %v", got)
	}
}

func TestUnsupportedFileDeletionNeverAutoAchievesFromWriteOrControl(t *testing.T) {
	profile := classifyAutomationGoal("接管后删除文件 /srv/app/obsolete.lock")
	if !profile.requiresFollowup || len(profile.kinds) != 0 {
		t.Fatalf("deletion must keep the loop open without claiming an unrelated write kind: %+v", profile)
	}
	write := ToolResult{
		ToolName: "remote_session", Target: "https://target.example/shell.php",
		ExecutionStatus: "ok", ExitCode: 0,
		ParsedOutput: map[string]any{
			"ok": true, "action": "write_file",
			"result":  map[string]any{"bytes_written": int64(7)},
			"session": RemoteSession{ID: "0123456789abcdef01234567", Target: "https://target.example/shell.php"},
		},
	}
	res := &PipelineResult{Executions: []ToolResult{write}}
	if automationGoalVerified(res, profile) || res.Achieved {
		t.Fatalf("a file write was incorrectly accepted as deletion: evidence=%v", res.VerifiedEvidence)
	}
	// The genuine write receipt remains visible progress for the operator and
	// next planner round, but it does not close the objective.
	if len(res.VerifiedEvidence) != 1 || !strings.Contains(res.VerifiedEvidence[0], "action=write_file") {
		t.Fatalf("write progress was lost: %v", res.VerifiedEvidence)
	}
}

func newAutomationGoalHarness(t *testing.T) (*Coordinator, *Task, *remoteFixture, *httptest.Server, string, RemoteSession) {
	t.Helper()
	fixture, srv := newRemoteFixture(t)
	ctx := context.Background()
	tasks := NewTaskManager(nil)
	task, err := tasks.Create("goal follow-up", Scope{CIDRs: []string{"127.0.0.0/8"}}, Quota{})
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
	target := srv.URL + "/art_fixture.php"
	session, err := c.Tools.Remotes.Register(ctx, RemoteRegistration{
		Name: "goal-followup", Target: target, Token: remoteTestToken, TaskID: task.ID,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c, task, fixture, srv, target, session
}

func automationPlanEvent(id, tool, target string, params map[string]any) AgentEvent {
	if params == nil {
		params = map[string]any{}
	}
	params["target"] = target
	return AgentEvent{
		Type: "recommendation",
		Payload: map[string]any{"recommendation": Recommendation{
			ID: id, Kind: AdviceTool, Title: "automation goal step", RiskLevel: "HIGH",
			EvidenceRefs: []string{"evidence:" + id}, Confidence: ConfConfirmed,
			Plan: &PlanTask{
				TaskID: id, Target: target, Action: "goal step " + id, Tool: tool,
				Parameters: params, Priority: 1, RiskLevel: "HIGH",
				Evidence: []string{"evidence:" + id}, Status: PlanPending,
			},
		}},
	}
}

func TestClosedLoopFollowupGoalUsesRealRequestedRemoteAction(t *testing.T) {
	for _, tc := range []struct {
		name      string
		objective string
		action    string
		params    map[string]any
		path      string
	}{
		{name: "command execution", objective: "接管后执行 whoami 并返回命令回显", action: "exec",
			params: map[string]any{"command": "whoami"}},
		{name: "file read", objective: "接管后读取 /srv/app/README.txt 文件", action: "read_file",
			params: map[string]any{"path": "/srv/app/README.txt"}, path: "/srv/app/README.txt"},
		{name: "directory list", objective: "接管后列出 /srv/app 目录内容", action: "list_files",
			params: map[string]any{"path": "/srv/app"}, path: "/srv/app"},
		{name: "file write", objective: "接管后上传文件 /srv/app/goal.bin", action: "write_file",
			params: map[string]any{"path": "/srv/app/goal.bin", "data_base64": base64.StdEncoding.EncodeToString([]byte("goal-proof"))},
			path:   "/srv/app/goal.bin"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, task, fixture, _, target, session := newAutomationGoalHarness(t)
			calls := 0
			if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
				calls++
				switch calls {
				case 1:
					return []AgentEvent{automationPlanEvent("control-proof", "remote_session", target,
						map[string]any{"action": "ping", "session_id": session.ID})}, nil
				case 2:
					params := make(map[string]any, len(tc.params)+2)
					for k, v := range tc.params {
						params[k] = v
					}
					params["action"], params["session_id"] = tc.action, session.ID
					return []AgentEvent{automationPlanEvent("followup-"+tc.action, "remote_session", target, params)}, nil
				default:
					return nil, nil
				}
			}); err != nil {
				t.Fatal(err)
			}
			res, err := c.RunClosedLoop(context.Background(), task.ID, tc.objective, nil)
			if err != nil {
				t.Fatalf("closed loop: %v", err)
			}
			if !res.Achieved || res.StopReason != AutomationObjectiveVerified || calls != 2 || res.Rounds != 2 || len(res.Executions) != 2 {
				t.Fatalf("goal not reached through real follow-up: achieved=%v reason=%s calls=%d rounds=%d executions=%d note=%s",
					res.Achieved, res.StopReason, calls, res.Rounds, len(res.Executions), res.StopNote)
			}
			joined := strings.Join(res.VerifiedEvidence, "\n")
			if !strings.Contains(joined, "webshell-ping:hmac-sha256:") ||
				!strings.Contains(joined, "followup:remote_session@"+normalizeTarget(target)+"#action="+tc.action+";sha256=") {
				t.Fatalf("goal proof did not preserve control and requested follow-up evidence: %v", res.VerifiedEvidence)
			}
			if got := fixture.requestCount(); got != 3 {
				t.Fatalf("fixture saw %d real requests, want register + control ping + requested action = 3", got)
			}
			history := strings.Join(c.Hub.Get(context.Background(), task.ID).History, "\n")
			switch tc.action {
			case "exec":
				if !strings.Contains(history, "fixture-user") {
					t.Fatalf("shared history lacks real command output: %s", history)
				}
			case "write_file":
				if got := string(fixture.writtenFile(tc.path)); got != "goal-proof" {
					t.Fatalf("fixture received %q, want goal-proof", got)
				}
			default:
				if !strings.Contains(history, "hello from remote") && !strings.Contains(history, "README.txt") {
					t.Fatalf("shared history lacks real remote file result: %s", history)
				}
			}
		})
	}
}

func TestClosedLoopBroadGoalKeepsGoingWithoutFalseAchievement(t *testing.T) {
	c, task, fixture, _, target, session := newAutomationGoalHarness(t)
	calls := 0
	if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		calls++
		switch calls {
		case 1:
			return []AgentEvent{automationPlanEvent("control-proof", "remote_session", target,
				map[string]any{"action": "ping", "session_id": session.ID})}, nil
		case 2:
			return []AgentEvent{automationPlanEvent("run-whoami", "remote_session", target,
				map[string]any{"action": "exec", "session_id": session.ID, "command": "whoami"})}, nil
		default:
			return nil, nil
		}
	}); err != nil {
		t.Fatal(err)
	}
	res, err := c.RunClosedLoop(context.Background(), task.ID, "获取 root 权限并完成提权", nil)
	if err != nil {
		t.Fatalf("closed loop: %v", err)
	}
	if res.Achieved || res.StopReason != AutomationFrontierExhausted || calls != 3 || res.Rounds != 3 || len(res.Executions) != 2 {
		t.Fatalf("broad goal must continue past control and not claim root from whoami: achieved=%v reason=%s calls=%d rounds=%d executions=%d note=%s",
			res.Achieved, res.StopReason, calls, res.Rounds, len(res.Executions), res.StopNote)
	}
	joined := strings.Join(res.VerifiedEvidence, "\n")
	if !strings.Contains(joined, "webshell-ping:hmac-sha256:") || !strings.Contains(joined, "#action=exec;sha256=") {
		t.Fatalf("progress evidence should remain visible without claiming achievement: %v", res.VerifiedEvidence)
	}
	if got := fixture.requestCount(); got != 3 {
		t.Fatalf("fixture saw %d real requests, want register + ping + exec = 3", got)
	}
}
