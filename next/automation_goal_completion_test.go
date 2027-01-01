package next

import (
	"context"
	"strings"
	"testing"
)

func TestAutomationGoalOnlyControlObjectivesFinishOnControlProof(t *testing.T) {
	for _, tc := range []struct {
		name        string
		objective   string
		controlOnly bool
	}{
		{name: "english verified control", objective: "deploy and obtain verified control", controlOnly: true},
		{name: "chinese verified control", objective: "验证漏洞并确认已取得目标控制权限", controlOnly: true},
		{name: "control with evidence", objective: "verify control with evidence", controlOnly: true},
		{name: "obtain proof", objective: "hit budget or obtain proof", controlOnly: true},
		{name: "explicit shell access", objective: "获取目标 shell 访问", controlOnly: true},
		{name: "english control of host", objective: "take control of the target host", controlOnly: true},
		{name: "internal port inventory", objective: "扫描内网主机的开放端口"},
		{name: "cidr port inventory", objective: "扫描 10.0.0.0/24 的开放端口"},
		{name: "starlink default objective", objective: "围绕当前任务范围持续推进并验证可复现证据"},
		{name: "command injection verification", objective: "verify command injection vulnerability"},
		{name: "remote command execution verification", objective: "验证远程命令执行漏洞是否存在"},
		{name: "chinese open port verification", objective: "确认内网开放端口清单"},
		{name: "access control vulnerability verification", objective: "verify access control bypass vulnerability"},
		{name: "controller firmware analysis", objective: "获取控制器固件并分析差异"},
		{name: "control panel product lookup", objective: "get control panel version from response headers"},
		{name: "specific command follow-up", objective: "接管后执行 whoami 并返回命令回显"},
		{name: "broad privilege escalation", objective: "获取 root 权限并完成提权"},
		{name: "specific file read", objective: "读取 /etc/passwd 文件内容"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := classifyAutomationGoal(tc.objective)
			if profile.controlOnly != tc.controlOnly {
				t.Fatalf("objective %q: controlOnly=%v, want %v (requiresFollowup=%v kinds=%v)",
					tc.objective, profile.controlOnly, tc.controlOnly, profile.requiresFollowup, profile.kinds)
			}
		})
	}
}

func TestAutomationCompletionDoesNotPromoteUnrelatedControlProof(t *testing.T) {
	proof := ToolResult{
		ToolName: "remote_session", Target: "https://planner-claimed.example/shell.php",
		ExecutionStatus: "ok", ExitCode: 0,
		ParsedOutput: map[string]any{
			"control_verified": true, "evidence_refs": []string{"webshell-ping:hmac-sha256:goal-fixture"},
			"session": RemoteSession{ID: "0123456789abcdef01234567", Target: "https://owned-session.example/shell.php"},
		},
	}
	for _, objective := range []string{
		"扫描内网主机的开放端口",
		"确认 10.20.30.40 的 443 端口提供什么服务",
		"验证远程命令执行漏洞是否存在",
		"verify command injection vulnerability",
		"围绕当前任务范围持续推进并验证可复现证据",
	} {
		res := &PipelineResult{Executions: []ToolResult{proof}}
		if automationGoalVerified(res, classifyAutomationGoal(objective)) || res.Achieved {
			t.Fatalf("unrelated control proof falsely completed objective %q", objective)
		}
		// The proof is real progress and remains available to the operator and
		// later planner rounds, even though it does not satisfy the objective.
		if len(res.VerifiedEvidence) != 1 || !strings.Contains(res.VerifiedEvidence[0], "tool:remote_session@owned-session.example#") {
			t.Fatalf("verified control progress was lost for %q: %v", objective, res.VerifiedEvidence)
		}
	}

	for _, objective := range []string{
		"deploy and obtain verified control",
		"验证漏洞并确认已取得目标控制权限",
		"verify control with evidence",
	} {
		res := &PipelineResult{Executions: []ToolResult{proof}}
		if !automationGoalVerified(res, classifyAutomationGoal(objective)) || !res.Achieved {
			t.Fatalf("explicit control objective %q was not completed by verified control", objective)
		}
	}

	followup := &PipelineResult{Executions: []ToolResult{proof}}
	if automationGoalVerified(followup, classifyAutomationGoal("接管后执行 whoami 并返回命令回显")) || followup.Achieved {
		t.Fatal("control proof alone falsely satisfied an explicit command-output objective")
	}
}

func TestClosedLoopUnknownObjectiveStopsAtFrontierNotFalseSuccess(t *testing.T) {
	c, task, _ := newLoopHarness(t, ModeFast, BudgetBalanced)
	registerLoopTool(t, c, "loop_verify", func(context.Context, map[string]any) (any, []any, error) {
		return map[string]any{
			"control_verified": true, "evidence_refs": []string{"artifact://unrelated-proof"},
		}, nil, nil
	})
	calls := 0
	if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		calls++
		if calls == 1 {
			return []AgentEvent{loopPlanEvent("advice-verify", "loop_verify")}, nil
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}

	res, err := c.RunClosedLoop(context.Background(), task.ID, "扫描内网主机的开放端口", nil)
	if err != nil {
		t.Fatalf("closed loop: %v", err)
	}
	if res.Achieved || res.StopReason != AutomationFrontierExhausted {
		t.Fatalf("unknown objective stopped with a false verdict: achieved=%v reason=%s note=%s",
			res.Achieved, res.StopReason, res.StopNote)
	}
	if calls != 2 || len(res.Executions) != 1 || len(res.VerifiedEvidence) != 1 {
		t.Fatalf("expected one real proof, retained progress, and a stable frontier: calls=%d executions=%d evidence=%v",
			calls, len(res.Executions), res.VerifiedEvidence)
	}
}

func TestAutomationGoalConcreteActionDoesNotProveBroadOutcome(t *testing.T) {
	direct := func(action string, values map[string]any) ToolResult {
		payload := map[string]any{
			"ok": true, "authenticated": true, "http_status": 200, "action": action,
			"endpoint": "https://owned-target.example/art_fixture.php",
		}
		for key, value := range values {
			payload[key] = value
		}
		return ToolResult{ToolName: "webshell_session", Target: "https://planner-claimed.example/art_fixture.php",
			ExecutionStatus: "ok", ExitCode: 0, ParsedOutput: payload}
	}
	exec := direct("exec", map[string]any{"exit_code": 0, "output_bytes": 9})
	read := direct("read", map[string]any{"bytes": 4, "sha256": strings.Repeat("c", 64)})
	for _, tc := range []struct {
		name      string
		objective string
		kind      automationGoalKind
		receipt   ToolResult
	}{
		{name: "whoami is not root", objective: "获取 root 权限并执行 whoami 返回命令回显", kind: goalRemoteExec, receipt: exec},
		{name: "read is not database dump", objective: "导出数据库并读取 /tmp/db.sql 文件", kind: goalRemoteRead, receipt: read},
		{name: "exec is not flag capture", objective: "获取 flag 后执行 whoami 返回命令回显", kind: goalRemoteExec, receipt: exec},
		{name: "read is not verified flag capture", objective: "读取 flag 文件并证明其中是有效凭据", kind: goalRemoteRead, receipt: read},
		{name: "english mixed objective", objective: "privilege escalation: execute command output to prove new privileges", kind: goalRemoteExec, receipt: exec},
	} {
		t.Run(tc.name, func(t *testing.T) {
			profile := classifyAutomationGoal(tc.objective)
			if !profile.needsManualVerdict || !profile.requiresFollowup || len(profile.kinds) == 0 {
				t.Fatalf("mixed broad objective was reduced to a concrete check: %+v", profile)
			}
			res := &PipelineResult{Executions: []ToolResult{tc.receipt}}
			if automationGoalVerified(res, profile) || res.Achieved {
				t.Fatalf("concrete receipt falsely completed broad objective %q", tc.objective)
			}
			if len(res.VerifiedEvidence) == 0 || !strings.Contains(res.VerifiedEvidence[0], "followup:webshell_session@") {
				t.Fatalf("concrete receipt was discarded instead of retained as progress: %v", res.VerifiedEvidence)
			}
		})
	}
}

func TestAutomationGoalReadsWebResponseDoNotAssumeRemoteFileAccess(t *testing.T) {
	for _, objective := range []string{
		"读取网页响应内容并识别服务器", "读取 HTTP 响应正文", "read the response body of the target URL",
		"read HTML from the target and identify its framework",
	} {
		profile := classifyAutomationGoal(objective)
		if profile.controlOnly || profile.requiresFollowup || profile.needsManualVerdict || len(profile.kinds) != 0 {
			t.Fatalf("web-content reconnaissance was classified as remote file access: %q => %+v", objective, profile)
		}
	}
	for _, objective := range []string{
		"读取 /etc/passwd 文件内容", "读取/etc/shadow", "读取 C:\\Windows\\win.ini", "读取目标配置文件",
		"read the file /srv/app/config.yml", "read /proc/1/environ",
	} {
		profile := classifyAutomationGoal(objective)
		if profile.controlOnly || !profile.requiresFollowup || len(profile.kinds) != 1 || profile.kinds[0] != goalRemoteRead {
			t.Fatalf("explicit remote file read lost its concrete acceptance criterion: %q => %+v", objective, profile)
		}
	}
}

func TestClosedLoopMixedBroadOutcomeKeepsReceiptAndDoesNotSelfComplete(t *testing.T) {
	c, task, _ := newLoopHarness(t, ModeFast, BudgetBalanced)
	// The registry reserves built-in names against external registration. This
	// package-local test injects a fixture adapter through the same internal
	// entry point used by RegisterBuiltins, without exposing that entry point.
	def := ToolDef{
		Name: "webshell_session", Category: "probe", Description: "closed-loop receipt fixture",
		Version: "1", ExecMode: "adapter", Risk: RiskLow, OutputFormat: "json",
		Params: []ParamSpec{{Name: "target", Type: ParamTarget, Required: true}},
		Adapter: func(context.Context, map[string]any) (any, []any, error) {
			return map[string]any{
				"ok": true, "authenticated": true, "http_status": 200, "action": "exec",
				"endpoint": "https://owned-target.example/art_fixture.php", "exit_code": 0, "output_bytes": 9,
			}, nil, nil
		},
	}
	if err := c.Tools.registerBuiltinDef(def); err != nil {
		t.Fatalf("register receipt fixture: %v", err)
	}
	calls := 0
	if err := c.Register(AgentAdvisor, func(context.Context, *Task, map[string]any) ([]AgentEvent, error) {
		calls++
		if calls == 1 {
			return []AgentEvent{loopPlanEvent("advice-whoami", "webshell_session")}, nil
		}
		return nil, nil
	}); err != nil {
		t.Fatal(err)
	}

	res, err := c.RunClosedLoop(context.Background(), task.ID, "获取 root 权限并执行 whoami 返回命令回显", nil)
	if err != nil {
		t.Fatalf("closed loop: %v", err)
	}
	if res.Achieved || res.StopReason != AutomationFrontierExhausted {
		t.Fatalf("mixed broad objective self-completed: achieved=%v reason=%s note=%s",
			res.Achieved, res.StopReason, res.StopNote)
	}
	if calls != 2 || len(res.Executions) != 1 || len(res.VerifiedEvidence) != 1 ||
		!strings.Contains(res.VerifiedEvidence[0], "followup:webshell_session@owned-target.example#") {
		t.Fatalf("real receipt was not retained as progress: calls=%d executions=%d evidence=%v",
			calls, len(res.Executions), res.VerifiedEvidence)
	}
	if !strings.Contains(res.StopNote, "需人工结合现场确认") {
		t.Fatalf("stop note did not explain why broad objective needs a manual verdict: %s", res.StopNote)
	}
}
