package next

// Closed-loop automation for real tool execution. RunPipeline remains a single
// pass; RunClosedLoop consumes fresh findings/history and continues only while
// there are newly executable plans. Budgets bound normal operation. Ultimate
// mode removes those bounds, but never invents a successful control proof.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type AutomationStopReason string

const (
	AutomationObjectiveVerified AutomationStopReason = "objective_verified"
	AutomationFrontierExhausted AutomationStopReason = "no_actionable_plan"
	AutomationBudgetExhausted   AutomationStopReason = "budget_exhausted"
	AutomationCancelled         AutomationStopReason = "cancelled"
	AutomationTaskStopped       AutomationStopReason = "task_stopped"
	AutomationStageError        AutomationStopReason = "stage_error"
	AutomationAlreadyRunning    AutomationStopReason = "already_running"
)

var ErrAutomationAlreadyRunning = errors.New("next: 该任务已有自动推进在执行")

// AutomationRound is an auditable count of what one planning round actually
// attempted. It counts tool executions, not model claims or recommendations.
type AutomationRound struct {
	Round       int `json:"round"`
	Executed    int `json:"executed"`
	Succeeded   int `json:"succeeded"`
	Failed      int `json:"failed"`
	NewFindings int `json:"new_findings"`
	Deduped     int `json:"deduped,omitempty"`
}

func planExecutionKey(plan PlanTask) string {
	return plan.Tool + "|" + normalizeTarget(plan.Target) + "|" +
		ArgsHash(plan.Tool, plan.Target, plan.Parameters)
}

const (
	maxToolFeedbackChars = 8 * 1024
	maxToolHistoryLines  = 100
)

// toolOutputFeedback places the real (already capture-bounded) tool result
// into shared history. Parsed structured output is preferred because it is
// what follow-on reasoning needs; raw stdout is the fallback for a tool whose
// output could not be parsed. Bound each observation so an unlimited number of
// rounds cannot grow the shared prompt without bound.
func toolOutputFeedback(r ToolResult) string {
	raw := strings.TrimSpace(r.RawOutput)
	if r.ParsedOutput != nil {
		if encoded, err := json.Marshal(r.ParsedOutput); err == nil && len(encoded) > 0 {
			raw = string(encoded)
		}
	}
	if runes := []rune(raw); len(runes) > maxToolFeedbackChars {
		raw = string(runes[:maxToolFeedbackChars]) + fmt.Sprintf("…[output truncated at %d characters]", maxToolFeedbackChars)
	}
	if raw == "" {
		raw = "(empty output)"
	}
	return raw
}

// remoteSessionWasOffline snapshots the state that matters for a single
// recovery probe. It is read before execution because a successful ping marks
// the session online. Only the server-owned manager is consulted.
func (c *Coordinator) remoteSessionWasOffline(plan PlanTask) bool {
	if plan.Tool != "remote_session" || argString(plan.Parameters, "action") != "ping" ||
		c.Tools == nil || c.Tools.Remotes == nil {
		return false
	}
	id := argString(plan.Parameters, "session_id")
	if id == "" {
		return false
	}
	session, ok := c.Tools.Remotes.Get(id)
	return ok && !session.Online
}

// recoveredRemoteSessionIDs recognizes real offline-to-online transitions from
// structured remote_session output. It returns only the sessions that actually
// recovered: another task's session coming online must never reopen this
// task's failed actions. A no-op reconnect or a ping of an already online
// session returns an empty set and cannot create an automatic retry loop.
func recoveredRemoteSessionIDs(plan PlanTask, wasOffline bool, result ToolResult) map[string]struct{} {
	recovered := map[string]struct{}{}
	if plan.Tool != "remote_session" || result.ExecutionStatus != "ok" || result.ExitCode != 0 {
		return recovered
	}
	payload, ok := result.ParsedOutput.(map[string]any)
	if !ok || payload["ok"] != true {
		return recovered
	}
	switch argString(plan.Parameters, "action") {
	case "reconnect_offline":
		// The adapter's report carries one result per attempted session. Use
		// those per-session receipts, not the aggregate online count: the
		// reconnect_offline action scans the shared registry and may recover
		// a different task's session while this task's session remains down.
		encoded, err := json.Marshal(payload["report"])
		if err != nil {
			return recovered
		}
		var report RemoteReconnectReport
		if err := json.Unmarshal(encoded, &report); err != nil {
			return recovered
		}
		for _, item := range report.Results {
			if item.Online && strings.TrimSpace(item.ID) != "" {
				recovered[item.ID] = struct{}{}
			}
		}
	case "ping":
		id := argString(plan.Parameters, "session_id")
		if wasOffline && id != "" && payload["control_verified"] == true {
			recovered[id] = struct{}{}
		}
	}
	return recovered
}

// remoteSessionRecovered is the boolean view used by focused callers/tests.
func remoteSessionRecovered(plan PlanTask, wasOffline bool, result ToolResult) bool {
	return len(recoveredRemoteSessionIDs(plan, wasOffline, result)) > 0
}

// reopenRecoveredRemoteActions clears failed remote_session attempts only when
// their exact owning session is among the sessions that just recovered.
func reopenRecoveredRemoteActions(executed map[string]bool, failed map[string]string, recovered map[string]struct{}) int {
	reopened := 0
	for failedKey, sessionID := range failed {
		if sessionID == "" || !strings.HasPrefix(failedKey, "remote_session|") {
			continue
		}
		if _, ok := recovered[sessionID]; !ok {
			continue
		}
		delete(executed, failedKey)
		delete(failed, failedKey)
		reopened++
	}
	return reopened
}

// executeStagePlans executes every newly actionable plan produced by one stage.
// Exact tool/target/parameters repeats are suppressed across the loop. A
// transport failure stays recorded and is not retried by itself; only a later
// verified remote-session recovery may reopen that failed key. Successful and
// nonzero-exit attempts remain permanently deduplicated.
func (c *Coordinator) executeStagePlans(ctx context.Context, task *Task, taskID string, kind AgentKind, events []AgentEvent, executed map[string]bool, res *PipelineResult) int {
	actions := 0
	for _, ev := range events {
		var plans []PlanTask
		if rec, ok := ev.Payload["recommendation"].(Recommendation); ok && rec.Plan != nil {
			plans = append(plans, *rec.Plan)
		}
		if ft, ok := ev.Payload["task"].(FollowupTask); ok {
			plans = append(plans, ft.Plan)
		}
		if plan, ok := ev.Payload["plan"].(PlanTask); ok {
			plans = append(plans, plan)
		}
		for _, plan := range plans {
			if c.Tools == nil || strings.TrimSpace(plan.Tool) == "" {
				continue
			}
			key := planExecutionKey(plan)
			if executed[key] {
				res.Deduped++
				continue
			}
			executed[key] = true
			wasOffline := c.remoteSessionWasOffline(plan)
			c.notifyToolStarted(taskID, kind, plan)
			toolRes, execErr := c.Tools.ExecutePlan(ctx, task, plan, string(kind))
			failedAttempt := execErr != nil || toolRes.ExecutionStatus != "ok"
			if failedAttempt {
				if res.failedExecutionKeys == nil {
					res.failedExecutionKeys = map[string]string{}
				}
				failedSessionID := ""
				if plan.Tool == "remote_session" {
					failedSessionID = argString(plan.Parameters, "session_id")
				}
				res.failedExecutionKeys[key] = failedSessionID
			} else {
				delete(res.failedExecutionKeys, key)
				if c.tasks != nil {
					if markErr := c.tasks.MarkExecuted(taskID, key); markErr != nil && c.Logger != nil {
						c.Logger.WithCategory(LogAgent).Warn(ctx, "persist executed key failed", "task", taskID, "error", markErr)
					}
				}
			}
			if recovered := recoveredRemoteSessionIDs(plan, wasOffline, toolRes); len(recovered) > 0 {
				reopenRecoveredRemoteActions(executed, res.failedExecutionKeys, recovered)
			}
			if execErr == nil && toolRes.ExecutionStatus == "ok" && plan.Tool == "webshell_deploy" {
				c.Tools.autoRegisterDeployedSession(ctx, task, &toolRes)
			}
			c.notifyToolFinished(taskID, kind, plan, toolRes, execErr)
			actions++
			res.Executions = append(res.Executions, toolRes)
			if c.Hub != nil {
				c.Hub.Update(ctx, taskID, func(sc *SharedContext) {
					sc.History = append(sc.History, fmt.Sprintf(
						"pipeline execute %s -> %s status=%s exit=%d err=%v output=%s",
						plan.Tool, plan.Target, toolRes.ExecutionStatus, toolRes.ExitCode, execErr, toolOutputFeedback(toolRes)))
					if len(sc.History) > maxToolHistoryLines {
						sc.History = sc.History[len(sc.History)-maxToolHistoryLines:]
					}
					for i, f := range toolRes.Findings {
						if m, ok := f.(map[string]any); ok {
							title, _ := m["title"].(string)
							sev, _ := m["severity"].(string)
							evRef, _ := m["evidence"].(string)
							if title != "" {
								sc.Findings = append(sc.Findings, Finding{
									ID: fmt.Sprintf("exec-%s-%d", plan.Tool, i), Title: title,
									Severity: sev, Target: plan.Target, EvidenceRef: evRef,
								})
							}
						}
					}
				})
			}
			if c.Logger != nil {
				c.Logger.WithCategory(LogTool).Info(ctx, "pipeline auto-execute",
					"tool", plan.Tool, "target", plan.Target, "status", toolRes.ExecutionStatus)
			}
		}
	}
	return actions
}

func (c *Coordinator) automationMode() ExecutionMode {
	if c.Mode == nil {
		return ModeFast
	}
	return c.Mode.Mode()
}

func automationUsage(taskID string, m *ExecutionModeManager) BudgetUsage {
	if m == nil {
		return BudgetUsage{}
	}
	for _, u := range m.BudgetSnapshot().Usage {
		if u.TaskID == taskID {
			return u
		}
	}
	return BudgetUsage{TaskID: taskID}
}

// automationBudgetStop checks committed usage as well as a new rejection. A
// rejected reservation can occur before committed usage reaches the ceiling;
// that rejection is still a real stop signal in bounded modes.
func automationBudgetStop(taskID string, rejectedBefore int, m *ExecutionModeManager) (bool, string) {
	if m == nil || m.Mode() == ModeUltimate {
		return false, ""
	}
	limits := m.BudgetLimits()
	u := automationUsage(taskID, m)
	used := u.InputTokens + u.OutputTokens
	if limits.MaxTokensPerTask > 0 && used >= limits.MaxTokensPerTask {
		return true, fmt.Sprintf("已使用 %d Token，达到任务上限 %d", used, limits.MaxTokensPerTask)
	}
	if limits.MaxCostPerTask > 0 && u.Cost >= limits.MaxCostPerTask {
		return true, fmt.Sprintf("已记账 %.4f %s，达到任务上限 %.4f %s", u.Cost, limits.Currency, limits.MaxCostPerTask, limits.Currency)
	}
	if u.RejectedCalls > rejectedBefore && (limits.MaxTokensPerTask > 0 || limits.MaxCostPerTask > 0) {
		reason := u.LastRejectReason
		if strings.TrimSpace(reason) == "" {
			reason = "下一次模型调用未获预算准入"
		}
		return true, reason
	}
	return false, ""
}

// verifiedControlEvidence recognizes only explicit proof produced by a
// successful tool result, or an evidence-backed path explicitly marked as
// controlled-verified. Reachability, banners, hypotheses, risk labels, model
// prose and "validated" auth banners are deliberately not control proof.
func verifiedControlEvidence(res *PipelineResult) []string {
	if res == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(ref string) {
		if ref != "" && !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	for _, r := range res.Executions {
		if r.ExecutionStatus != "ok" || r.ExitCode != 0 || r.ParsedOutput == nil {
			continue
		}
		raw, err := json.Marshal(r.ParsedOutput)
		if err != nil {
			continue
		}
		var payload map[string]any
		if json.Unmarshal(raw, &payload) != nil {
			continue
		}
		verified, _ := payload["control_verified"].(bool)
		if !verified {
			continue
		}
		evidenceTarget := r.Target
		switch r.ToolName {
		case "remote_session":
			// Bind control proof to the server-owned session target, not a
			// planner-supplied target argument that operations do not use.
			evidenceTarget = ""
			if session, ok := payload["session"].(map[string]any); ok {
				evidenceTarget, _ = session["target"].(string)
			}
		case "webshell_session":
			// The authenticated adapter receipt must carry the endpoint it
			// actually called. A planner target alone is not provenance.
			evidenceTarget = ""
			if endpoint, ok := payload["endpoint"].(string); ok && strings.TrimSpace(endpoint) != "" {
				evidenceTarget = endpoint
			}
		case "miansha_control":
			// Bind control proof to the hub-owned agent identity. A planner's
			// target argument is never accepted as provenance for this channel.
			evidenceTarget = ""
			if agent, ok := payload["agent"].(map[string]any); ok {
				if agentID, _ := agent["id"].(string); strings.TrimSpace(agentID) != "" {
					evidenceTarget = "miansha:" + agentID
				}
			}
		}
		if strings.TrimSpace(evidenceTarget) == "" {
			continue
		}
		for _, ref := range evidenceRefStrings(payload["evidence_refs"]) {
			add("tool:" + r.ToolName + "@" + normalizeTarget(evidenceTarget) + "#" + ref)
		}
	}
	if res.Shared != nil {
		for _, p := range res.Shared.Paths {
			if p.Kind != PathControlled || p.Status != "COMPLETED" || len(p.Evidence) == 0 {
				continue
			}
			for _, ev := range p.Evidence {
				if strings.TrimSpace(ev) != "" {
					add("path:" + p.ID + "@" + normalizeTarget(p.Target) + "#" + ev)
				}
			}
		}
	}
	return out
}

func evidenceRefStrings(v any) []string {
	var out []string
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	switch refs := v.(type) {
	case []any:
		for _, ref := range refs {
			if s, ok := ref.(string); ok {
				add(s)
			}
		}
	case []string:
		for _, s := range refs {
			add(s)
		}
	case string:
		add(refs)
	}
	return out
}

func roundStats(round, firstExecution, findingBefore, dedupBefore, findingAfter, dedupAfter int, executions []ToolResult) AutomationRound {
	r := AutomationRound{Round: round, Deduped: dedupAfter - dedupBefore}
	if firstExecution < 0 {
		firstExecution = 0
	}
	if firstExecution > len(executions) {
		firstExecution = len(executions)
	}
	for _, ex := range executions[firstExecution:] {
		r.Executed++
		if ex.ExecutionStatus == "ok" && ex.ExitCode == 0 {
			r.Succeeded++
		} else {
			r.Failed++
		}
	}
	if findingAfter > findingBefore {
		r.NewFindings = findingAfter - findingBefore
	}
	return r
}

func (c *Coordinator) loopShared(ctx context.Context, taskID string) *SharedContext {
	if c.Hub == nil {
		return nil
	}
	return c.Hub.Get(ctx, taskID)
}

func findingCount(sc *SharedContext) int {
	if sc == nil {
		return 0
	}
	return len(sc.Findings)
}

func (c *Coordinator) stopLoop(res *PipelineResult, reason AutomationStopReason, note string) (*PipelineResult, error) {
	res.StopReason = reason
	if note != "" {
		res.StopNote = note
	}
	return res, nil
}

// SettleTaskAfterClosedLoop lands the NEXT task state after a direct
// RunClosedLoop call returns. The background TaskAutoRunner settles its own
// runs in finish(); direct callers (the legacy-task auto pipeline and the
// manual /api/next/pipeline endpoint) transitioned the task to running and
// never transitioned it out, so a finished pipeline left the task stuck in
// "running" forever. The mapping mirrors the runner's: verified objective
// completes, budget/frontier/cancel/stop pause (resumable), a real stage
// error fails. Already-running means another run owns the task, and an
// operator pause/cancel during the run is never overwritten — only a task
// still in running is settled.
func SettleTaskAfterClosedLoop(tasks *TaskManager, taskID string, res *PipelineResult, err error) {
	if tasks == nil {
		return
	}
	task, getErr := tasks.Get(taskID)
	if getErr != nil || task.State != TaskRunning {
		return
	}
	stop := AutomationStopReason("")
	if res != nil {
		stop = res.StopReason
	}
	var desired TaskState
	switch {
	case stop == AutomationAlreadyRunning || errors.Is(err, ErrAutomationAlreadyRunning):
		return // another run owns this task; never settle on its behalf
	case (res != nil && res.Achieved) || stop == AutomationObjectiveVerified:
		desired = TaskDone
	case stop == AutomationBudgetExhausted || stop == AutomationFrontierExhausted ||
		stop == AutomationCancelled || stop == AutomationTaskStopped ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		desired = TaskPaused
	default:
		desired = TaskFailed
	}
	_ = tasks.Transition(taskID, desired)
}

// RunClosedLoop is the production auto-advance path:
//
//	attack surface -> advisor -> intranet -> follow-up -> REAL execution ->
//	tool feedback in shared context -> advisor ... until a stop condition.
//
// Normal mode stops when the selected task budget is exhausted or the
// executable frontier yields no new plan. Ultimate mode has no automatic
// round/token/cost ceiling and relies on verified objective, empty frontier,
// task stop, explicit cancellation, or a real subsystem error.
func (c *Coordinator) RunClosedLoop(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error) {
	if c == nil {
		return nil, fmt.Errorf("next: coordinator 为空")
	}
	if _, loaded := c.activeLoops.LoadOrStore(taskID, struct{}{}); loaded {
		return &PipelineResult{TaskID: taskID, StopReason: AutomationAlreadyRunning,
			StopNote: "该任务已有自动推进在执行，拒绝重复启动"}, ErrAutomationAlreadyRunning
	}
	defer c.activeLoops.Delete(taskID)

	res := &PipelineResult{TaskID: taskID, Mode: c.automationMode()}
	goal := classifyAutomationGoal(objective)
	rejectedBeforeRun := automationUsage(taskID, c.Mode).RejectedCalls
	if stop, why := automationBudgetStop(taskID, rejectedBeforeRun, c.Mode); stop {
		res.StopReason = AutomationBudgetExhausted
		res.StopNote = "任务预算已用尽，未启动自动推进：" + why
		return res, nil
	}
	findingsBefore := 0
	if c.Hub != nil {
		findingsBefore = len(c.Hub.Get(ctx, taskID).Findings)
	}
	// A task resumed after a service restart may still own persisted remote
	// sessions that are offline only because the old process ended. Probe only
	// this task's sessions before planning; operator-held disconnects and other
	// tasks' sessions are never touched. Failures stay offline and are reported.
	var recovery *RemoteReconnectReport
	if c.Tools != nil && c.Tools.Remotes != nil {
		report := c.Tools.Remotes.ReconnectRestoredForTask(ctx, taskID)
		if report.Attempted > 0 {
			recovery = &report
		}
	}
	var err error
	res, err = c.RunPipeline(ctx, taskID, objective, assets)
	if res == nil {
		res = &PipelineResult{TaskID: taskID}
	}
	res.RemoteRecovery = recovery
	res.Mode = c.automationMode()
	if err != nil {
		switch {
		case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
			res.StopReason = AutomationCancelled
		default:
			var budgetErr *BudgetExceededError
			if errors.As(err, &budgetErr) {
				res.StopReason = AutomationBudgetExhausted
			} else {
				res.StopReason = AutomationStageError
			}
		}
		if res.StopNote == "" {
			res.StopNote = err.Error()
		}
		return res, err
	}
	res.Rounds = 1
	res.Shared = c.loopShared(ctx, taskID)
	executed := res.executedKeys
	if executed == nil {
		executed = map[string]bool{}
		res.executedKeys = executed
	}
	res.RoundTrace = append(res.RoundTrace, roundStats(1, 0, findingsBefore, 0, findingCount(res.Shared), res.Deduped, res.Executions))
	if automationGoalVerified(res, goal) {
		note := "已取得经工具证据确认的控制结果，停止自动推进"
		if goal.requiresFollowup {
			note = "已取得经工具证据确认的目标后利用结果，停止自动推进"
		}
		return c.stopLoop(res, AutomationObjectiveVerified, note)
	}
	if stop, why := automationBudgetStop(taskID, rejectedBeforeRun, c.Mode); stop {
		return c.stopLoop(res, AutomationBudgetExhausted, "任务预算已用尽，停止自动推进："+why)
	}

	for {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return c.stopLoop(res, AutomationCancelled, "已取消: "+ctxErr.Error())
		}
		task, getErr := c.tasks.Get(taskID)
		if getErr != nil {
			return c.stopLoop(res, AutomationTaskStopped, getErr.Error())
		}
		if task.State != TaskRunning {
			return c.stopLoop(res, AutomationTaskStopped, fmt.Sprintf("任务状态为 %s，停止自动推进", task.State))
		}
		if stop, why := automationBudgetStop(taskID, rejectedBeforeRun, c.Mode); stop {
			return c.stopLoop(res, AutomationBudgetExhausted, "任务预算已用尽，停止自动推进："+why)
		}

		round := res.Rounds + 1
		firstExecution := len(res.Executions)
		findingBefore := findingCount(res.Shared)
		dedupBefore := res.Deduped
		rejectedBeforeRound := automationUsage(taskID, c.Mode).RejectedCalls
		actions := 0

		c.notifyStageStarted(taskID, AgentAdvisor)
		events, dispatchErr := c.Dispatch(ctx, taskID, AgentAdvisor, map[string]any{"objective": objective})
		if dispatchErr != nil {
			c.notifyStageFinished(taskID, AgentAdvisor, nil, dispatchErr)
			return c.failLoopRound(res, round, firstExecution, findingBefore, dedupBefore, dispatchErr)
		}
		res.Stages = append(res.Stages, string(AgentAdvisor))
		res.Events = append(res.Events, events...)
		if stop, why := automationBudgetStop(taskID, rejectedBeforeRound, c.Mode); stop {
			c.notifyStageFinished(taskID, AgentAdvisor, events, nil)
			res.Rounds = round
			res.Shared = c.loopShared(ctx, taskID)
			res.RoundTrace = append(res.RoundTrace, roundStats(round, firstExecution, findingBefore, dedupBefore, findingCount(res.Shared), res.Deduped, res.Executions))
			return c.stopLoop(res, AutomationBudgetExhausted, "任务预算已用尽，停止自动推进："+why)
		}
		actions += c.executeStagePlans(ctx, task, taskID, AgentAdvisor, events, executed, res)
		c.notifyStageFinished(taskID, AgentAdvisor, events, nil)
		res.Shared = c.loopShared(ctx, taskID)

		if c.hasHandler(AgentFollowup) {
			rejectedBeforeFollowup := automationUsage(taskID, c.Mode).RejectedCalls
			c.notifyStageStarted(taskID, AgentFollowup)
			followEvents, followErr := c.Dispatch(ctx, taskID, AgentFollowup, map[string]any{
				"objective": objective, "depth": round - 1,
			})
			if followErr != nil {
				c.notifyStageFinished(taskID, AgentFollowup, nil, followErr)
				res.StopNote = "followup 跳过: " + followErr.Error()
				if errors.Is(followErr, context.Canceled) || errors.Is(followErr, context.DeadlineExceeded) {
					res.Rounds = round
					res.Shared = c.loopShared(ctx, taskID)
					res.RoundTrace = append(res.RoundTrace, roundStats(round, firstExecution, findingBefore, dedupBefore, findingCount(res.Shared), res.Deduped, res.Executions))
					return c.stopLoop(res, AutomationCancelled, "已取消: "+followErr.Error())
				}
			} else {
				res.Stages = append(res.Stages, string(AgentFollowup))
				res.Events = append(res.Events, followEvents...)
				stop, why := automationBudgetStop(taskID, rejectedBeforeFollowup, c.Mode)
				if !stop {
					actions += c.executeStagePlans(ctx, task, taskID, AgentFollowup, followEvents, executed, res)
				}
				c.notifyStageFinished(taskID, AgentFollowup, followEvents, nil)
				if stop && actions == 0 {
					res.Rounds = round
					res.Shared = c.loopShared(ctx, taskID)
					res.RoundTrace = append(res.RoundTrace, roundStats(round, firstExecution, findingBefore, dedupBefore, findingCount(res.Shared), res.Deduped, res.Executions))
					return c.stopLoop(res, AutomationBudgetExhausted, "任务预算已用尽，停止自动推进："+why)
				}
			}
		}

		res.Rounds = round
		res.Shared = c.loopShared(ctx, taskID)
		res.RoundTrace = append(res.RoundTrace, roundStats(round, firstExecution, findingBefore, dedupBefore, findingCount(res.Shared), res.Deduped, res.Executions))
		if automationGoalVerified(res, goal) {
			note := "已取得经工具证据确认的控制结果，停止自动推进"
			if goal.requiresFollowup {
				note = "已取得经工具证据确认的目标后利用结果，停止自动推进"
			}
			return c.stopLoop(res, AutomationObjectiveVerified, note)
		}
		if stop, why := automationBudgetStop(taskID, rejectedBeforeRound, c.Mode); stop {
			return c.stopLoop(res, AutomationBudgetExhausted, "任务预算已用尽，停止自动推进："+why)
		}
		if actions == 0 {
			note := "没有新的可执行计划，已到稳定停止点"
			if res.StopNote != "" {
				note = res.StopNote + "；" + note
			}
			if goal.needsManualVerdict {
				note = "已保留具体动作的真实回执，但目标包含当前回执无法证明的宽泛结果，需人工结合现场确认目标是否达成；" + note
			}
			return c.stopLoop(res, AutomationFrontierExhausted, note)
		}
	}
}

func (c *Coordinator) failLoopRound(res *PipelineResult, round, firstExecution, findingBefore, dedupBefore int, err error) (*PipelineResult, error) {
	res.Rounds = round
	res.Shared = c.loopShared(context.Background(), res.TaskID)
	res.RoundTrace = append(res.RoundTrace, roundStats(round, firstExecution, findingBefore, dedupBefore, findingCount(res.Shared), res.Deduped, res.Executions))
	res.StopReason = AutomationStageError
	res.StopNote = err.Error()
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		res.StopReason = AutomationCancelled
	}
	return res, err
}
