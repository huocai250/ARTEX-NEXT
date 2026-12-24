package next

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"
)

// AgentKind 是 Coordinator 调度的子系统种类（Phase 3/4/5 在此挂载）。
type AgentKind string

const (
	AgentAttackSurface AgentKind = "attack-surface" // AI 自动攻击面
	AgentAdvisor       AgentKind = "advisor"        // AI 自动参谋
	AgentFollowup      AgentKind = "followup"       // AI 自动续跳
	AgentPlanner       AgentKind = "planner"        // 复用旧 Planner
)

// AgentEvent 是一次子系统产出事件（结构化，供落库与前端）。
type AgentEvent struct {
	TaskID string
	Kind   AgentKind
	Type   string // finding / hypothesis / intent / note ...
	// EvidenceRef 锚定证据（finding/资产 ID），续跳/参谋必须锚定，禁止无据生成。
	EvidenceRef string
	Payload     map[string]any
	At          time.Time
}

// AgentHandler 是子系统处理函数。
type AgentHandler func(ctx context.Context, task *Task, input map[string]any) ([]AgentEvent, error)

// Coordinator 统一调度三大 AI 子系统：配额、证据锚定、防循环都在这一层强制。
type Coordinator struct {
	mu       sync.RWMutex
	handlers map[AgentKind]AgentHandler
	tasks    *TaskManager
	// Seen 记录已处理指纹防循环（taskID+kind+evidence）。
	seenMu sync.Mutex
	seen   map[string]time.Time // 指纹->首次处理时刻（TTL 清除，防无限增长/永久吞事件）
	// Sink 事件落库回调，可空。
	Sink func(AgentEvent) error
	// Hub 共享上下文：攻击面结果自动喂参谋、参谋建议自动喂续跳。
	Hub *ContextHub
	// Approvals 审批队列：WAITING_APPROVAL 计划自动提交。
	Approvals *ApprovalManager
	Logger    *Logger
	// Tools 工具执行层：RunPipeline 把参谋/续跳的 LOW/MEDIUM 计划
	// 经 ExecutePlan 真执行（Scope/参数/审计门控），HIGH/CRITICAL
	// 只提交审批不自动执行（第二轮修复 H2）。
	Tools *ToolSystem
	// DisableAutoExecute 关闭闭环自动执行（只生成计划/审批）。
	DisableAutoExecute bool
	Mode               *ExecutionModeManager // 执行模式（scoped_auto 时范围内 HIGH 自动执行）
}

func NewCoordinator(tasks *TaskManager) *Coordinator {
	return &Coordinator{handlers: map[AgentKind]AgentHandler{}, tasks: tasks, seen: map[string]time.Time{}}
}

func (c *Coordinator) Register(kind AgentKind, h AgentHandler) error {
	if h == nil {
		return errors.New("next: handler 必填")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.handlers[kind] = h
	return nil
}

// submitPlanRaised 提交审批前把计划风险抬到工具注册风险下限
// （第六轮 H2）：批准记录风险不得低于实际执行风险，LLM 自报
// 低风险不能满足 HIGH/CRITICAL 工具的审批门。
// autoEligible 范围内自动执行模式下该计划可自动执行（HIGH 且目标在任务 Scope 内）。
func (c *Coordinator) autoEligible(task *Task, plan PlanTask) bool {
	if c.Mode == nil || task == nil || plan.Tool == "" {
		return false
	}
	risk := parseRiskLevel(plan.RiskLevel)
	if c.Tools != nil {
		if d, ok := c.Tools.def(plan.Tool); ok && risk < d.Risk {
			risk = d.Risk
		}
	}
	return c.Mode.AutoApproveHIGH(risk, plan.Target != "" && task.Scope.Allows(plan.Target))
}

func (c *Coordinator) submitPlanRaised(ctx context.Context, taskID string, plan PlanTask, requestedBy string) {
	if c.Tools != nil {
		if d, ok := c.Tools.def(plan.Tool); ok && parseRiskLevel(plan.RiskLevel) < d.Risk {
			plan.RiskLevel = d.Risk.String()
		}
	}
	_, _ = c.Approvals.SubmitPlan(ctx, taskID, plan, requestedBy)
}

// Dispatch 调度一次子系统运行：任务须 running、配额未耗尽、事件须锚定证据（note 除外）、去重防循环。
func (c *Coordinator) Dispatch(ctx context.Context, taskID string, kind AgentKind, input map[string]any) ([]AgentEvent, error) {
	c.mu.RLock()
	h, ok := c.handlers[kind]
	c.mu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("next: 子系统 %s 未注册", kind)
	}
	task, err := c.tasks.Get(taskID)
	if err != nil {
		return nil, err
	}
	if task.State != TaskRunning {
		return nil, fmt.Errorf("next: 任务 %s 状态 %s，不可调度", taskID, task.State)
	}
	if err := task.CheckQuota(); err != nil {
		return nil, err
	}
	ctx, _ = EnsureTrace(ctx)
	ctx = WithTaskID(WithAgentID(ctx, string(kind)), taskID)
	// 在途注册：紧急停止可取消正在运行的调度（H4）。
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer RegisterInflight(taskID, cancel)()
	defer RegisterInflight("global", cancel)()
	if sid := task.Scope.stopID(); sid != "" {
		defer RegisterInflight(sid, cancel)()
	}
	if input == nil {
		input = map[string]any{}
	}
	if err := ValidateDispatchInput(kind, input); err != nil {
		return nil, err
	}
	// 共享上下文喂数：调用方未给的输入从 Hub 补（闭环）。
	if c.Hub != nil {
		shared := c.Hub.Get(ctx, taskID)
		if _, ok := input["shared"]; !ok {
			input["shared"] = shared
		}
		if _, ok := input["entries"]; !ok && len(shared.Entries) > 0 {
			input["entries"] = shared.Entries
		}
		if _, ok := input["advice"]; !ok && len(shared.Advice) > 0 {
			input["advice"] = shared.Advice
		}
		if _, ok := input["findings"]; !ok && len(shared.Findings) > 0 {
			input["findings"] = shared.Findings
		}
		if _, ok := input["history"]; !ok && len(shared.History) > 0 {
			input["history"] = shared.History
		}
		if _, ok := input["objective"]; !ok && shared.Objective != "" {
			input["objective"] = shared.Objective
		}
	}
	if c.Logger != nil {
		c.Logger.WithCategory(LogAgent).Info(ctx, "coordinator dispatch", "kind", string(kind))
		c.Logger.WithCategory(LogTask).Info(ctx, "task dispatch", "kind", string(kind), "state", string(task.State))
	}
	events, err := h(ctx, task, input)
	if err != nil {
		return nil, err
	}
	out := make([]AgentEvent, 0, len(events))
	for _, ev := range events {
		ev.TaskID = taskID
		ev.Kind = kind
		if ev.At.IsZero() {
			ev.At = time.Now()
		}
		if ev.Type != "note" && ev.EvidenceRef == "" {
			return nil, fmt.Errorf("next: %s 事件 %s 未锚定证据，拒绝", kind, ev.Type)
		}
		fp := dispatchFingerprint(taskID, kind, ev)
		c.seenMu.Lock()
		c.pruneSeenLocked(time.Now())
		_, dup := c.seen[fp]
		c.seenMu.Unlock()
		if dup && ev.Type != "note" {
			continue // 防循环：同证据同类型同载荷只处理一次（载荷变化可重处理）
		}
		if c.Sink != nil {
			if err := c.Sink(ev); err != nil {
				return nil, err // Sink 失败不记 seen，可重试不被吞
			}
		}
		c.seenMu.Lock()
		c.seen[fp] = time.Now()
		c.seenMu.Unlock()
		out = append(out, ev)
	}
	// 闭环：产出并入共享上下文；待审批计划自动提交审批队列。
	if c.Hub != nil {
		c.Hub.absorbEvents(ctx, taskID, kind, out)
	}
	if c.Approvals != nil {
		for _, ev := range out {
			if rec, ok := ev.Payload["recommendation"].(Recommendation); ok &&
				rec.Plan != nil && rec.Plan.Status == PlanWaitingApproval && !c.autoEligible(task, *rec.Plan) {
				c.submitPlanRaised(ctx, taskID, *rec.Plan, string(kind))
			}
			if ft, ok := ev.Payload["task"].(FollowupTask); ok &&
				ft.Plan.Status == PlanWaitingApproval && !c.autoEligible(task, ft.Plan) {
				c.submitPlanRaised(ctx, taskID, ft.Plan, string(kind))
			}
			if plan, ok := ev.Payload["plan"].(PlanTask); ok &&
				plan.Status == PlanWaitingApproval && !c.autoEligible(task, plan) {
				c.submitPlanRaised(ctx, taskID, plan, string(kind))
			}
		}
	}
	tokens, cost := dispatchUsage(input, out)
	if err := c.tasks.Charge(taskID, tokens, cost); err != nil {
		return out, fmt.Errorf("next: 配额记账超限，停止后续调度: %w", err)
	}
	return out, nil
}

// Registered 返回已注册 Agent 种类（健康检查/管理展示）。
func (c *Coordinator) Registered() []AgentKind {
	c.mu.RLock()
	defer c.mu.RUnlock()
	out := make([]AgentKind, 0, len(c.handlers))
	for k := range c.handlers {
		out = append(out, k)
	}
	return out
}

// PipelineResult 三大 AI 闭环一轮结果。
type PipelineResult struct {
	TaskID   string         `json:"task_id"`
	Stages   []string       `json:"stages"`
	Events   []AgentEvent   `json:"-"`
	Shared   *SharedContext `json:"shared,omitempty"`
	StopNote string         `json:"stop_note,omitempty"`
	// Executions 闭环内真执行的工具结果（LOW/MEDIUM 自动执行）。
	Executions []ToolResult `json:"executions,omitempty"`
	// PendingApprovals 本轮提交审批的 HIGH/CRITICAL 计划数。
	PendingApprovals int `json:"pending_approvals,omitempty"`
	// Deduped 第十二轮中低项：流水线内去重跳过的重复计划数
	// （同工具+目标+参数哈希，跨阶段只执行一次并回告）。
	Deduped int `json:"deduped,omitempty"`
}

// RunPipeline 闭环：攻击面 -> 参谋 -> 执行参谋低/中风险计划 ->
// 续跳（消费执行结果）-> 执行续跳低/中风险计划。共享上下文自动传递，
// HIGH/CRITICAL 只提交审批。任一阶段失败即停并返回已完成阶段与原因。
func (c *Coordinator) RunPipeline(ctx context.Context, taskID, objective string, assets []Asset) (*PipelineResult, error) {
	res := &PipelineResult{TaskID: taskID}
	if c.Hub != nil && objective != "" {
		c.Hub.Update(ctx, taskID, func(sc *SharedContext) { sc.Objective = objective })
	}
	task, err := c.tasks.Get(taskID)
	if err != nil {
		res.StopNote = err.Error()
		return res, err
	}
	executed := map[string]bool{}
	runStage := func(kind AgentKind, input map[string]any) error {
		events, err := c.Dispatch(ctx, taskID, kind, input)
		if err != nil {
			res.StopNote = string(kind) + ": " + err.Error()
			return err
		}
		res.Stages = append(res.Stages, string(kind))
		res.Events = append(res.Events, events...)
		// 统计待审批并自动执行低/中风险计划。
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
				if plan.Status == PlanWaitingApproval && !c.autoEligible(task, plan) {
					res.PendingApprovals++
					continue
				}
				if c.Tools == nil || c.DisableAutoExecute || plan.Tool == "" {
					continue
				}
				if parseRiskLevel(plan.RiskLevel) >= RiskHigh && !c.autoEligible(task, plan) {
					continue // 审批模式高风险不自动执行；scoped_auto 仅范围内 HIGH
				}
				// 第十二轮：去重键含参数哈希——同工具同目标
				// 不同参数是不同计划不得误去重；跨阶段
				// （参谋/续跳 TaskID 不同）同计划只执行一次。
				key := plan.Tool + "|" + normalizeTarget(plan.Target) +
					"|" + ArgsHash(plan.Tool, plan.Target, plan.Parameters)
				if executed[key] {
					res.Deduped++
					continue
				}
				executed[key] = true
				toolRes, execErr := c.Tools.ExecutePlan(ctx, task, plan, string(kind))
				res.Executions = append(res.Executions, toolRes)
				if c.Hub != nil {
					c.Hub.Update(ctx, taskID, func(sc *SharedContext) {
						sc.History = append(sc.History, fmt.Sprintf(
							"pipeline execute %s -> %s status=%s exit=%d err=%v",
							plan.Tool, plan.Target, toolRes.ExecutionStatus, toolRes.ExitCode, execErr))
						for i, f := range toolRes.Findings {
							if m, ok := f.(map[string]any); ok {
								title, _ := m["title"].(string)
								sev, _ := m["severity"].(string)
								evRef, _ := m["evidence"].(string)
								if title != "" {
									sc.Findings = append(sc.Findings, Finding{
										ID:    fmt.Sprintf("exec-%s-%d", plan.Tool, i),
										Title: title, Severity: sev, Target: plan.Target,
										EvidenceRef: evRef,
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
		return nil
	}
	if err := runStage(AgentAttackSurface, map[string]any{"assets": assets}); err != nil {
		if c.Hub != nil {
			res.Shared = c.Hub.Get(ctx, taskID)
		}
		return res, err
	}
	if err := runStage(AgentAdvisor, map[string]any{"objective": objective}); err != nil {
		if c.Hub != nil {
			res.Shared = c.Hub.Get(ctx, taskID)
		}
		return res, err
	}
	// 证据首轮：参谋未产出 advice/findings 时，用攻击面 entries/资产
	// 种子 findings 喂续跳，避免首轮无据硬失败。
	c.seedFollowupEvidence(ctx, task, assets)
	if err := runStage(AgentFollowup, map[string]any{"objective": objective}); err != nil {
		// followup 未开启/无证据/阶段失败不硬失败整条流水线：
		// 已完成阶段结果保留，StopNote 说明跳过原因。
		res.StopNote = "followup 跳过: " + err.Error()
		if c.Hub != nil {
			res.Shared = c.Hub.Get(ctx, taskID)
		}
		return res, nil
	}
	if c.Hub != nil {
		res.Shared = c.Hub.Get(ctx, taskID)
	}
	return res, nil
}

// SeenTTL 去重指纹保留期；超期清除，任务可重新处理同证据。
var SeenTTL = 24 * time.Hour

func (c *Coordinator) pruneSeenLocked(now time.Time) {
	for fp, at := range c.seen {
		if now.Sub(at) > SeenTTL {
			delete(c.seen, fp)
		}
	}
}

// ClearSeen 清除某任务全部去重指纹（任务重跑/恢复时调用）。
func (c *Coordinator) ClearSeen(taskID string) int {
	c.seenMu.Lock()
	defer c.seenMu.Unlock()
	n := 0
	for fp := range c.seen {
		if len(fp) > len(taskID) && fp[:len(taskID)+1] == taskID+"|" {
			delete(c.seen, fp)
			n++
		}
	}
	return n
}

func dispatchFingerprint(taskID string, kind AgentKind, ev AgentEvent) string {
	raw, _ := json.Marshal(ev.Payload)
	h := sha256.Sum256(raw)
	return taskID + "|" + string(kind) + "|" + ev.Type + "|" + ev.EvidenceRef + "|" + hex.EncodeToString(h[:8])
}

// dispatchUsage 从 input/事件载荷提取真实消耗（tokens/cost），无则 0 但轮次仍记。
func dispatchUsage(input map[string]any, events []AgentEvent) (int, float64) {
	tok, cost := 0, 0.0
	grab := func(m map[string]any) {
		if v, ok := m["tokens"].(int); ok {
			tok += v
		}
		if v, ok := m["tokens"].(float64); ok {
			tok += int(v)
		}
		if v, ok := m["cost"].(float64); ok {
			cost += v
		}
		if u, ok := m["usage"].(Usage); ok {
			tok += u.Total()
		}
	}
	grab(input)
	for _, ev := range events {
		grab(ev.Payload)
	}
	return tok, cost
}

// ValidateDispatchInput Dispatch 输入 Schema 校验（类型错位直接拒绝，不静默丢弃）。
func ValidateDispatchInput(kind AgentKind, input map[string]any) error {
	strKeys := []string{"objective", "project_id"}
	for _, k := range strKeys {
		if v, ok := input[k]; ok {
			if _, isStr := v.(string); !isStr {
				return fmt.Errorf("next: dispatch %s 输入 %s 须为字符串", kind, k)
			}
		}
	}
	if v, ok := input["depth"]; ok {
		switch n := v.(type) {
		case int:
			if n < 0 || n > 100 {
				return fmt.Errorf("next: dispatch depth 越界 %d", n)
			}
		case float64:
			if n < 0 || n > 100 {
				return fmt.Errorf("next: dispatch depth 越界 %v", n)
			}
		default:
			return fmt.Errorf("next: dispatch depth 须为数字")
		}
	}
	if v, ok := input["assets"]; ok {
		switch v.(type) {
		case []Asset, []any:
		default:
			return fmt.Errorf("next: dispatch assets 须为数组")
		}
	}
	return nil
}

// seedFollowupEvidence 首轮证据种子：Hub 无 advice/findings 时，
// 从攻击面 entries（或输入资产）生成锚定证据的 findings。
func (c *Coordinator) seedFollowupEvidence(ctx context.Context, task *Task, assets []Asset) {
	if c.Hub == nil || task == nil {
		return
	}
	shared := c.Hub.Get(ctx, task.ID)
	if len(shared.Advice) > 0 || len(shared.Findings) > 0 {
		return
	}
	var seeds []Finding
	for _, e := range shared.Entries {
		if e.Target != "" && !task.Scope.Allows(e.Target) {
			continue
		}
		ev := e.EvidenceRef
		if ev == "" {
			ev = "entry:" + e.ID
		}
		seeds = append(seeds, Finding{ID: "seed-" + e.ID, Title: e.Title,
			Severity: e.Severity, Target: e.Target, EvidenceRef: ev})
	}
	if len(seeds) == 0 {
		for _, a := range assets {
			if a.Target == "" || !task.Scope.Allows(a.Target) {
				continue
			}
			ev := a.Evidence
			if ev == "" {
				ev = "asset:" + a.ID
			}
			seeds = append(seeds, Finding{ID: "seed-asset-" + a.ID,
				Title: "资产 " + a.Target, Severity: "info",
				Target: a.Target, EvidenceRef: ev})
		}
	}
	if len(seeds) > 0 {
		c.Hub.Update(ctx, task.ID, func(sc *SharedContext) {
			if len(sc.Findings) == 0 {
				sc.Findings = append(sc.Findings, seeds...)
			}
		})
	}
}
