// 三大 AI 共享上下文与审批流转（V4.0 4.3/第五章/7.2）。
// 作者：火柴(huocai250)，AGPL-3.0。攻击面结果自动喂参谋、参谋建议
// 自动喂续跳；HIGH/CRITICAL 计划进审批队列，批准后才可执行。
package next

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// SharedContext 单任务共享上下文（三大 AI + 内网 + 证据/复核/报告共用）。
type SharedContext struct {
	TaskID       string           `json:"task_id"`
	Objective    string           `json:"objective,omitempty"`
	Entries      []SurfaceEntry   `json:"entries,omitempty"`
	Advice       []Recommendation `json:"advice,omitempty"`
	Followups    []FollowupTask   `json:"followups,omitempty"`
	Findings     []Finding        `json:"findings,omitempty"`
	Paths        []AttackPath     `json:"paths,omitempty"`
	CredFindings []CredFinding    `json:"cred_findings,omitempty"`
	History      []string         `json:"history,omitempty"`
	UpdatedAt    time.Time        `json:"updated_at"`
}

// SharedStore 共享上下文持久化（PG 实现见 pgstore.go）。
type SharedStore interface {
	SaveShared(ctx context.Context, sc *SharedContext) error
	LoadShared(ctx context.Context, taskID string) (*SharedContext, error)
}

// ContextHub 进程内共享上下文 + 可选落库。
type ContextHub struct {
	mu    sync.Mutex
	byID  map[string]*SharedContext
	Store SharedStore
}

func NewContextHub(store SharedStore) *ContextHub {
	return &ContextHub{byID: map[string]*SharedContext{}, Store: store}
}

// Get 取任务共享上下文（内存优先，落库恢复，皆无则新建）。
func (h *ContextHub) Get(ctx context.Context, taskID string) *SharedContext {
	h.mu.Lock()
	if sc, ok := h.byID[taskID]; ok {
		cp := *sc
		h.mu.Unlock()
		return &cp
	}
	h.mu.Unlock()
	if h.Store != nil {
		if sc, err := h.Store.LoadShared(ctx, taskID); err == nil && sc != nil {
			h.mu.Lock()
			h.byID[taskID] = sc
			h.mu.Unlock()
			cp := *sc
			return &cp
		}
	}
	sc := &SharedContext{TaskID: taskID, UpdatedAt: time.Now()}
	h.mu.Lock()
	h.byID[taskID] = sc
	h.mu.Unlock()
	cp := *sc
	return &cp
}

// Update 合并一轮产出并落库。
func (h *ContextHub) Update(ctx context.Context, taskID string, fn func(*SharedContext)) *SharedContext {
	h.mu.Lock()
	sc, ok := h.byID[taskID]
	if !ok {
		sc = &SharedContext{TaskID: taskID}
		h.byID[taskID] = sc
	}
	fn(sc)
	sc.UpdatedAt = time.Now()
	cp := *sc
	h.mu.Unlock()
	if h.Store != nil {
		_ = h.Store.SaveShared(ctx, &cp)
	}
	return &cp
}

// absorbEvents 把 Agent 事件产出并入共享上下文（闭环喂数）。
func (h *ContextHub) absorbEvents(ctx context.Context, taskID string, kind AgentKind, events []AgentEvent) {
	h.Update(ctx, taskID, func(sc *SharedContext) {
		for _, ev := range events {
			switch v := ev.Payload["entry"].(type) {
			case SurfaceEntry:
				sc.Entries = upsertEntry(sc.Entries, v)
			}
			switch v := ev.Payload["recommendation"].(type) {
			case Recommendation:
				sc.Advice = upsertAdvice(sc.Advice, v)
			}
			switch v := ev.Payload["task"].(type) {
			case FollowupTask:
				sc.Followups = upsertFollowup(sc.Followups, v)
			}
			if summary, ok := ev.Payload["summary"].(string); ok && summary != "" {
				sc.History = append(sc.History, string(kind)+": "+summary)
				if len(sc.History) > 100 {
					sc.History = sc.History[len(sc.History)-100:]
				}
			}
		}
	})
}

func upsertEntry(list []SurfaceEntry, e SurfaceEntry) []SurfaceEntry {
	for i := range list {
		if list[i].ID == e.ID {
			list[i] = e
			return list
		}
	}
	return append(list, e)
}
func upsertAdvice(list []Recommendation, r Recommendation) []Recommendation {
	for i := range list {
		if list[i].ID == r.ID {
			list[i] = r
			return list
		}
	}
	return append(list, r)
}
func upsertFollowup(list []FollowupTask, t FollowupTask) []FollowupTask {
	for i := range list {
		if list[i].Plan.TaskID == t.Plan.TaskID {
			list[i] = t
			return list
		}
	}
	return append(list, t)
}

// --- 审批流 ---

// Approval 一条待审批/已决审批记录。
type Approval struct {
	ID          string     `json:"id"`
	TaskID      string     `json:"task_id"`
	PlanID      string     `json:"plan_id,omitempty"`
	Tool        string     `json:"tool,omitempty"`
	Target      string     `json:"target,omitempty"`
	Risk        string     `json:"risk"`
	Status      string     `json:"status"` // pending|approved|rejected|executed
	RequestedBy string     `json:"requested_by,omitempty"`
	DecidedBy   string     `json:"decided_by,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	Plan        *PlanTask  `json:"plan,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	// 绑定字段：批准只对该工具/目标/参数哈希/任务有效，防挪用重放。
	ArgsHash  string     `json:"args_hash,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"` // CRITICAL 专项授权到期（默认批准后 1h）
	Consumed  bool       `json:"consumed,omitempty"`
}

// ApprovalStore 审批持久化。
type ApprovalStore interface {
	SaveApproval(ctx context.Context, a *Approval) error
	ListApprovals(ctx context.Context, taskID, status string) ([]Approval, error)
}

var ErrApprovalNotFound = errors.New("next: 审批记录不存在")
var ErrApprovalDecided = errors.New("next: 审批已决，不可重复决定")

// ApprovalManager 审批队列：计划提交→批准/拒绝→批准后可执行。
type ApprovalManager struct {
	mu     sync.Mutex
	byID   map[string]*Approval
	Store  ApprovalStore
	Logger *Logger
}

func NewApprovalManager(store ApprovalStore) *ApprovalManager {
	return &ApprovalManager{byID: map[string]*Approval{}, Store: store}
}

// SubmitPlan 把 HIGH/CRITICAL 计划提交审批（同 plan 重复提交返回已有记录）。
func (m *ApprovalManager) SubmitPlan(ctx context.Context, taskID string, plan PlanTask, requestedBy string) (*Approval, error) {
	m.mu.Lock()
	for _, a := range m.byID {
		// 第六轮 H2：同 plan 重复提交仅当绑定完全一致（工具/目标/
		// 参数哈希/风险）才幂等返回；绑定不同必须新记录，防批准
		// 一条、执行另一条。
		if a.TaskID == taskID && a.PlanID == plan.TaskID && a.Status == "pending" &&
			a.Tool == plan.Tool && normalizeTarget(a.Target) == normalizeTarget(plan.Target) &&
			a.ArgsHash == ArgsHash(plan.Tool, plan.Target, plan.Parameters) &&
			parseRiskLevel(a.Risk) == parseRiskLevel(plan.RiskLevel) {
			cp := *a
			m.mu.Unlock()
			return &cp, nil
		}
	}
	p := plan
	a := &Approval{
		ID: newID("appr_"), TaskID: taskID, PlanID: plan.TaskID,
		Tool: plan.Tool, Target: plan.Target, Risk: plan.RiskLevel,
		Status: "pending", RequestedBy: requestedBy, Plan: &p,
		CreatedAt: time.Now(), ArgsHash: ArgsHash(plan.Tool, plan.Target, plan.Parameters),
	}
	if a.Risk == "" {
		a.Risk = "HIGH"
	}
	m.byID[a.ID] = a
	cp := *a
	m.mu.Unlock()
	if m.Store != nil {
		if err := m.Store.SaveApproval(ctx, &cp); err != nil {
			return nil, err
		}
	}
	if m.Logger != nil {
		m.Logger.WithCategory(LogApproval).Info(ctx, "approval submitted",
			"approval_id", a.ID, "task_id", taskID, "tool", a.Tool, "risk", a.Risk)
	}
	return &cp, nil
}

// Decide 批准/拒绝。批准后计划状态转 PLANNED（可执行）。
func (m *ApprovalManager) Decide(ctx context.Context, id string, approve bool, decidedBy, reason string) (*Approval, error) {
	m.mu.Lock()
	a, ok := m.byID[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrApprovalNotFound
	}
	if a.Status != "pending" {
		m.mu.Unlock()
		return nil, ErrApprovalDecided
	}
	now := time.Now()
	a.DecidedBy = decidedBy
	a.Reason = reason
	a.DecidedAt = &now
	if approve {
		a.Status = "approved"
		ttl := 24 * time.Hour
		if strings.EqualFold(a.Risk, "CRITICAL") {
			ttl = time.Hour // CRITICAL 专项授权短时有效
		}
		exp := now.Add(ttl)
		a.ExpiresAt = &exp
		if a.Plan != nil {
			a.Plan.Status = PlanPlanned
			a.Plan.AuthorizationRequirement = "已批准（" + decidedBy + "）"
		}
	} else {
		a.Status = "rejected"
		if a.Plan != nil {
			a.Plan.Status = PlanCancelled
		}
	}
	cp := *a
	m.mu.Unlock()
	if m.Store != nil {
		if err := m.Store.SaveApproval(ctx, &cp); err != nil {
			return nil, err
		}
	}
	if m.Logger != nil {
		m.Logger.WithCategory(LogApproval).Info(ctx, "approval decided",
			"approval_id", id, "status", cp.Status, "decided_by", decidedBy)
	}
	return &cp, nil
}

// Get 取审批记录。
func (m *ApprovalManager) Get(id string) (*Approval, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.byID[id]
	if !ok {
		return nil, ErrApprovalNotFound
	}
	cp := *a
	return &cp, nil
}

// List 列审批（内存+落库合并，内存为准）。
func (m *ApprovalManager) List(ctx context.Context, taskID, status string) []Approval {
	seen := map[string]bool{}
	var out []Approval
	m.mu.Lock()
	for _, a := range m.byID {
		if taskID != "" && a.TaskID != taskID {
			continue
		}
		if status != "" && a.Status != status {
			continue
		}
		out = append(out, *a)
		seen[a.ID] = true
	}
	m.mu.Unlock()
	if m.Store != nil {
		if rows, err := m.Store.ListApprovals(ctx, taskID, status); err == nil {
			for _, r := range rows {
				if !seen[r.ID] {
					out = append(out, r)
					// 回填内存，使重启后批准的记录可被 Approver 命中。
					m.mu.Lock()
					cp := r
					m.byID[r.ID] = &cp
					m.mu.Unlock()
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// IsApproved 判断某计划/审批 ID 是否已批准（工具 Approver 回调用）。
func (m *ApprovalManager) IsApproved(approvalID, planID string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.byID {
		if a.Status != "approved" || a.Consumed || a.expired() {
			continue
		}
		if approvalID != "" && a.ID == approvalID {
			return true
		}
		if planID != "" && a.PlanID == planID {
			return true
		}
	}
	return false
}

// MarkExecuted 批准计划执行后标记，防重复执行同一批准。
func (m *ApprovalManager) MarkExecuted(ctx context.Context, approvalID, planID string) {
	m.mu.Lock()
	var target *Approval
	for _, a := range m.byID {
		if a.Status == "approved" && ((approvalID != "" && a.ID == approvalID) ||
			(planID != "" && a.PlanID == planID)) {
			a.Status = "executed"
			cp := *a
			target = &cp
			break
		}
	}
	m.mu.Unlock()
	if target != nil && m.Store != nil {
		_ = m.Store.SaveApproval(ctx, target)
	}
}

// Approver 返回工具/session 共用审批回调：args 带 _approval_id 或
// _plan_id 且已批准才放行；无批准记录一律拒绝（HIGH 可审批、
// CRITICAL 另受 EnableCritical 开关门控）。
func (m *ApprovalManager) Approver() Approver {
	return func(ctx context.Context, tool string, risk RiskLevel, args map[string]any) (bool, error) {
		approvalID, _ := args["_approval_id"].(string)
		planID, _ := args["_plan_id"].(string)
		if approvalID == "" && planID == "" {
			return false, fmt.Errorf("%w: %s 无审批记录（先提交审批）", ErrNotApproved, tool)
		}
		// 落库回填（重启后内存为空时）。
		if !m.IsApproved(approvalID, planID) && m.Store != nil {
			_ = m.List(ctx, "", "approved")
		}
		// 绑定校验（第六轮 H2）：工具/目标/参数哈希/任务精确一致，
		// 且批准记录风险等级不低于本次执行风险（低风险批准不得
		// 满足 HIGH/CRITICAL 执行）。
		target := approvalTargetFromArgs(args)
		taskID, _ := args["_task_id"].(string)
		clean := map[string]any{}
		for k, v := range args {
			if !strings.HasPrefix(k, "_") {
				clean[k] = v
			}
		}
		if m.IsApprovedForWithRisk(approvalID, planID, tool, target, clean, taskID, risk) {
			return true, nil
		}
		return false, fmt.Errorf("%w: %s 审批未批准或与工具/目标/参数/任务/风险不绑定", ErrNotApproved, tool)
	}
}

func (a *Approval) expired() bool { return a.ExpiresAt != nil && time.Now().After(*a.ExpiresAt) }

// ArgsHash 规范化参数哈希（键排序 JSON，忽略 _ 前缀元字段）。
func ArgsHash(tool, target string, params map[string]any) string {
	clean := map[string]any{}
	for k, v := range params {
		if !strings.HasPrefix(k, "_") {
			clean[k] = v
		}
	}
	raw, _ := json.Marshal(clean)
	h := sha256.Sum256([]byte(tool + "|" + normalizeTarget(target) + "|" + string(raw)))
	return hex.EncodeToString(h[:])
}

// approvalTargetFromArgs 从执行参数推导绑定目标：gate 注入的
// _target 优先，其次常见目标参数名。
func approvalTargetFromArgs(args map[string]any) string {
	for _, k := range []string{"_target", "target", "host", "url", "domain", "ip", "address"} {
		if v, ok := args[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// approvalMatches 绑定匹配（第六轮 H2）：工具/目标/任务精确一致
// （空值不再作通配：记录无工具/执行无任务一律不匹配，除非双方
// 同为空——无目标工具与旧路径 legacy 审批），风险不低于下限，
// 参数哈希一致（接受含/不含 target 键两种提交口径）。
func approvalMatches(a *Approval, approvalID, planID, tool, target string,
	params map[string]any, taskID string, minRisk RiskLevel) bool {
	if a.Status != "approved" || a.Consumed || a.expired() {
		return false
	}
	if !((approvalID != "" && a.ID == approvalID) || (planID != "" && a.PlanID == planID)) {
		return false
	}
	if a.Tool != tool {
		return false
	}
	if normalizeTarget(a.Target) != normalizeTarget(target) {
		return false
	}
	if a.TaskID != taskID {
		return false
	}
	if parseRiskLevel(a.Risk) < minRisk {
		return false
	}
	if a.ArgsHash != "" {
		without := map[string]any{}
		for k, v := range params {
			if k != "target" {
				without[k] = v
			}
		}
		if ArgsHash(tool, target, params) != a.ArgsHash &&
			ArgsHash(tool, target, without) != a.ArgsHash &&
			ArgsHash(a.Tool, a.Target, without) != a.ArgsHash {
			return false
		}
	}
	return true
}

// IsApprovedFor 绑定校验版（无风险下限，兼容入口；主链用
// IsApprovedForWithRisk / ConsumeBound）。
func (m *ApprovalManager) IsApprovedFor(approvalID, planID, tool, target string, params map[string]any, taskID string) bool {
	return m.IsApprovedForWithRisk(approvalID, planID, tool, target, params, taskID, RiskLow)
}

// IsApprovedForWithRisk 绑定校验 + 风险下限：记录须 approved、
// 未消费、未过期，工具/目标/参数哈希/任务精确一致，且记录
// 风险等级不低于 minRisk。
func (m *ApprovalManager) IsApprovedForWithRisk(approvalID, planID, tool, target string, params map[string]any, taskID string, minRisk RiskLevel) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.byID {
		if approvalMatches(a, approvalID, planID, tool, target, params, taskID, minRisk) {
			return true
		}
	}
	return false
}

// Consume 原子消费批准（仅按 ID/plan，兼容入口）。主链执行
// 必须用 ConsumeBound 做绑定+风险下限原子校验消费（第六轮 H2），
// 本函数不再用于工具/session/legacy/cluster 主链。
func (m *ApprovalManager) Consume(ctx context.Context, approvalID, planID string) bool {
	m.mu.Lock()
	var cp *Approval
	for _, a := range m.byID {
		if a.Status == "approved" && !a.Consumed && !a.expired() &&
			((approvalID != "" && a.ID == approvalID) || (planID != "" && a.PlanID == planID)) {
			a.Consumed = true
			a.Status = "executed"
			c := *a
			cp = &c
			break
		}
	}
	m.mu.Unlock()
	if cp == nil {
		return false
	}
	if m.Store != nil {
		_ = m.Store.SaveApproval(ctx, cp)
	}
	return true
}

// ConsumeBound 绑定原子消费（第六轮 H2）：同一把锁内校验
// 工具/目标/参数哈希/任务/风险下限并消费，防校验与消费之间
// 挪用另一条批准或并发重放。成功返回 true。
func (m *ApprovalManager) ConsumeBound(ctx context.Context, approvalID, planID, tool, target string,
	params map[string]any, taskID string, minRisk RiskLevel) bool {
	m.mu.Lock()
	var cp *Approval
	for _, a := range m.byID {
		if approvalMatches(a, approvalID, planID, tool, target, params, taskID, minRisk) {
			a.Consumed = true
			a.Status = "executed"
			c := *a
			cp = &c
			break
		}
	}
	m.mu.Unlock()
	if cp == nil {
		return false
	}
	if m.Store != nil {
		_ = m.Store.SaveApproval(ctx, cp)
	}
	return true
}

// FindBoundApproval 查找与工具/目标/参数哈希/任务绑定的已批准记录 ID。
// 旧路径 CRITICAL 门用它做绑定校验后 Consume 一次性消费。
func (m *ApprovalManager) FindBoundApproval(tool, target string, params map[string]any, taskID string) (string, bool) {
	return m.FindBoundApprovalWithRisk(tool, target, params, taskID, RiskLow)
}

// FindBoundApprovalWithRisk 同 FindBoundApproval，但批准记录的风险
// 等级须不低于 minRisk：HIGH 批准不得满足 CRITICAL 门（第五轮），
// CRITICAL 批准可满足 HIGH 门。
func (m *ApprovalManager) FindBoundApprovalWithRisk(tool, target string, params map[string]any, taskID string, minRisk RiskLevel) (string, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, a := range m.byID {
		if a.Status != "approved" || a.Consumed || a.expired() {
			continue
		}
		if a.Tool != tool {
			continue
		}
		if parseRiskLevel(a.Risk) < minRisk {
			continue
		}
		if normalizeTarget(a.Target) != normalizeTarget(target) {
			continue
		}
		if a.TaskID != taskID {
			continue
		}
		if a.ArgsHash != "" && ArgsHash(tool, target, params) != a.ArgsHash {
			continue
		}
		return a.ID, true
	}
	return "", false
}
