// AI 自动参谋（Phase 4）。作者：火柴(huocai250)
// 参考项目：ARTEX-Pro agent/autoassist.go（原型：同模型无工具生成≤4条假设注入
// Planner、每任务≤2次、配额内存、不落库、无独立 API）；本实现按 V4.0 §4.2 重写：
// 消费攻击面条目/任务状态/findings，结构化任务规划/风险判断/工具选择/动态调度/
// 假设清单，每条建议证据锚定、配额落库接口、独立 API、挂 Coordinator advisor。
// 安全：参谋只建议不执行；执行仍走 Tool Registry 范围校验+审批，
// CRITICAL 工具默认关闭状态在建议中明示；不发真实网络请求。
package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
	"time"
)

// PlanTaskStatus 任务计划状态（V4.0 §4.2）。
type PlanTaskStatus string

const (
	PlanPending         PlanTaskStatus = "PENDING"
	PlanPlanned         PlanTaskStatus = "PLANNED"
	PlanRunning         PlanTaskStatus = "RUNNING"
	PlanWaitingApproval PlanTaskStatus = "WAITING_APPROVAL"
	PlanCompleted       PlanTaskStatus = "COMPLETED"
	PlanFailed          PlanTaskStatus = "FAILED"
	PlanSkipped         PlanTaskStatus = "SKIPPED"
	PlanBlocked         PlanTaskStatus = "BLOCKED"
	PlanCancelled       PlanTaskStatus = "CANCELLED"
)

// PlanTask 是结构化任务计划 Schema（V4.0 §4.2 全字段）。
type PlanTask struct {
	TaskID                   string         `json:"task_id"`
	ParentTaskID             string         `json:"parent_task_id,omitempty"`
	ProjectID                string         `json:"project_id,omitempty"`
	Target                   string         `json:"target,omitempty"`
	Scope                    string         `json:"scope,omitempty"`
	Objective                string         `json:"objective,omitempty"`
	Action                   string         `json:"action"`
	Tool                     string         `json:"tool,omitempty"`
	Parameters               map[string]any `json:"parameters,omitempty"`
	Dependencies             []string       `json:"dependencies,omitempty"`
	Priority                 int            `json:"priority"`
	RiskLevel                string         `json:"risk_level"` // LOW|MEDIUM|HIGH|CRITICAL
	AuthorizationRequirement string         `json:"authorization_requirement,omitempty"`
	ExpectedResult           string         `json:"expected_result,omitempty"`
	ActualResult             string         `json:"actual_result,omitempty"`
	Evidence                 []string       `json:"evidence"`
	Status                   PlanTaskStatus `json:"status"`
	NextAction               string         `json:"next_action,omitempty"`
}

// Finding 是已确认/疑似发现输入，必须带证据引用。
type Finding struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Target      string `json:"target,omitempty"`
	EvidenceRef string `json:"evidence_ref"`
}

// AdviceKind 参谋建议种类。
type AdviceKind string

const (
	AdvicePlan       AdviceKind = "plan"       // 任务规划
	AdviceRisk       AdviceKind = "risk"       // 风险判断
	AdviceTool       AdviceKind = "tool"       // 工具选择建议
	AdviceSchedule   AdviceKind = "schedule"   // 动态调度建议
	AdviceHypothesis AdviceKind = "hypothesis" // 假设清单
)

// Recommendation 是一条参谋建议，必须锚定攻击面条目/findings 证据。
type Recommendation struct {
	ID               string     `json:"id"`
	Kind             AdviceKind `json:"kind"`
	Title            string     `json:"title"`
	Rationale        string     `json:"rationale"`
	EvidenceRefs     []string   `json:"evidence_refs"`
	Priority         int        `json:"priority"` // 越小越优先
	RiskLevel        string     `json:"risk_level"`
	RequiresApproval bool       `json:"requires_approval"`
	Confidence       Confidence `json:"confidence"`
	Plan             *PlanTask  `json:"plan,omitempty"`
}

// AdvisorInput 是参谋一轮输入：目标+攻击面+findings+历史/任务状态摘要。
type AdvisorInput struct {
	Objective string         `json:"objective"`
	ProjectID string         `json:"project_id,omitempty"`
	Entries   []SurfaceEntry `json:"entries"`
	Findings  []Finding      `json:"findings,omitempty"`
	History   []string       `json:"history,omitempty"` // 历史结果/任务状态摘要（文本）
}

// AdvisorStore 参谋记录持久化接口（落库见 migrations/0003）。
type AdvisorStore interface {
	SaveAdvice(ctx context.Context, taskID string, recs []Recommendation, at time.Time) error
}

// Advisor 是 AI 自动参谋。只建议不执行。
type Advisor struct {
	LLM        Client // 可空：为空或失败时规则降级
	Model      string
	Tools      *ToolRegistry // 可空：配置后校验工具建议真实存在并标注风险/审批
	Store      AdvisorStore
	Quota      QuotaStore
	QuotaLimit int            // 每任务参谋运行次数上限，<=0 不限（仍记录）
	MaxAdvice  int            // 单轮建议上限，默认 12
	Prompts    *PromptManager // strategy.md 模板优先
	Logger     *Logger
	disabled   atomic.Bool // 三大 AI 开关（零值=开启，兼容既有构造）
}

// SetEnabled 三大 AI 开关：关闭后 Advise 直接拒绝（API/Coordinator 同门控）。
func (a *Advisor) SetEnabled(on bool) { a.disabled.Store(!on) }

// IsEnabled 读开关状态。
func (a *Advisor) IsEnabled() bool { return !a.disabled.Load() }

// AdviceResult 是一轮参谋结果。
type AdviceResult struct {
	Recommendations []Recommendation `json:"recommendations"`
	Degraded        bool             `json:"degraded"`
	Rejected        []string         `json:"rejected,omitempty"`
	EntryUsed       int              `json:"entry_used"`
	FindingUsed     int              `json:"finding_used"`
	Truncated       int              `json:"truncated,omitempty"` // 第八轮截断回告：超 MaxAdvice 被截断的建议数
}

// Advise 完整链：授权检查→证据集构建→配额→LLM/降级→证据与范围校验→排序→落库。
func (a *Advisor) Advise(ctx context.Context, task *Task, in AdvisorInput) (*AdviceResult, error) {
	if !a.IsEnabled() {
		return nil, ErrSystemDisabled
	}
	if task == nil || task.Scope.Empty() {
		return nil, fmt.Errorf("%w: 空 Scope", ErrOutOfScope)
	}
	if len(in.Entries) == 0 && len(in.Findings) == 0 {
		return nil, errors.New("next: 参谋无攻击面条目/findings 输入，拒绝无据规划")
	}
	// 证据集：攻击面条目 ID/证据、finding ID/证据。建议只能锚定这些。
	valid := map[string]bool{}
	for _, e := range in.Entries {
		if e.ID == "" || e.EvidenceRef == "" {
			return nil, fmt.Errorf("next: 攻击面条目 %q 缺 ID/证据，拒绝", e.Title)
		}
		valid[e.ID] = true
		valid[e.EvidenceRef] = true
	}
	for _, f := range in.Findings {
		if f.ID == "" || f.EvidenceRef == "" {
			return nil, fmt.Errorf("next: finding %q 缺 ID/证据，拒绝", f.Title)
		}
		if f.Target != "" && !task.Scope.Allows(f.Target) {
			return nil, fmt.Errorf("%w: finding %s -> %s", ErrOutOfScope, f.ID, f.Target)
		}
		valid[f.ID] = true
		valid[f.EvidenceRef] = true
	}
	if a.Quota != nil && a.QuotaLimit > 0 {
		if _, err := a.Quota.Consume(ctx, task.ID, AgentAdvisor, a.QuotaLimit); err != nil {
			return nil, err
		}
	}
	res := &AdviceResult{EntryUsed: len(in.Entries), FindingUsed: len(in.Findings)}
	recs, err := a.llmAdvise(ctx, task, in)
	if err != nil {
		res.Degraded = true
		recs = a.ruleAdvise(task, in)
	}
	toolRisk := map[string]RiskLevel{}
	if a.Tools != nil {
		for _, t := range a.Tools.List() {
			toolRisk[t.Name] = t.Risk
		}
	}
	// 先给计划分配确定 ID，依赖校验才能引用本批计划。
	for i := range recs {
		if recs[i].Plan != nil && recs[i].Plan.TaskID == "" {
			recs[i].Plan.TaskID = fmt.Sprintf("plan-%s-%d", task.ID, i+1)
		}
	}
	planIDs := map[string]bool{}
	for _, r := range recs {
		if r.Plan != nil {
			planIDs[r.Plan.TaskID] = true
		}
	}
	for _, r := range recs {
		if reason := validateAdvice(r, task, valid, toolRisk, a.Tools != nil); reason != "" {
			res.Rejected = append(res.Rejected, fmt.Sprintf("建议 %q %s，已拒绝", r.Title, reason))
			continue
		}
		if reason := validateDependencies(r, planIDs, valid); reason != "" {
			res.Rejected = append(res.Rejected, fmt.Sprintf("建议 %q %s，已拒绝", r.Title, reason))
			continue
		}
		// 有效风险 = max(建议自报, 计划自报, 工具注册表风险)，不信任自报
		// 低估：HIGH/CRITICAL 即使无工具也强制审批（修无工具绕审批）。
		eff := parseRiskLevel(r.RiskLevel)
		if r.Plan != nil {
			if pr := parseRiskLevel(r.Plan.RiskLevel); pr > eff {
				eff = pr
			}
			if r.Plan.Tool != "" {
				if risk, ok := toolRisk[r.Plan.Tool]; ok && risk > eff {
					eff = risk
				}
			}
		}
		r.RiskLevel = eff.String()
		if r.Plan != nil {
			r.Plan.RiskLevel = eff.String()
		}
		if eff >= RiskHigh {
			r.RequiresApproval = true
			if r.Plan != nil {
				r.Plan.Status = PlanWaitingApproval
				if r.Plan.AuthorizationRequirement == "" {
					r.Plan.AuthorizationRequirement = "高风险操作须人工审批后执行"
				}
				if eff == RiskCritical && !strings.Contains(r.Plan.AuthorizationRequirement, "CRITICAL") {
					r.Plan.AuthorizationRequirement += "；CRITICAL 默认关闭，须显式开启"
				}
			}
		}
		if r.Confidence == "" {
			r.Confidence = ConfInsufficient
		}
		if r.Plan != nil && r.Plan.Status == "" {
			r.Plan.Status = PlanPlanned
		}
		res.Recommendations = append(res.Recommendations, r)
	}
	// 依赖成环的建议整组拒绝（拓扑检测）。
	if cyclic := cyclicPlans(res.Recommendations); len(cyclic) > 0 {
		kept := res.Recommendations[:0]
		for _, r := range res.Recommendations {
			if r.Plan != nil && cyclic[r.Plan.TaskID] {
				res.Rejected = append(res.Rejected, fmt.Sprintf("建议 %q 依赖成环，已拒绝", r.Title))
				continue
			}
			kept = append(kept, r)
		}
		res.Recommendations = kept
	}
	if len(res.Recommendations) == 0 && len(recs) > 0 {
		return res, errors.New("next: 全部参谋建议证据/范围校验失败")
	}
	sort.SliceStable(res.Recommendations, func(i, j int) bool {
		return res.Recommendations[i].Priority < res.Recommendations[j].Priority
	})
	maxA := a.MaxAdvice
	if maxA <= 0 {
		maxA = 12
	}
	if len(res.Recommendations) > maxA {
		res.Truncated = len(res.Recommendations) - maxA // 第八轮截断回告
		res.Recommendations = res.Recommendations[:maxA]
	}
	for i := range res.Recommendations {
		res.Recommendations[i].Priority = i + 1
		if res.Recommendations[i].ID == "" {
			res.Recommendations[i].ID = fmt.Sprintf("advice-%s-%d", task.ID, i+1)
		}
		if p := res.Recommendations[i].Plan; p != nil {
			p.Priority = i + 1
			if p.TaskID == "" {
				p.TaskID = fmt.Sprintf("plan-%s-%d", task.ID, i+1)
			}
			if p.ParentTaskID == "" {
				p.ParentTaskID = task.ID
			}
			if p.ProjectID == "" {
				p.ProjectID = in.ProjectID
			}
		}
	}
	if a.Store != nil {
		if err := a.Store.SaveAdvice(ctx, task.ID, res.Recommendations, time.Now()); err != nil {
			return res, fmt.Errorf("next: 参谋记录落库失败: %w", err)
		}
	}
	return res, nil
}

func parseRiskLevel(s string) RiskLevel {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "MEDIUM":
		return RiskMedium
	case "HIGH":
		return RiskHigh
	case "CRITICAL":
		return RiskCritical
	default:
		return RiskLow
	}
}

// validateDependencies 依赖只能引用本批计划 ID 或输入证据 ID，不得自引用。
func validateDependencies(r Recommendation, planIDs, valid map[string]bool) string {
	if r.Plan == nil {
		return ""
	}
	for _, dep := range r.Plan.Dependencies {
		if dep == r.Plan.TaskID {
			return "计划依赖自引用"
		}
		if !planIDs[dep] && !valid[dep] {
			return fmt.Sprintf("依赖 %q 不存在（非本批计划/输入证据）", dep)
		}
	}
	return ""
}

// cyclicPlans 返回依赖图中成环的计划 ID 集（DFS 三色标记）。
func cyclicPlans(recs []Recommendation) map[string]bool {
	graph := map[string][]string{}
	for _, r := range recs {
		if r.Plan != nil {
			graph[r.Plan.TaskID] = r.Plan.Dependencies
		}
	}
	const (
		white = 0
		grey  = 1
		black = 2
	)
	color := map[string]int{}
	cyclic := map[string]bool{}
	var visit func(id string, stack []string)
	visit = func(id string, stack []string) {
		color[id] = grey
		stack = append(stack, id)
		for _, dep := range graph[id] {
			if _, ok := graph[dep]; !ok {
				continue
			}
			switch color[dep] {
			case grey:
				for _, n := range stack {
					cyclic[n] = true
				}
				cyclic[dep] = true
			case white:
				visit(dep, stack)
			}
		}
		color[id] = black
	}
	for id := range graph {
		if color[id] == white {
			visit(id, nil)
		}
	}
	return cyclic
}

func validateAdvice(r Recommendation, task *Task, valid map[string]bool, toolRisk map[string]RiskLevel, checkTools bool) string {
	if strings.TrimSpace(r.Title) == "" {
		return "缺标题"
	}
	if len(r.EvidenceRefs) == 0 {
		return "无证据锚定"
	}
	for _, ref := range r.EvidenceRefs {
		if !valid[ref] {
			return fmt.Sprintf("证据 %q 不在输入攻击面/findings 中", ref)
		}
	}
	switch r.Kind {
	case AdvicePlan, AdviceRisk, AdviceTool, AdviceSchedule, AdviceHypothesis:
	default:
		return fmt.Sprintf("种类 %q 不合法", r.Kind)
	}
	if r.Plan != nil {
		if r.Plan.Target != "" && !task.Scope.Allows(r.Plan.Target) {
			return fmt.Sprintf("计划目标 %s 超出授权范围", r.Plan.Target)
		}
		if checkTools && r.Plan.Tool != "" {
			if _, ok := toolRisk[r.Plan.Tool]; !ok {
				return fmt.Sprintf("工具 %q 未注册", r.Plan.Tool)
			}
		}
		for _, ref := range r.Plan.Evidence {
			if !valid[ref] {
				return fmt.Sprintf("计划证据 %q 不在输入中", ref)
			}
		}
	}
	return ""
}

func (a *Advisor) llmAdvise(ctx context.Context, task *Task, in AdvisorInput) ([]Recommendation, error) {
	if a.LLM == nil {
		return nil, errors.New("next: LLM 未配置")
	}
	ctxJSON, _ := json.Marshal(in)
	resp, err := a.LLM.Complete(ctx, Request{
		Capability: "json", Model: a.Model, Purpose: string(AgentAdvisor), TaskID: task.ID,
		Messages: []Message{
			{Role: RoleSystem, Content: renderPrompt(a.Prompts, "strategy", PromptData{Title: task.Title, Objective: in.Objective, Scope: scopeSummary(task.Scope), Input: string(ctxJSON)}, "你是授权安全评估的自动参谋，只建议不执行。输出 JSON 对象 recommendations，每条锚定输入证据，HIGH/CRITICAL 必须待审批，禁止编造。")},
			{Role: RoleUser, Content: string(ctxJSON)},
		},
	})
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(resp.Text)
	text = strings.TrimPrefix(text, "```json")
	text = strings.TrimSuffix(strings.TrimSpace(text), "```")
	text = strings.TrimSpace(text)
	var wrap struct {
		Recommendations []Recommendation `json:"recommendations"`
	}
	if err := json.Unmarshal([]byte(text), &wrap); err == nil && strings.HasPrefix(text, "{") {
		return wrap.Recommendations, nil
	}
	var arr []Recommendation
	if err := json.Unmarshal([]byte(text), &arr); err != nil {
		return nil, fmt.Errorf("next: LLM 输出非结构化 JSON: %w", err)
	}
	return arr, nil
}

// ruleAdvise 降级：按攻击面严重度生成复核计划+假设，confidence=insufficient，不编造漏洞/工具。
func (a *Advisor) ruleAdvise(task *Task, in AdvisorInput) []Recommendation {
	entries := append([]SurfaceEntry(nil), in.Entries...)
	sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.SliceStable(entries, func(i, j int) bool { return sevRank[entries[i].Severity] < sevRank[entries[j].Severity] })
	var out []Recommendation
	for i, e := range entries {
		if i >= 5 {
			break
		}
		risk := "LOW"
		approval := false
		if e.Severity == "critical" || e.Severity == "high" {
			risk, approval = "HIGH", true
		}
		out = append(out, Recommendation{
			Kind: AdvicePlan, Title: fmt.Sprintf("复核攻击面条目：%s", e.Title),
			Rationale:    "LLM 不可用，规则降级：按严重度排序，先复核证据再决定后续测试，不做漏洞判定",
			EvidenceRefs: []string{e.ID}, Priority: i + 1, RiskLevel: risk,
			RequiresApproval: approval, Confidence: ConfInsufficient,
			Plan: &PlanTask{
				Action: "复核证据并识别技术栈/认证机制", Objective: in.Objective,
				RiskLevel: risk, ExpectedResult: "确认条目真实性与后续测试方向",
				Evidence: []string{e.ID}, Status: map[bool]PlanTaskStatus{true: PlanWaitingApproval, false: PlanPlanned}[approval],
				NextAction: "复核后由参谋下一轮动态调整计划",
			},
		})
	}
	for i, f := range in.Findings {
		if i >= 3 {
			break
		}
		out = append(out, Recommendation{
			Kind: AdviceHypothesis, Title: fmt.Sprintf("围绕 finding 复核影响面：%s", f.Title),
			Rationale:    "LLM 不可用，规则降级假设，待验证，不是结论",
			EvidenceRefs: []string{f.ID}, Priority: 10 + i, RiskLevel: "MEDIUM",
			RequiresApproval: true, Confidence: ConfInsufficient,
		})
	}
	return out
}

// Handler 挂载到 Coordinator advisor：input 键 objective/project_id/entries/findings/history。
func (a *Advisor) Handler() AgentHandler {
	return func(ctx context.Context, task *Task, input map[string]any) ([]AgentEvent, error) {
		in := AdvisorInput{}
		in.Objective, _ = input["objective"].(string)
		in.ProjectID, _ = input["project_id"].(string)
		in.Entries, _ = input["entries"].([]SurfaceEntry)
		in.Findings, _ = input["findings"].([]Finding)
		in.History, _ = input["history"].([]string)
		res, err := a.Advise(ctx, task, in)
		if err != nil {
			return nil, err
		}
		events := make([]AgentEvent, 0, len(res.Recommendations)+1)
		for _, r := range res.Recommendations {
			events = append(events, AgentEvent{
				// Type 带建议 ID，避免 Coordinator 同证据去重吞掉不同建议。
				Type: "advice-" + r.ID, EvidenceRef: r.EvidenceRefs[0],
				Payload: map[string]any{"recommendation": r, "degraded": res.Degraded},
			})
		}
		events = append(events, AgentEvent{Type: "note", Payload: map[string]any{
			"summary": fmt.Sprintf("参谋建议 %d 条，条目 %d，findings %d，降级=%v，拒绝 %d（只建议不执行）",
				len(res.Recommendations), res.EntryUsed, res.FindingUsed, res.Degraded, len(res.Rejected)),
		}})
		return events, nil
	}
}
