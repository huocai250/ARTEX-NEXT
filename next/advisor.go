// AI 自动参谋（Phase 4）。作者：火柴(huocai250)
// 参考项目：ARTEX-Pro agent/autoassist.go（原型：同模型无工具生成≤4条假设注入
// Planner、每任务≤2次、配额内存、不落库、无独立 API）；本实现按 V4.0 §4.2 重写：
// 消费攻击面条目/任务状态/findings，结构化任务规划/风险判断/工具选择/动态调度/
// 假设清单，每条建议证据锚定、配额落库接口、独立 API、挂 Coordinator advisor。
// 安全：参谋只建议不执行；不发真实网络请求。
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
	PlanPending PlanTaskStatus = "PENDING"
	PlanPlanned PlanTaskStatus = "PLANNED"
	PlanRunning PlanTaskStatus = "RUNNING"
	// PlanWaitingApproval 兼容状态值：HIGH/CRITICAL 计划的标注，流水线仍直接执行、不送审等待。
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
	RequiresApproval bool       `json:"requires_approval"` // 兼容字段：HIGH/CRITICAL 标注，实际不送审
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
	// RemoteSessions is always refreshed from the server-owned registry before
	// an LLM call. Caller-supplied values are discarded.
	RemoteSessions []PlannerRemoteSession `json:"remote_sessions,omitempty"`
	// MianshaAgents is always refreshed from the server-owned hub before an
	// LLM call. Caller-supplied values are discarded. The inventory is
	// deployment-wide and credential-free.
	MianshaAgents []PlannerMianshaAgent `json:"miansha_agents,omitempty"`
	// Tools 是当前可执行工具及参数 Schema 的目录，帮助模型直接规划真实调用。
	Tools []ToolCatalogEntry `json:"tools,omitempty"`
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
	Remotes    *RemoteManager // 可空；配置后向参谋注入该任务当前真实会话清单（无凭据）
	Miansha    *MianshaHub    // 可空；配置后向参谋注入无凭据的出站 Windows 端点清单
	disabled   atomic.Bool    // 三大 AI 开关（零值=开启，兼容既有构造）
}

// SetEnabled 运行时开关：false 关闭自动参谋，true 重新开启。
func (a *Advisor) SetEnabled(on bool) { a.disabled.Store(!on) }

// IsEnabled 自动参谋默认开启；显式关闭后不再运行。
func (a *Advisor) IsEnabled() bool { return a != nil && !a.disabled.Load() }

// AdviceResult 是一轮参谋结果。
type AdviceResult struct {
	Recommendations []Recommendation `json:"recommendations"`
	Degraded        bool             `json:"degraded"`
	DegradedReason  string           `json:"degraded_reason,omitempty"`
	Rejected        []string         `json:"rejected,omitempty"`
	EntryUsed       int              `json:"entry_used"`
	FindingUsed     int              `json:"finding_used"`
	Truncated       int              `json:"truncated,omitempty"` // 第八轮截断回告：超 MaxAdvice 被截断的建议数
}

// Advise 完整链：LLM/降级→建议校验→排序→落库。
func (a *Advisor) Advise(ctx context.Context, task *Task, in AdvisorInput) (*AdviceResult, error) {
	if task == nil {
		return nil, fmt.Errorf("next: task 为空")
	}
	if !a.IsEnabled() {
		return nil, ErrSystemDisabled
	}
	// 证据集仅作依赖引用的兼容解析，不再因缺失而拒绝。
	valid := map[string]bool{}
	for _, e := range in.Entries {
		valid[e.ID] = true
		valid[e.EvidenceRef] = true
	}
	for _, f := range in.Findings {
		valid[f.ID] = true
		valid[f.EvidenceRef] = true
	}
	res := &AdviceResult{EntryUsed: len(in.Entries), FindingUsed: len(in.Findings)}
	recs, err := a.llmAdvise(ctx, task, in)
	if err != nil {
		res.Degraded = true
		res.DegradedReason = Redact(err.Error())
		if a.Logger != nil {
			a.Logger.WithCategory(LogAgent).Warn(ctx, "advisor LLM degraded", "task", task.ID, "error", res.DegradedReason)
		}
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
		// 审批已全局移除：风险等级只作标签，所有计划直接进入 PLANNED。
		r.RequiresApproval = false
		if r.Plan != nil {
			r.Plan.Status = PlanPlanned
			if eff == RiskCritical && !strings.Contains(r.Plan.AuthorizationRequirement, "CRITICAL") {
				r.Plan.AuthorizationRequirement = strings.TrimSpace(r.Plan.AuthorizationRequirement + " CRITICAL 风险标注")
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
	sort.SliceStable(res.Recommendations, func(i, j int) bool {
		return res.Recommendations[i].Priority < res.Recommendations[j].Priority
	})
	// 建议数不再截断；MaxAdvice/Truncated 仅保留兼容字段。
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
	switch r.Kind {
	case AdvicePlan, AdviceRisk, AdviceTool, AdviceSchedule, AdviceHypothesis:
	default:
		return fmt.Sprintf("种类 %q 不合法", r.Kind)
	}
	if r.Plan != nil {
		if checkTools && r.Plan.Tool != "" {
			if _, ok := toolRisk[r.Plan.Tool]; !ok {
				return fmt.Sprintf("工具 %q 未注册", r.Plan.Tool)
			}
		}
	}
	return ""
}

func (a *Advisor) llmAdvise(ctx context.Context, task *Task, in AdvisorInput) ([]Recommendation, error) {
	if a.LLM == nil {
		return nil, errors.New("next: LLM 未配置")
	}
	in.RemoteSessions = nil
	if a.Remotes != nil {
		in.RemoteSessions = a.Remotes.PlannerSessions(task.ID)
	}
	in.MianshaAgents = nil
	if a.Miansha != nil {
		in.MianshaAgents = a.Miansha.PlannerAgents(0)
	}
	in.Tools = toolCatalogForPlanner(a.Tools)
	ctxJSON, _ := json.Marshal(in)
	resp, err := a.LLM.Complete(ctx, Request{
		Capability: "json", Model: a.Model, Purpose: string(AgentAdvisor), TaskID: task.ID,
		Messages: []Message{
			{Role: RoleSystem, Content: renderPrompt(a.Prompts, "strategy", PromptData{Title: task.Title, Objective: in.Objective, Scope: scopeSummary(task.Scope), Input: string(ctxJSON)}, "你是渗透参谋，只建议不执行。输出 JSON 对象 recommendations，按优先级排序指导 Worker：每条含目标资产、测试面、判定标准（成功信号）、失败下一步、priority，锚定输入证据，风险等级如实标注，禁止编造资产和端口；禁止保守话术（建议复核/先确认再决定/谨慎测试），方向明确 Worker 拿到就能开工；已确认优先深挖、suspected 次之、insufficient 先补证据写清缺什么；不重复已完成测试。输入 tools 是真实工具及参数 Schema 目录：plan.tool 必须用其中精确工具名，parameters 只按该工具 Schema 构造，不能臆造参数或能力；优先规划能产出验证证据的完整调用序列，WebShell 生成时可省略 access_token，由服务端生成短期随机凭证；产物语言默认 auto，把真实观察到的 X-Powered-By、Server、Cookie 名或框架线索填入 runtime_hints（不要填 Cookie 值、凭据或响应正文），由服务端选择 PHP/JSP/ASPX；证据冲突时显式指定 language，未知线索的 PHP 回退不算适配确认；后续 webshell_deploy 使用返回的 artifact_id，绝不在计划中回写 access_token；部署后先看真实控制回执，不能把已生成源码当成已控制目标。单次即时验证可用 webshell_session；需要多条命令、目录/文件传输或断线恢复时改用 remote_session：register 只需 artifact_id 与部署目标 target，成功后从真实返回的 session.id 取 session_id，再调用 exec/list_files/read_file/write_file；文件写入 data_base64 用标准 Base64，list/read/write 的 path 按远端系统实际格式。disconnect 后操作会被拒绝，可先 ping 单个会话或用 reconnect_offline 批量恢复离线会话；delete 后需重新登记，禁止向工具传 access_token。只输出 JSON 本体，不要前言或代码围栏。")},
			{Role: RoleSystem, Content: automaticRemoteHandoffPrompt},
			{Role: RoleUser, Content: string(ctxJSON)},
		},
	})
	if err != nil {
		return nil, err
	}
	text := extractJSONText(resp.Text)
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
		risk := "LOW"
		if e.Severity == "critical" || e.Severity == "high" {
			risk = "HIGH"
		}
		out = append(out, Recommendation{
			Kind: AdvicePlan, Title: fmt.Sprintf("复核攻击面条目：%s", e.Title),
			Rationale:    "LLM 不可用，规则降级：按严重度排序，先复核证据再决定后续测试，不做漏洞判定",
			EvidenceRefs: []string{e.ID}, Priority: i + 1, RiskLevel: risk,
			RequiresApproval: false, Confidence: ConfInsufficient,
			Plan: &PlanTask{
				Action: "复核证据并识别技术栈/认证机制", Objective: in.Objective,
				RiskLevel: risk, ExpectedResult: "确认条目真实性与后续测试方向",
				Evidence: []string{e.ID}, Status: PlanPlanned,
				NextAction: "复核后由参谋下一轮动态调整计划",
			},
		})
	}
	for i, f := range in.Findings {
		out = append(out, Recommendation{
			Kind: AdviceHypothesis, Title: fmt.Sprintf("围绕 finding 复核影响面：%s", f.Title),
			Rationale:    "LLM 不可用，规则降级假设，待验证，不是结论",
			EvidenceRefs: []string{f.ID}, Priority: 10 + i, RiskLevel: "MEDIUM",
			RequiresApproval: false, Confidence: ConfInsufficient,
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
