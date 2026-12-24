// Strategy Agent（V4.0 5.3，第二轮修复：独立实现，不再与参谋共用
// 同一个 handler 冒充）。职责与参谋分工：参谋产出建议/假设，Strategy
// 把攻击面条目+findings+参谋建议编排成可执行计划链——工具选择、
// 依赖关系、优先级波次、风险分级与审批标记；LOW/MEDIUM 计划由
// Coordinator 闭环自动执行，HIGH/CRITICAL 进审批。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// StrategyInput Strategy 一轮输入。
type StrategyInput struct {
	Objective string
	ProjectID string
	Entries   []SurfaceEntry
	Findings  []Finding
	Advice    []Recommendation
}

// StrategyResult 编排结果：计划链 + 波次（依赖层级）。
type StrategyResult struct {
	Plans    []PlanTask `json:"plans"`
	Waves    [][]string `json:"waves"` // 每波可并行执行的 plan task_id
	Degraded bool       `json:"degraded"`
	Rejected []string   `json:"rejected,omitempty"`
}

// StrategyAgent 独立策略编排 Agent。
type StrategyAgent struct {
	LLM        Client
	Model      string
	Tools      *ToolRegistry
	Prompts    *PromptManager
	Logger     *Logger
	Quota      QuotaStore
	QuotaLimit int
	MaxPlans   int
	// ToolExec 非空时 llmPlan 下发工具声明并走 Tool Calling 循环
	// （第三轮中4）：模型调用经 ToolSystem 全门控执行（范围/审批/
	// CRITICAL），结果回填模型再编排。为空时纯文本编排（兼容旧构造）。
	ToolExec       *ToolSystem
	ToolLoopRounds int // 工具循环轮次上限，<=0 默认 4
}

// toolForCategory 按攻击面类别选常规识别工具（注册表风险为准）。
func toolForCategory(category, severity string) string {
	if severity == "critical" || severity == "high" {
		return "vuln_scan" // HIGH，待审批受控验证
	}
	switch category {
	case "auth", "api", "web":
		return "http_probe"
	case "exposure":
		return "tls_check"
	case "tech":
		return "service_fingerprint"
	default:
		return "dns_lookup"
	}
}

// Plan 编排计划链：授权校验→证据集→LLM/规则编排→工具/范围/风险校验→
// 依赖链与波次计算。
func (a *StrategyAgent) Plan(ctx context.Context, task *Task, in StrategyInput) (*StrategyResult, error) {
	if task == nil || task.Scope.Empty() {
		return nil, fmt.Errorf("%w: 空 Scope", ErrOutOfScope)
	}
	if len(in.Entries) == 0 && len(in.Findings) == 0 && len(in.Advice) == 0 {
		return nil, fmt.Errorf("next: strategy 无攻击面/findings/参谋输入，拒绝无据编排")
	}
	if a.Quota != nil && a.QuotaLimit > 0 {
		if _, err := a.Quota.Consume(ctx, task.ID, AgentStrategy, a.QuotaLimit); err != nil {
			return nil, err
		}
	}
	valid := map[string]bool{}
	for _, e := range in.Entries {
		valid[e.ID] = true
		valid[e.EvidenceRef] = true
	}
	for _, f := range in.Findings {
		valid[f.ID] = true
		valid[f.EvidenceRef] = true
	}
	for _, r := range in.Advice {
		valid[r.ID] = true
	}
	toolRisk := map[string]RiskLevel{}
	if a.Tools != nil {
		for _, t := range a.Tools.List() {
			toolRisk[t.Name] = t.Risk
		}
	}
	res := &StrategyResult{}
	plans, err := a.llmPlan(ctx, task, in)
	if err != nil {
		res.Degraded = true
		plans = a.rulePlan(task, in)
	}
	maxPlans := a.MaxPlans
	if maxPlans <= 0 {
		maxPlans = 12
	}
	for _, p := range plans {
		if len(res.Plans) >= maxPlans {
			break
		}
		if reason := validateStrategyPlan(p, task, valid, toolRisk, a.Tools != nil); reason != "" {
			res.Rejected = append(res.Rejected, fmt.Sprintf("计划 %q %s，已拒绝", p.Action, reason))
			continue
		}
		// 风险以注册表为准；HIGH+ 待审批，LOW/MEDIUM 可自动执行。
		risk := parseRiskLevel(p.RiskLevel)
		if p.Tool != "" {
			if tr, ok := toolRisk[p.Tool]; ok {
				risk = tr
				p.RiskLevel = tr.String()
			}
		}
		if risk >= RiskHigh {
			p.Status = PlanWaitingApproval
		} else {
			p.Status = PlanPlanned
		}
		if p.Objective == "" {
			p.Objective = in.Objective
		}
		if p.ProjectID == "" {
			p.ProjectID = in.ProjectID
		}
		p.ParentTaskID = task.ID
		res.Plans = append(res.Plans, p)
	}
	sort.SliceStable(res.Plans, func(i, j int) bool {
		return res.Plans[i].Priority < res.Plans[j].Priority
	})
	for i := range res.Plans {
		res.Plans[i].Priority = i + 1
		if res.Plans[i].TaskID == "" {
			res.Plans[i].TaskID = fmt.Sprintf("strategy-%s-%d", task.ID, i+1)
		}
		// 依赖链：识别类（LOW）先行，验证类依赖同目标识别计划。
		if i > 0 && len(res.Plans[i].Dependencies) == 0 &&
			normalizeTarget(res.Plans[i].Target) == normalizeTarget(res.Plans[i-1].Target) &&
			parseRiskLevel(res.Plans[i].RiskLevel) > parseRiskLevel(res.Plans[i-1].RiskLevel) {
			res.Plans[i].Dependencies = []string{res.Plans[i-1].TaskID}
		}
	}
	res.Waves = planWaves(res.Plans)
	if a.Logger != nil {
		a.Logger.WithCategory(LogAgent).Info(ctx, "strategy planned",
			"plans", len(res.Plans), "waves", len(res.Waves), "degraded", res.Degraded)
	}
	return res, nil
}

func validateStrategyPlan(p PlanTask, task *Task, valid map[string]bool,
	toolRisk map[string]RiskLevel, checkTools bool) string {
	if strings.TrimSpace(p.Action) == "" {
		return "缺动作"
	}
	if len(p.Evidence) == 0 {
		return "无证据锚定"
	}
	for _, ref := range p.Evidence {
		if !valid[ref] {
			return fmt.Sprintf("证据 %q 不在输入中", ref)
		}
	}
	if p.Target != "" && !task.Scope.Allows(p.Target) {
		return fmt.Sprintf("目标 %s 超出授权范围", p.Target)
	}
	if checkTools && p.Tool != "" {
		if _, ok := toolRisk[p.Tool]; !ok {
			return fmt.Sprintf("工具 %q 未注册", p.Tool)
		}
	}
	return ""
}

// planWaves 按依赖计算并行波次（拓扑分层，环依赖降级为顺序）。
func planWaves(plans []PlanTask) [][]string {
	byID := map[string]PlanTask{}
	for _, p := range plans {
		byID[p.TaskID] = p
	}
	level := map[string]int{}
	var depth func(id string, seen map[string]bool) int
	depth = func(id string, seen map[string]bool) int {
		if v, ok := level[id]; ok {
			return v
		}
		if seen[id] {
			return 0
		}
		seen[id] = true
		max := -1
		for _, dep := range byID[id].Dependencies {
			if _, ok := byID[dep]; ok {
				if d := depth(dep, seen); d > max {
					max = d
				}
			}
		}
		level[id] = max + 1
		return level[id]
	}
	maxLevel := 0
	for _, p := range plans {
		if l := depth(p.TaskID, map[string]bool{}); l > maxLevel {
			maxLevel = l
		}
	}
	waves := make([][]string, maxLevel+1)
	for _, p := range plans {
		waves[level[p.TaskID]] = append(waves[level[p.TaskID]], p.TaskID)
	}
	return waves
}

func (a *StrategyAgent) llmPlan(ctx context.Context, task *Task, in StrategyInput) ([]PlanTask, error) {
	if a.LLM == nil {
		return nil, fmt.Errorf("next: LLM 未配置")
	}
	ctxJSON, _ := json.Marshal(in)
	req := Request{
		Capability: "json", Model: a.Model, Purpose: string(AgentStrategy), TaskID: task.ID,
		Messages: []Message{
			{Role: RoleSystem, Content: renderPrompt(a.Prompts, "strategy", PromptData{
				Title: task.Title, Objective: in.Objective, Scope: scopeSummary(task.Scope),
				Input: string(ctxJSON),
			}, "你是授权安全评估的策略编排 Agent。把攻击面/findings/参谋建议编排成计划链，输出 JSON 对象 plans（PlanTask 数组：action/tool/target/parameters/priority/risk_level/dependencies/evidence/expected_result/next_action），证据锚定输入 ID，工具只能用注册表工具，禁止编造。")},
			{Role: RoleUser, Content: string(ctxJSON)},
		},
	}
	var resp Response
	var err error
	if a.ToolExec != nil {
		// Tool Calling 主链路：证据锚定输入条目，执行全门控。
		evidence := []string{}
		for _, e := range in.Entries {
			evidence = append(evidence, e.ID)
		}
		for _, f := range in.Findings {
			evidence = append(evidence, f.ID)
		}
		req.Tools = a.ToolExec.LLMTools()
		// Capability=json 保留：RequiredCapabilities 全查 json+tool-use（第六轮中2）。
		resp, err = RunToolLoop(ctx, a.LLM, req, a.ToolLoopRounds,
			func(ctx context.Context, call ToolCall) (string, error) {
				return a.ToolExec.ExecuteToolCall(ctx, task, "strategy", evidence, call)
			})
	} else {
		resp, err = a.LLM.Complete(ctx, req)
	}
	if err != nil {
		return nil, err
	}
	text := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(
		strings.TrimSpace(resp.Text), "```json"), "```"))
	var wrap struct {
		Plans []PlanTask `json:"plans"`
	}
	if err := json.Unmarshal([]byte(text), &wrap); err == nil && strings.HasPrefix(text, "{") {
		return wrap.Plans, nil
	}
	var arr []PlanTask
	if err := json.Unmarshal([]byte(text), &arr); err != nil {
		return nil, fmt.Errorf("next: LLM 输出非结构化 JSON: %w", err)
	}
	return arr, nil
}

// rulePlan 降级编排：每条攻击面条目一个识别/验证计划，findings 复核计划，
// 按严重度排序，识别先于验证（依赖链）。
func (a *StrategyAgent) rulePlan(task *Task, in StrategyInput) []PlanTask {
	var out []PlanTask
	entries := append([]SurfaceEntry(nil), in.Entries...)
	sevRank := map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
	sort.SliceStable(entries, func(i, j int) bool {
		return sevRank[entries[i].Severity] < sevRank[entries[j].Severity]
	})
	for i, e := range entries {
		if i >= 8 {
			break
		}
		tool := toolForCategory(e.Category, e.Severity)
		risk := "MEDIUM"
		if tool == "vuln_scan" {
			risk = "HIGH"
		} else if tool == "dns_lookup" || tool == "tls_check" {
			risk = "LOW"
		}
		out = append(out, PlanTask{
			Action:   fmt.Sprintf("策略编排：对 %s 做 %s 识别/验证（%s）", e.Target, tool, e.Title),
			Tool:     tool,
			Target:   e.Target,
			Priority: i + 1, RiskLevel: risk,
			Evidence:       []string{e.ID},
			ExpectedResult: "确认服务/技术栈/认证形态与证据完整性",
			NextAction:     "结果回喂参谋与续跳动态调整",
		})
	}
	for i, f := range in.Findings {
		if i >= 4 {
			break
		}
		out = append(out, PlanTask{
			Action:   fmt.Sprintf("策略编排：复核 finding 影响面：%s", f.Title),
			Tool:     "http_probe",
			Target:   f.Target,
			Priority: 20 + i, RiskLevel: "MEDIUM",
			Evidence:       []string{f.ID},
			ExpectedResult: "确认影响范围与证据完整性",
			NextAction:     "复核后由参谋评估下一步",
		})
	}
	return out
}

// Handler 挂载到 Coordinator strategy（与 advisor 独立）。
func (a *StrategyAgent) Handler() AgentHandler {
	return func(ctx context.Context, task *Task, input map[string]any) ([]AgentEvent, error) {
		in := StrategyInput{}
		in.Objective, _ = input["objective"].(string)
		in.ProjectID, _ = input["project_id"].(string)
		in.Entries, _ = input["entries"].([]SurfaceEntry)
		in.Findings, _ = input["findings"].([]Finding)
		in.Advice, _ = input["advice"].([]Recommendation)
		res, err := a.Plan(ctx, task, in)
		if err != nil {
			return nil, err
		}
		events := make([]AgentEvent, 0, len(res.Plans)+1)
		for _, p := range res.Plans {
			events = append(events, AgentEvent{
				Type: "strategy-" + p.TaskID, EvidenceRef: p.Evidence[0],
				Payload: map[string]any{"plan": p, "degraded": res.Degraded},
			})
		}
		events = append(events, AgentEvent{Type: "note", Payload: map[string]any{
			"summary": fmt.Sprintf("strategy 编排计划 %d 条，波次 %d，降级=%v，拒绝 %d",
				len(res.Plans), len(res.Waves), res.Degraded, len(res.Rejected)),
			"waves": res.Waves,
		}})
		return events, nil
	}
}
