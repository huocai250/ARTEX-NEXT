// Evidence / Review / Report Agent 实现（V4.0 5.6/5.7/5.8）。
// 作者：火柴(huocai250)，AGPL-3.0。规则层可独立运行（证据可信度、
// 审批/范围/依赖复核、结构化报告），LLM 配置后经模板增强摘要；
// 全部结论锚定输入证据，禁止编造。
package next

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// --- Evidence Agent ---

type EvidenceItem struct {
	EvidenceRef string     `json:"evidence_ref"`
	Credibility Confidence `json:"credibility"`
	Supports    string     `json:"supports"`
	Gaps        []string   `json:"gaps,omitempty"`
}

type EvidenceResult struct {
	Items    []EvidenceItem `json:"items"`
	Summary  string         `json:"summary"`
	Degraded bool           `json:"degraded"`
}

type EvidenceAgent struct {
	LLM        Client
	Model      string
	Prompts    *PromptManager
	Logger     *Logger
	Quota      QuotaStore
	QuotaLimit int
}

// Assess 评估 entries/findings 的证据可信度与缺口。
func (a *EvidenceAgent) Assess(ctx context.Context, task *Task, entries []SurfaceEntry, findings []Finding) (*EvidenceResult, error) {
	if task == nil || task.Scope.Empty() {
		return nil, fmt.Errorf("%w: 空 Scope", ErrOutOfScope)
	}
	if a.Quota != nil && a.QuotaLimit > 0 {
		if _, err := a.Quota.Consume(ctx, task.ID, AgentEvidence, a.QuotaLimit); err != nil {
			return nil, err
		}
	}
	res := &EvidenceResult{}
	for _, e := range entries {
		item := EvidenceItem{EvidenceRef: e.EvidenceRef, Credibility: e.Confidence,
			Supports: fmt.Sprintf("攻击面条目 %s（%s）", e.Title, e.Category)}
		if e.EvidenceRef == "" {
			item.Credibility = ConfInsufficient
			item.Gaps = append(item.Gaps, "条目缺证据引用")
		}
		if e.Confidence == ConfConfirmed && e.Rationale == "" {
			item.Gaps = append(item.Gaps, "标记 confirmed 但无依据说明")
			item.Credibility = ConfSuspected
		}
		if item.Credibility == "" {
			item.Credibility = ConfInsufficient
		}
		res.Items = append(res.Items, item)
	}
	for _, f := range findings {
		item := EvidenceItem{EvidenceRef: f.EvidenceRef, Supports: "finding " + f.Title}
		switch {
		case f.EvidenceRef == "":
			item.Credibility = ConfInsufficient
			item.Gaps = append(item.Gaps, "finding 缺证据引用")
		case f.Target != "" && !task.Scope.Allows(f.Target):
			item.Credibility = ConfFalsePos
			item.Gaps = append(item.Gaps, "finding 目标在授权范围外")
		default:
			item.Credibility = ConfSuspected
		}
		res.Items = append(res.Items, item)
	}
	confirmed := 0
	for _, it := range res.Items {
		if it.Credibility == ConfConfirmed {
			confirmed++
		}
	}
	res.Summary = fmt.Sprintf("证据 %d 条，已确认 %d 条", len(res.Items), confirmed)
	if a.LLM != nil {
		input, _ := json.Marshal(res.Items)
		system := renderPrompt(a.Prompts, "evidence", PromptData{
			Title: task.Title, Scope: scopeSummary(task.Scope), Input: string(input),
		}, "你是证据 Agent，评估可信度与缺口，输出 JSON，禁止编造证据。")
		resp, err := a.LLM.Complete(ctx, Request{
			Capability: "json", Model: a.Model, Purpose: string(AgentEvidence), TaskID: task.ID,
			Messages: []Message{{Role: RoleSystem, Content: system},
				{Role: RoleUser, Content: string(input)}},
		})
		if err != nil {
			res.Degraded = true
		} else if strings.TrimSpace(resp.Text) != "" {
			res.Summary = strings.TrimSpace(resp.Text)
		}
	}
	return res, nil
}

func (a *EvidenceAgent) Handler() AgentHandler {
	return func(ctx context.Context, task *Task, input map[string]any) ([]AgentEvent, error) {
		entries, _ := input["entries"].([]SurfaceEntry)
		findings, _ := input["findings"].([]Finding)
		res, err := a.Assess(ctx, task, entries, findings)
		if err != nil {
			return nil, err
		}
		events := []AgentEvent{{Type: "note", Payload: map[string]any{
			"summary": res.Summary, "items": len(res.Items), "degraded": res.Degraded}}}
		for _, it := range res.Items {
			if it.EvidenceRef == "" {
				continue
			}
			events = append(events, AgentEvent{Type: "evidence-" + it.EvidenceRef,
				EvidenceRef: it.EvidenceRef, Payload: map[string]any{"item": it}})
		}
		return events, nil
	}
}

// --- Review Agent ---

type ReviewIssue struct {
	Severity    string `json:"severity"`
	Detail      string `json:"detail"`
	EvidenceRef string `json:"evidence_ref,omitempty"`
	Fix         string `json:"fix,omitempty"`
}

type ReviewResult struct {
	Verdict  string        `json:"verdict"` // pass | revise | reject
	Issues   []ReviewIssue `json:"issues,omitempty"`
	Summary  string        `json:"summary"`
	Degraded bool          `json:"degraded"`
}

type ReviewAgent struct {
	LLM     Client
	Model   string
	Prompts *PromptManager
	Logger  *Logger
	Tools   *ToolRegistry
}

// Review 复核参谋建议：证据锚定/范围/风险审批/依赖/工具真实性。
func (a *ReviewAgent) Review(ctx context.Context, task *Task, recs []Recommendation) (*ReviewResult, error) {
	if task == nil || task.Scope.Empty() {
		return nil, fmt.Errorf("%w: 空 Scope", ErrOutOfScope)
	}
	res := &ReviewResult{Verdict: "pass"}
	toolRisk := map[string]RiskLevel{}
	if a.Tools != nil {
		for _, t := range a.Tools.List() {
			toolRisk[t.Name] = t.Risk
		}
	}
	planIDs := map[string]bool{}
	for _, r := range recs {
		if r.Plan != nil {
			planIDs[r.Plan.TaskID] = true
		}
	}
	for _, r := range recs {
		if len(r.EvidenceRefs) == 0 {
			res.Issues = append(res.Issues, ReviewIssue{Severity: "high",
				Detail: "建议无证据锚定: " + r.Title, Fix: "补充输入证据引用或删除"})
		}
		eff := parseRiskLevel(r.RiskLevel)
		if r.Plan != nil {
			if pr := parseRiskLevel(r.Plan.RiskLevel); pr > eff {
				eff = pr
			}
			if r.Plan.Target != "" && !task.Scope.Allows(r.Plan.Target) {
				res.Issues = append(res.Issues, ReviewIssue{Severity: "high",
					Detail: "计划目标超出授权范围: " + r.Plan.Target, Fix: "删除或改到范围内目标"})
			}
			if r.Plan.Tool != "" && a.Tools != nil {
				risk, ok := toolRisk[r.Plan.Tool]
				if !ok {
					res.Issues = append(res.Issues, ReviewIssue{Severity: "medium",
						Detail: "计划工具未注册: " + r.Plan.Tool, Fix: "换已注册工具或先注册"})
				} else if risk > eff {
					eff = risk
				}
			}
			for _, dep := range r.Plan.Dependencies {
				if dep == r.Plan.TaskID {
					res.Issues = append(res.Issues, ReviewIssue{Severity: "medium",
						Detail: "计划依赖自引用: " + dep, Fix: "移除自引用依赖"})
				} else if !planIDs[dep] {
					res.Issues = append(res.Issues, ReviewIssue{Severity: "low",
						Detail: "依赖不在本批计划中（可能为证据引用）: " + dep})
				}
			}
		}
		if eff >= RiskHigh && !r.RequiresApproval {
			res.Issues = append(res.Issues, ReviewIssue{Severity: "high",
				Detail: fmt.Sprintf("建议 %q 风险 %s 但未标记审批", r.Title, eff),
				Fix:    "requires_approval=true 且计划 WAITING_APPROVAL"})
		}
		if eff >= RiskHigh && r.Plan != nil && r.Plan.Status != PlanWaitingApproval {
			res.Issues = append(res.Issues, ReviewIssue{Severity: "high",
				Detail: fmt.Sprintf("计划 %q 风险 %s 但状态 %s 非待审批", r.Title, eff, r.Plan.Status),
				Fix:    "状态改为 WAITING_APPROVAL"})
		}
	}
	if cyclic := cyclicPlans(recs); len(cyclic) > 0 {
		res.Issues = append(res.Issues, ReviewIssue{Severity: "high",
			Detail: "计划依赖成环", Fix: "打破环依赖后重新规划"})
	}
	for _, is := range res.Issues {
		if is.Severity == "high" {
			res.Verdict = "reject"
		} else if res.Verdict == "pass" {
			res.Verdict = "revise"
		}
	}
	res.Summary = fmt.Sprintf("复核 %d 条建议，问题 %d 个，结论 %s", len(recs), len(res.Issues), res.Verdict)
	if a.LLM != nil {
		input, _ := json.Marshal(map[string]any{"recommendations": recs, "issues": res.Issues})
		system := renderPrompt(a.Prompts, "review", PromptData{
			Title: task.Title, Scope: scopeSummary(task.Scope), Input: string(input),
		}, "你是复核 Agent，输出 JSON verdict 与 issues，禁止编造。")
		resp, err := a.LLM.Complete(ctx, Request{
			Capability: "json", Model: a.Model, Purpose: string(AgentReview), TaskID: task.ID,
			Messages: []Message{{Role: RoleSystem, Content: system},
				{Role: RoleUser, Content: string(input)}},
		})
		if err != nil {
			res.Degraded = true
		} else if strings.TrimSpace(resp.Text) != "" {
			// LLM 摘要只作补充，规则结论 verdict 不被模型改写。
			res.Summary = res.Summary + "；模型复核意见：" + strings.TrimSpace(resp.Text)
		}
	}
	return res, nil
}

func (a *ReviewAgent) Handler() AgentHandler {
	return func(ctx context.Context, task *Task, input map[string]any) ([]AgentEvent, error) {
		recs, _ := input["advice"].([]Recommendation)
		res, err := a.Review(ctx, task, recs)
		if err != nil {
			return nil, err
		}
		return []AgentEvent{{Type: "note", Payload: map[string]any{
			"verdict": res.Verdict, "issues": res.Issues, "summary": res.Summary,
			"degraded": res.Degraded}}}, nil
	}
}

// --- Report Agent ---

type ReportSection struct {
	Heading      string   `json:"heading"`
	Body         string   `json:"body"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
}

type ReportResult struct {
	Title       string          `json:"title"`
	Summary     string          `json:"summary"`
	Sections    []ReportSection `json:"sections"`
	Remediation []string        `json:"remediation,omitempty"`
	Limitations []string        `json:"limitations,omitempty"`
	Degraded    bool            `json:"degraded"`
	Markdown    string          `json:"markdown"`
}

type ReportAgent struct {
	LLM     Client
	Model   string
	Prompts *PromptManager
	Logger  *Logger
}

// Generate 基于共享上下文生成结构化报告 + Markdown。
func (a *ReportAgent) Generate(ctx context.Context, task *Task, shared *SharedContext) (*ReportResult, error) {
	if task == nil || task.Scope.Empty() {
		return nil, fmt.Errorf("%w: 空 Scope", ErrOutOfScope)
	}
	if shared == nil {
		shared = &SharedContext{TaskID: task.ID}
	}
	res := &ReportResult{Title: "授权安全评估报告：" + task.Title}
	sevCount := map[string]int{}
	for _, e := range shared.Entries {
		sevCount[e.Severity]++
	}
	res.Summary = fmt.Sprintf("攻击面条目 %d（critical %d/high %d/medium %d），参谋建议 %d，续跳任务 %d，findings %d。",
		len(shared.Entries), sevCount["critical"], sevCount["high"], sevCount["medium"],
		len(shared.Advice), len(shared.Followups), len(shared.Findings))
	res.Sections = append(res.Sections, ReportSection{
		Heading: "授权范围",
		Body:    "主体：" + task.Scope.Subject + "；范围：" + scopeSummary(task.Scope) + "；授权记录：" + task.Scope.Record,
	})
	entries := append([]SurfaceEntry(nil), shared.Entries...)
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].Priority < entries[j].Priority })
	var lines []string
	var refs []string
	for _, e := range entries {
		lines = append(lines, fmt.Sprintf("- [%s/%s] %s（%s）", e.Severity, e.Confidence, e.Title, e.Rationale))
		refs = append(refs, e.EvidenceRef)
	}
	if len(lines) == 0 {
		lines = append(lines, "- 无攻击面条目（信息不足，不做漏洞判定）")
	}
	res.Sections = append(res.Sections, ReportSection{
		Heading: "资产与攻击面", Body: strings.Join(lines, "\n"), EvidenceRefs: refs})
	if len(shared.Paths) > 0 {
		var pl []string
		var prefs []string
		for _, p := range shared.Paths {
			pl = append(pl, fmt.Sprintf("- 路径 %s -> %s（%s，可行性 %s，状态 %s）",
				strings.Join(p.Steps, " > "), p.Target, p.Kind, p.Feasibility, p.Status))
			prefs = append(prefs, p.Evidence...)
		}
		res.Sections = append(res.Sections, ReportSection{
			Heading: "内网攻击路径（推演/确认/验证已分级）",
			Body:    strings.Join(pl, "\n"), EvidenceRefs: prefs})
	}
	for _, c := range shared.CredFindings {
		res.Remediation = append(res.Remediation, c.Remediation)
	}
	res.Limitations = append(res.Limitations,
		"未覆盖授权范围外目标；疑似/信息不足条目未经受控验证，不得视为已确认漏洞。")
	if a.LLM != nil {
		input, _ := json.Marshal(map[string]any{
			"summary": res.Summary, "sections": res.Sections})
		system := renderPrompt(a.Prompts, "report", PromptData{
			Title: task.Title, Scope: scopeSummary(task.Scope), Input: string(input),
		}, "你是报告 Agent，基于证据生成报告 JSON，推测单独标记。")
		resp, err := a.LLM.Complete(ctx, Request{
			Capability: "json", Model: a.Model, Purpose: string(AgentReport), TaskID: task.ID,
			Messages: []Message{{Role: RoleSystem, Content: system},
				{Role: RoleUser, Content: string(input)}},
		})
		if err != nil {
			res.Degraded = true
		} else if strings.TrimSpace(resp.Text) != "" {
			res.Sections = append(res.Sections, ReportSection{
				Heading: "模型综合意见（推测，需人工复核）", Body: strings.TrimSpace(resp.Text)})
		}
	}
	res.Markdown = renderReportMarkdown(res)
	return res, nil
}

func renderReportMarkdown(r *ReportResult) string {
	var b strings.Builder
	b.WriteString("# " + r.Title + "\n\n" + r.Summary + "\n")
	for _, s := range r.Sections {
		b.WriteString("\n## " + s.Heading + "\n\n" + s.Body + "\n")
	}
	if len(r.Remediation) > 0 {
		b.WriteString("\n## 修复建议\n\n")
		for _, m := range r.Remediation {
			b.WriteString("- " + m + "\n")
		}
	}
	if len(r.Limitations) > 0 {
		b.WriteString("\n## 限制\n\n")
		for _, m := range r.Limitations {
			b.WriteString("- " + m + "\n")
		}
	}
	return b.String()
}

func (a *ReportAgent) Handler() AgentHandler {
	return func(ctx context.Context, task *Task, input map[string]any) ([]AgentEvent, error) {
		shared, _ := input["shared"].(*SharedContext)
		res, err := a.Generate(ctx, task, shared)
		if err != nil {
			return nil, err
		}
		return []AgentEvent{{Type: "note", Payload: map[string]any{
			"report": res, "degraded": res.Degraded}}}, nil
	}
}
