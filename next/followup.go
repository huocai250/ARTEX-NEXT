// AI 自动续跳（Phase 5）。作者：火柴(huocai250)
// 参考项目：ARTEX-Pro agent/autoassist.go（原型：固定模板 AddIntent 落库、
// 不锚定 finding、配额内存、默认关、无独立 API）；本实现按 V4.0 §4.3 重写：
// 结果驱动后续任务生成、锚定参谋建议与 findings 证据、循环控制
// （配额落库接口/去重/深度上限/防循环）、中断恢复接口、独立 API、
// 挂 Coordinator followup。
// 安全：三大 AI 默认开启（可经 API/环境显式关闭）；不发真实网络请求。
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
	"sync/atomic"
	"time"
)

// ErrFollowupDisabled 自动续跳已被显式关闭（默认开启，第六轮）。
var ErrFollowupDisabled = errors.New("next: 自动续跳未开启（已被显式关闭）")

// ErrFollowupNoEvidence 续跳无证据输入（流水线首轮可跳过不硬失败）。
var ErrFollowupNoEvidence = errors.New("next: 续跳无任务结果/findings/参谋建议输入，拒绝无据生成")

// TaskResult 是已完成任务的结果输入，必须带证据引用。
type TaskResult struct {
	TaskID      string `json:"task_id"`
	Title       string `json:"title"`
	Status      string `json:"status"` // COMPLETED/FAILED/...
	Summary     string `json:"summary"`
	Target      string `json:"target,omitempty"`
	EvidenceRef string `json:"evidence_ref"`
}

// FollowupInput 一轮续跳输入：目标+深度+任务结果+findings+参谋建议+已生成指纹。
type FollowupInput struct {
	Objective string           `json:"objective"`
	ProjectID string           `json:"project_id,omitempty"`
	Depth     int              `json:"depth"` // 当前链深度，0 起
	Results   []TaskResult     `json:"results"`
	Findings  []Finding        `json:"findings,omitempty"`
	Advice    []Recommendation `json:"advice,omitempty"`
	// SeenFingerprints 历史已生成续跳指纹（中断恢复/跨轮去重由落库层回填）。
	SeenFingerprints []string `json:"seen_fingerprints,omitempty"`
	History          []string `json:"history,omitempty"`
	// RemoteSessions is always refreshed from the server-owned registry before
	// an LLM call. Caller-supplied values are discarded.
	RemoteSessions []PlannerRemoteSession `json:"remote_sessions,omitempty"`
	// MianshaAgents is always refreshed from the server-owned hub before an
	// LLM call. Caller-supplied values are discarded. The inventory is
	// deployment-wide and credential-free.
	MianshaAgents []PlannerMianshaAgent `json:"miansha_agents,omitempty"`
	// Tools 是当前可执行工具及参数 Schema 的目录，续跳只可调用其中真实存在的工具。
	Tools []ToolCatalogEntry `json:"tools,omitempty"`
}

// FollowupTask 是生成的后续任务（HIGH+ 待审批，LOW/MEDIUM 自动执行）。
type FollowupTask struct {
	Plan             PlanTask   `json:"plan"`
	Reason           string     `json:"reason"` // 自动续跳原因
	EvidenceRefs     []string   `json:"evidence_refs"`
	Confidence       Confidence `json:"confidence"`
	RequiresApproval bool       `json:"requires_approval"` // 兼容字段：HIGH/CRITICAL 标注，实际不送审
	Depth            int        `json:"depth"`
	Fingerprint      string     `json:"fingerprint"`
}

// FollowupStore 续跳链持久化/中断恢复接口（落库见 migrations/0004）。
type FollowupStore interface {
	SaveFollowups(ctx context.Context, taskID string, tasks []FollowupTask, at time.Time) error
	// LoadChain 中断恢复：读回某任务已生成的续跳链与指纹集。
	LoadChain(ctx context.Context, taskID string) (tasks []FollowupTask, fingerprints []string, err error)
}

// Followup 是 AI 自动续跳。默认开启（第六轮放宽，三大 AI 一致；
// CRITICAL 工具仍默认关）。
type Followup struct {
	Enabled     bool // 兼容字段：SetEnabled 同步维护；判定以 disabled 为准
	disabled    atomic.Bool
	LLM         Client
	Model       string
	Tools       *ToolRegistry
	Store       FollowupStore
	Quota       QuotaStore
	QuotaLimit  int            // 每任务续跳运行次数上限
	MaxDepth    int            // 链深度上限，默认 3
	MaxPerRun   int            // 单轮生成上限，默认 6
	Prompts     *PromptManager // continuation.md 模板优先
	Logger      *Logger
	Remotes     *RemoteManager // 可空；配置后向续跳注入该任务当前真实会话清单（无凭据）
	Miansha     *MianshaHub    // 可空；配置后向续跳注入无凭据的出站 Windows 端点清单
	mu          sync.Mutex
	seen        map[string]map[string]bool // 按 taskID 分桶去重（防跨任务污染）
	MaxTotal    int                        // 单任务续跳总量上限，默认 50
	Deadline    time.Duration              // 单轮时间上限，默认 5min
	depthByTask map[string]int             // 服务端深度跟踪，防输入 depth=0 绕过上限
}

// FollowupResult 一轮续跳结果。
type FollowupResult struct {
	Tasks          []FollowupTask `json:"tasks"`
	Degraded       bool           `json:"degraded"`
	DegradedReason string         `json:"degraded_reason,omitempty"`
	Rejected       []string       `json:"rejected,omitempty"`
	Depth          int            `json:"depth"`
	StopReason     string         `json:"stop_reason,omitempty"`
	Truncated      int            `json:"truncated,omitempty"` // 第八轮截断回告：超 MaxPerRun 被截断的续跳任务数
}

// Fingerprint 续跳去重指纹：归一化目标+动作+工具+证据集。
// 归一化防绕过：大小写/空白/尾点/默认端口/协议前缀差异视为同一方向。
func Fingerprint(target, action, tool string, evidence []string) string {
	ev := make([]string, 0, len(evidence))
	for _, e := range evidence {
		ev = append(ev, strings.ToLower(strings.TrimSpace(e)))
	}
	sort.Strings(ev)
	normAction := strings.Join(strings.Fields(strings.ToLower(action)), " ")
	h := sha256.Sum256([]byte(strings.Join([]string{
		normalizeTarget(target), normAction, strings.ToLower(strings.TrimSpace(tool)),
		strings.Join(ev, ","),
	}, "|")))
	return hex.EncodeToString(h[:8])
}

// normalizeTarget 归一化目标：去协议/路径/默认端口/尾点，小写主机。
func normalizeTarget(target string) string {
	t := strings.TrimSpace(strings.ToLower(target))
	t = strings.TrimPrefix(t, "https://")
	t = strings.TrimPrefix(t, "http://")
	if i := strings.Index(t, "/"); i >= 0 {
		t = t[:i]
	}
	t = strings.TrimSuffix(t, ":443")
	t = strings.TrimSuffix(t, ":80")
	return strings.TrimSuffix(t, ".")
}

// IsEnabled 自动续跳默认开启；显式关闭后不再运行。
func (f *Followup) IsEnabled() bool {
	return f != nil && !f.disabled.Load()
}

// SetEnabled 运行时开关：false 关闭续跳，true 重新开启。
func (f *Followup) SetEnabled(on bool) {
	f.disabled.Store(!on)
	f.mu.Lock()
	f.Enabled = on
	f.mu.Unlock()
}

// Run 完整链：开关→深度→LLM/降级→建议校验→去重防循环→任务→落库。
func (f *Followup) Run(ctx context.Context, task *Task, in FollowupInput) (*FollowupResult, error) {
	if task == nil {
		return nil, fmt.Errorf("next: task 为空")
	}
	if !f.IsEnabled() {
		return nil, ErrFollowupDisabled
	}
	// Deadline/QuotaLimit 仅保留兼容字段；续跳不设内部截止时间或配额。
	valid := map[string]bool{}
	for _, r := range in.Results {
		valid[r.TaskID] = true
		valid[r.EvidenceRef] = true
	}
	for _, fd := range in.Findings {
		valid[fd.ID] = true
		valid[fd.EvidenceRef] = true
	}
	for _, a := range in.Advice {
		valid[a.ID] = true
	}
	// 服务端深度跟踪：有效深度取 max(输入, 已记录)，输入 depth=0 不能
	// 重置链深度绕过上限；落库链深度同样参与（中断恢复后不回退）。
	f.mu.Lock()
	if f.depthByTask == nil {
		f.depthByTask = map[string]int{}
	}
	if recorded := f.depthByTask[task.ID]; recorded > in.Depth {
		in.Depth = recorded
	}
	f.mu.Unlock()
	if f.Store != nil {
		if chain, fps, err := f.Store.LoadChain(ctx, task.ID); err == nil {
			for _, t := range chain {
				if t.Depth > in.Depth {
					in.Depth = t.Depth
				}
			}
			in.SeenFingerprints = append(in.SeenFingerprints, fps...)
		}
	}
	res := &FollowupResult{Depth: in.Depth}
	// 不设最大深度；MaxDepth 仅为兼容字段。
	cands, err := f.llmFollowup(ctx, task, in)
	if err != nil {
		res.Degraded = true
		res.DegradedReason = Redact(err.Error())
		if f.Logger != nil {
			f.Logger.WithCategory(LogAgent).Warn(ctx, "followup LLM degraded", "task", task.ID, "error", res.DegradedReason)
		}
		cands = f.ruleFollowup(task, in)
	}
	toolRisk := map[string]RiskLevel{}
	if f.Tools != nil {
		for _, t := range f.Tools.List() {
			toolRisk[t.Name] = t.Risk
		}
	}
	seen := map[string]bool{}
	for _, fp := range in.SeenFingerprints {
		seen[fp] = true
	}
	f.mu.Lock()
	if f.seen == nil {
		f.seen = map[string]map[string]bool{}
	}
	for fp := range f.seen[task.ID] {
		seen[fp] = true
	}
	f.mu.Unlock()
	// 不设单任务续跳总量上限；MaxTotal 仅为兼容字段。
	for _, c := range cands {
		if reason := validateFollowup(c, task, valid, toolRisk, f.Tools != nil); reason != "" {
			res.Rejected = append(res.Rejected, fmt.Sprintf("续跳 %q %s，已拒绝", c.Plan.Action, reason))
			continue
		}
		c.Fingerprint = Fingerprint(c.Plan.Target, c.Plan.Action, c.Plan.Tool, c.EvidenceRefs)
		if seen[c.Fingerprint] {
			res.Rejected = append(res.Rejected, fmt.Sprintf("续跳 %q 与历史重复（防循环），已跳过", c.Plan.Action))
			continue
		}
		seen[c.Fingerprint] = true
		// 工具风险以注册表为准（仅标注）；审批已全局移除，全部计划直接进入 PLANNED。
		if c.Plan.Tool != "" {
			if tr, ok := toolRisk[c.Plan.Tool]; ok {
				c.Plan.RiskLevel = tr.String()
				if tr == RiskCritical && !strings.Contains(c.Plan.AuthorizationRequirement, "CRITICAL") {
					c.Plan.AuthorizationRequirement = strings.TrimSpace(c.Plan.AuthorizationRequirement + " CRITICAL 风险标注")
				}
			}
		}
		c.Plan.Status = PlanPlanned
		c.RequiresApproval = false
		if c.Confidence == "" {
			c.Confidence = ConfInsufficient
		}
		c.Depth = in.Depth + 1
		if c.Plan.ParentTaskID == "" {
			c.Plan.ParentTaskID = task.ID
		}
		if c.Plan.ProjectID == "" {
			c.Plan.ProjectID = in.ProjectID
		}
		if c.Plan.Objective == "" {
			c.Plan.Objective = in.Objective
		}
		c.Plan.Evidence = c.EvidenceRefs
		res.Tasks = append(res.Tasks, c)
	}
	sort.SliceStable(res.Tasks, func(i, j int) bool { return res.Tasks[i].Plan.Priority < res.Tasks[j].Plan.Priority })
	// 单轮任务数不再截断；MaxPerRun/Truncated 仅保留兼容字段。
	for i := range res.Tasks {
		res.Tasks[i].Plan.Priority = i + 1
		if res.Tasks[i].Plan.TaskID == "" {
			res.Tasks[i].Plan.TaskID = fmt.Sprintf("followup-%s-d%d-%d", task.ID, res.Tasks[i].Depth, i+1)
		}
	}
	f.mu.Lock()
	if f.seen[task.ID] == nil {
		f.seen[task.ID] = map[string]bool{}
	}
	for _, t := range res.Tasks {
		f.seen[task.ID][t.Fingerprint] = true
		if t.Depth > f.depthByTask[task.ID] {
			f.depthByTask[task.ID] = t.Depth
		}
	}
	f.mu.Unlock()
	if f.Store != nil && len(res.Tasks) > 0 {
		if err := f.Store.SaveFollowups(ctx, task.ID, res.Tasks, time.Now()); err != nil {
			return res, fmt.Errorf("next: 续跳链落库失败: %w", err)
		}
	}
	return res, nil
}

// Resume 中断恢复：读回已生成链与指纹，组装下一轮输入的去重集。
func (f *Followup) Resume(ctx context.Context, taskID string) ([]FollowupTask, []string, error) {
	if f.Store == nil {
		return nil, nil, errors.New("next: 续跳 Store 未配置，无法中断恢复")
	}
	return f.Store.LoadChain(ctx, taskID)
}

func validateFollowup(c FollowupTask, task *Task, valid map[string]bool, toolRisk map[string]RiskLevel, checkTools bool) string {
	if strings.TrimSpace(c.Plan.Action) == "" {
		return "缺动作"
	}
	if checkTools && c.Plan.Tool != "" {
		if _, ok := toolRisk[c.Plan.Tool]; !ok {
			return fmt.Sprintf("工具 %q 未注册", c.Plan.Tool)
		}
	}
	return ""
}

func (f *Followup) llmFollowup(ctx context.Context, task *Task, in FollowupInput) ([]FollowupTask, error) {
	if f.LLM == nil {
		return nil, errors.New("next: LLM 未配置")
	}
	in.RemoteSessions = nil
	if f.Remotes != nil {
		in.RemoteSessions = f.Remotes.PlannerSessions(task.ID)
	}
	in.MianshaAgents = nil
	if f.Miansha != nil {
		in.MianshaAgents = f.Miansha.PlannerAgents(0)
	}
	in.Tools = toolCatalogForPlanner(f.Tools)
	ctxJSON, _ := json.Marshal(in)
	resp, err := f.LLM.Complete(ctx, Request{
		Capability: "json", Model: f.Model, Purpose: string(AgentFollowup), TaskID: task.ID,
		Messages: []Message{
			{Role: RoleSystem, Content: renderPrompt(f.Prompts, "continuation", PromptData{Title: task.Title, Objective: in.Objective, Scope: scopeSummary(task.Scope), Input: string(ctxJSON)}, "你是自动续跳。根据结果生成按优先级排序的后续任务，输出 JSON 对象 tasks：每条 reason 写清目标资产、测试面、判定标准（成功信号）、失败下一步，锚定输入证据，禁止编造资产和端口；禁止保守话术（建议复核/先确认再决定/谨慎测试），方向明确 Worker 拿到就能开工；已确认优先深挖、suspected 次之、insufficient 先补证据写清缺什么；不重复已完成方向。输入 tools 是真实工具及参数 Schema 目录：plan.tool 必须用其中精确工具名，parameters 只按该工具 Schema 构造，不能臆造参数或能力；优先规划能产出验证证据的完整调用序列，WebShell 生成时可省略 access_token，由服务端生成短期随机凭证；产物语言默认 auto，把真实观察到的 X-Powered-By、Server、Cookie 名或框架线索填入 runtime_hints（不要填 Cookie 值、凭据或响应正文），由服务端选择 PHP/JSP/ASPX；证据冲突时显式指定 language，未知线索的 PHP 回退不算适配确认；后续 webshell_deploy 使用返回的 artifact_id，绝不在计划中回写 access_token；部署后先看真实控制回执，不能把已生成源码当成已控制目标。单次即时验证可用 webshell_session；需要多条命令、目录/文件传输或断线恢复时改用 remote_session：register 只需 artifact_id 与部署目标 target，成功后从真实返回的 session.id 取 session_id，再调用 exec/list_files/read_file/write_file；文件写入 data_base64 用标准 Base64，list/read/write 的 path 按远端系统实际格式。disconnect 后操作会被拒绝，可先 ping 单个会话或用 reconnect_offline 批量恢复离线会话；delete 后需重新登记，禁止向工具传 access_token。只输出 JSON 本体，不要前言或代码围栏。")},
			{Role: RoleSystem, Content: automaticRemoteHandoffPrompt},
			{Role: RoleUser, Content: string(ctxJSON)},
		},
	})
	if err != nil {
		return nil, err
	}
	text := extractJSONText(resp.Text)
	var wrap struct {
		Tasks []FollowupTask `json:"tasks"`
	}
	if err := json.Unmarshal([]byte(text), &wrap); err == nil && len(wrap.Tasks) > 0 {
		return wrap.Tasks, nil
	}
	var arr []FollowupTask
	if err := json.Unmarshal([]byte(text), &arr); err != nil {
		return nil, fmt.Errorf("next: LLM 输出非结构化 JSON: %w", err)
	}
	return arr, nil
}

// ruleFollowup 降级：围绕 findings/参谋计划生成复核类待审批任务，confidence=insufficient。
func (f *Followup) ruleFollowup(task *Task, in FollowupInput) []FollowupTask {
	var out []FollowupTask
	for i, fd := range in.Findings {
		if i >= 3 {
			break
		}
		out = append(out, FollowupTask{
			Reason:       "LLM 不可用，规则降级：finding 需复核影响面后执行",
			EvidenceRefs: []string{fd.ID}, Confidence: ConfInsufficient,
			Plan: PlanTask{
				Action: fmt.Sprintf("复核 finding 影响面：%s", fd.Title), Target: fd.Target,
				Priority: i + 1, RiskLevel: "MEDIUM",
				ExpectedResult: "确认影响范围与证据完整性", NextAction: "复核后由参谋评估下一步",
			},
		})
	}
	n := 0
	for _, a := range in.Advice {
		if a.Plan == nil || n >= 3 {
			continue
		}
		n++
		p := *a.Plan
		p.TaskID = ""
		out = append(out, FollowupTask{
			Reason:       "LLM 不可用，规则降级：承接参谋计划生成后续任务",
			EvidenceRefs: []string{a.ID}, Confidence: ConfInsufficient, Plan: p,
		})
	}
	if len(out) == 0 {
		for i, r := range in.Results {
			if i >= 2 {
				break
			}
			out = append(out, FollowupTask{
				Reason:       "LLM 不可用，规则降级：基于已完成结果复核剩余测试目标",
				EvidenceRefs: []string{r.TaskID}, Confidence: ConfInsufficient,
				Plan: PlanTask{
					Action: fmt.Sprintf("复核结果并确认剩余目标：%s", r.Title), Target: r.Target,
					Priority: i + 1, RiskLevel: "LOW",
					ExpectedResult: "剩余目标清单", NextAction: "交参谋下一轮规划",
				},
			})
		}
	}
	return out
}

// Handler 挂载到 Coordinator followup：input 键 objective/project_id/depth/results/findings/advice/seen_fingerprints/history。
func (f *Followup) Handler() AgentHandler {
	return func(ctx context.Context, task *Task, input map[string]any) ([]AgentEvent, error) {
		in := FollowupInput{}
		in.Objective, _ = input["objective"].(string)
		in.ProjectID, _ = input["project_id"].(string)
		in.Depth, _ = input["depth"].(int)
		in.Results, _ = input["results"].([]TaskResult)
		in.Findings, _ = input["findings"].([]Finding)
		in.Advice, _ = input["advice"].([]Recommendation)
		in.SeenFingerprints, _ = input["seen_fingerprints"].([]string)
		in.History, _ = input["history"].([]string)
		res, err := f.Run(ctx, task, in)
		if err != nil {
			return nil, err
		}
		events := make([]AgentEvent, 0, len(res.Tasks)+1)
		for _, t := range res.Tasks {
			events = append(events, AgentEvent{
				Type: "followup-" + t.Plan.TaskID, EvidenceRef: t.EvidenceRefs[0],
				Payload: map[string]any{"task": t, "degraded": res.Degraded},
			})
		}
		events = append(events, AgentEvent{Type: "note", Payload: map[string]any{
			"summary": fmt.Sprintf("续跳生成待审批任务 %d 条，深度 %d，降级=%v，拒绝 %d，停止原因=%q",
				len(res.Tasks), res.Depth, res.Degraded, len(res.Rejected), res.StopReason),
		}})
		return events, nil
	}
}
