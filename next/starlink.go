// StarLink 把任务内真实发生的攻击面、参谋、内网、续跳和工具调用投影成
// 一条可观察的执行链。节点只在 Coordinator 真正开始某个阶段或工具时创建，
// 边的方向表示真实的阶段移交或共享上下文反馈，不把计划/模型陈述当成成功。
package next

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

type StarLinkStatus string

const (
	StarLinkRunning   StarLinkStatus = "running"
	StarLinkCompleted StarLinkStatus = "completed"
	StarLinkFailed    StarLinkStatus = "failed"
	StarLinkCancelled StarLinkStatus = "cancelled"
)

type StarNodeStatus string

const (
	StarNodeRunning   StarNodeStatus = "running"
	StarNodeSucceeded StarNodeStatus = "succeeded"
	StarNodeFailed    StarNodeStatus = "failed"
	StarNodeCancelled StarNodeStatus = "cancelled"
)

var (
	ErrStarLinkTaskRequired   = errors.New("next: 星链启动需要任务")
	ErrStarLinkTaskNotFound   = errors.New("next: 星链任务不存在")
	ErrStarLinkTaskNotRun     = errors.New("next: 星链只能启动运行中的任务")
	ErrStarLinkAlreadyRunning = errors.New("next: 该任务已有星链在执行")
	ErrStarLinkNotFound       = errors.New("next: 星链记录不存在")
	ErrStarLinkNotRunning     = errors.New("next: 星链已经结束")
	ErrStarLinkObjectiveLong  = errors.New("next: 星链目标过长")
)

// StarNode 是一个真实阶段调用或工具调用。Kind 为 stage/tool；阶段节点使用
// Stage，工具节点使用 Tool 和 Target。Round 与最终 PipelineResult.Rounds 同口径。
type StarNode struct {
	ID              string         `json:"id"`
	Kind            string         `json:"kind"`
	Stage           string         `json:"stage,omitempty"`
	Tool            string         `json:"tool,omitempty"`
	Target          string         `json:"target,omitempty"`
	Title           string         `json:"title,omitempty"`
	Status          StarNodeStatus `json:"status"`
	Round           int            `json:"round"`
	StartedAt       time.Time      `json:"started_at"`
	FinishedAt      *time.Time     `json:"finished_at,omitempty"`
	DurationMs      int64          `json:"duration_ms,omitempty"`
	Events          int            `json:"events,omitempty"`
	Recommendations int            `json:"recommendations,omitempty"`
	FollowupTasks   int            `json:"followup_tasks,omitempty"`
	Findings        int            `json:"findings,omitempty"`
	Evidence        int            `json:"evidence,omitempty"`
	ExecutionStatus string         `json:"execution_status,omitempty"`
	ExitCode        int            `json:"exit_code,omitempty"`
	OutputBytes     int            `json:"output_bytes,omitempty"`
	Error           string         `json:"error,omitempty"`
}

// StarEdge 表示阶段交接、计划下发、工具产出反馈或下一轮继续推进。
type StarEdge struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Label string `json:"label"`
}

// StarChain 是单次星链运行的不可变快照（经 API 返回副本）。
type StarChain struct {
	ID               string         `json:"id"`
	TaskID           string         `json:"task_id"`
	TaskTitle        string         `json:"task_title,omitempty"`
	Objective        string         `json:"objective"`
	Status           StarLinkStatus `json:"status"`
	Mode             ExecutionMode  `json:"mode,omitempty"`
	Rounds           int            `json:"rounds"`
	Nodes            []StarNode     `json:"nodes"`
	Edges            []StarEdge     `json:"edges"`
	Executed         int            `json:"executed"`
	Succeeded        int            `json:"succeeded"`
	Failed           int            `json:"failed"`
	Deduped          int            `json:"deduped,omitempty"`
	Findings         int            `json:"findings"`
	Achieved         bool           `json:"achieved"`
	VerifiedEvidence []string       `json:"verified_evidence,omitempty"`
	StopReason       string         `json:"stop_reason,omitempty"`
	StopNote         string         `json:"stop_note,omitempty"`
	Error            string         `json:"error,omitempty"`
	CancelRequested  bool           `json:"cancel_requested,omitempty"`
	CreatedAt        time.Time      `json:"created_at"`
	UpdatedAt        time.Time      `json:"updated_at"`
	FinishedAt       *time.Time     `json:"finished_at,omitempty"`
}

type starRun struct {
	chain        StarChain
	cancel       context.CancelFunc
	runningStage map[AgentKind]string
	runningTools map[string]string
	frontier     map[int][]string
	lastStage    map[int]string
}

func (r *starRun) snapshot() StarChain {
	cp := r.chain
	cp.Nodes = append([]StarNode(nil), r.chain.Nodes...)
	cp.Edges = append([]StarEdge(nil), r.chain.Edges...)
	cp.VerifiedEvidence = append([]string(nil), r.chain.VerifiedEvidence...)
	if r.chain.FinishedAt != nil {
		t := *r.chain.FinishedAt
		cp.FinishedAt = &t
	}
	for i := range cp.Nodes {
		if r.chain.Nodes[i].FinishedAt != nil {
			t := *r.chain.Nodes[i].FinishedAt
			cp.Nodes[i].FinishedAt = &t
		}
	}
	return cp
}

const maxStarChains = 64
const maxStarObjectiveRunes = 4000

// StarLink 管理任务级运行并提供实时快照。历史为进程内副本；任务、工具审计和
// 共享上下文仍由各自已有的持久化层保存。
type StarLink struct {
	mu     sync.RWMutex
	coord  *Coordinator
	tasks  *TaskManager
	runs   map[string]*starRun
	order  []string
	byTask map[string]string
}

// NewStarLink 安装进度观察器。构造完成后不要再替换 Coordinator.progress。
func NewStarLink(coord *Coordinator, tasks *TaskManager) *StarLink {
	m := &StarLink{
		coord: coord, tasks: tasks, runs: map[string]*starRun{},
		byTask: map[string]string{},
	}
	if coord != nil {
		coord.progress = m
	}
	return m
}

// Start 为运行中的任务启动一次真实的闭环星链。方法立即返回 running 快照；
// 结果保存在 StarLink 的历史中，直到被更新的完整记录淘汰或进程退出。
func (m *StarLink) Start(taskID, objective string) (*StarChain, error) {
	if m == nil || m.coord == nil || m.tasks == nil {
		return nil, errors.New("next: 星链管理器未接线")
	}
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return nil, ErrStarLinkTaskRequired
	}
	task, err := m.tasks.Get(taskID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrStarLinkTaskNotFound, err)
	}
	if task.State != TaskRunning {
		return nil, fmt.Errorf("%w（当前 %s）", ErrStarLinkTaskNotRun, task.State)
	}
	objective = strings.TrimSpace(objective)
	if objective == "" {
		objective = strings.TrimSpace(task.Title)
	}
	if len([]rune(objective)) > maxStarObjectiveRunes {
		return nil, ErrStarLinkObjectiveLong
	}
	if objective == "" {
		objective = "围绕当前任务范围持续推进并验证可复现证据"
	}

	ctx, cancel := context.WithCancel(context.Background())
	now := time.Now()
	run := &starRun{
		chain: StarChain{
			ID: newID("star-"), TaskID: taskID,
			TaskTitle: task.Title, Objective: objective, Status: StarLinkRunning,
			Mode: m.coord.automationMode(), CreatedAt: now, UpdatedAt: now,
			Nodes: []StarNode{}, Edges: []StarEdge{},
		},
		cancel: cancel, runningStage: map[AgentKind]string{},
		runningTools: map[string]string{}, frontier: map[int][]string{},
		lastStage: map[int]string{},
	}

	m.mu.Lock()
	if _, ok := m.byTask[taskID]; ok {
		m.mu.Unlock()
		cancel()
		return nil, ErrStarLinkAlreadyRunning
	}
	// Cap completed history without ever evicting an active run.
	for len(m.order) >= maxStarChains {
		idx := -1
		for i, id := range m.order {
			if m.runs[id].chain.Status != StarLinkRunning {
				idx = i
				break
			}
		}
		if idx < 0 {
			break
		}
		delete(m.runs, m.order[idx])
		m.order = append(m.order[:idx], m.order[idx+1:]...)
	}
	m.runs[run.chain.ID] = run
	m.order = append(m.order, run.chain.ID)
	m.byTask[taskID] = run.chain.ID
	unregister := RegisterInflight(taskID, cancel)
	snap := run.snapshot()
	m.mu.Unlock()

	go m.execute(ctx, unregister, run)
	return &snap, nil
}

func (m *StarLink) execute(ctx context.Context, unregister func(), run *starRun) {
	defer unregister()
	var res *PipelineResult
	var err error
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				err = fmt.Errorf("星链执行器内部 panic: %v", rec)
			}
		}()
		res, err = m.coord.RunClosedLoop(ctx, run.chain.TaskID, run.chain.Objective, nil)
	}()
	m.complete(run, res, err)
}

func (m *StarLink) complete(run *starRun, res *PipelineResult, runErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	ch := &run.chain
	status := StarLinkCompleted
	switch {
	case res != nil && res.StopReason == AutomationCancelled:
		status = StarLinkCancelled
	case runErr != nil:
		var budgetErr *BudgetExceededError
		if errors.As(runErr, &budgetErr) || (res != nil && res.StopReason == AutomationBudgetExhausted) {
			status = StarLinkCompleted
		} else if errors.Is(runErr, context.Canceled) || errors.Is(runErr, context.DeadlineExceeded) {
			status = StarLinkCancelled
		} else {
			status = StarLinkFailed
		}
	case ch.CancelRequested:
		status = StarLinkCancelled
	}
	for i := range ch.Nodes {
		n := &ch.Nodes[i]
		if status == StarLinkCancelled && n.Status == StarNodeFailed {
			n.Status = StarNodeCancelled
		}
		if n.Status != StarNodeRunning {
			continue
		}
		n.Status = StarNodeFailed
		if status == StarLinkCancelled {
			n.Status = StarNodeCancelled
		}
		n.FinishedAt = &now
		if n.FinishedAt.After(n.StartedAt) {
			n.DurationMs = n.FinishedAt.Sub(n.StartedAt).Milliseconds()
		}
		if runErr != nil {
			n.Error = clipStarText(runErr.Error(), 1000)
		} else if ch.StopNote != "" {
			n.Error = clipStarText(ch.StopNote, 1000)
		}
	}
	ch.Status = status
	ch.FinishedAt = &now
	ch.UpdatedAt = now
	ch.CancelRequested = ch.CancelRequested || status == StarLinkCancelled
	if ch.Mode == "" {
		ch.Mode = m.coord.automationMode()
	}
	if res != nil {
		if res.Rounds > 0 {
			ch.Rounds = res.Rounds
		}
		ch.Executed = len(res.Executions)
		for _, ex := range res.Executions {
			if ex.ExecutionStatus == "ok" && ex.ExitCode == 0 && ex.Error == "" {
				ch.Succeeded++
			} else {
				ch.Failed++
			}
		}
		ch.Deduped = res.Deduped
		if res.Shared != nil {
			ch.Findings = len(res.Shared.Findings)
		}
		ch.Achieved = res.Achieved
		ch.VerifiedEvidence = append([]string(nil), res.VerifiedEvidence...)
		ch.StopReason = string(res.StopReason)
		ch.StopNote = res.StopNote
		if res.Mode != "" {
			ch.Mode = res.Mode
		}
	}
	if status == StarLinkFailed {
		if runErr != nil {
			ch.Error = clipStarText(runErr.Error(), 1000)
		} else {
			ch.Error = "星链未完成"
		}
	}
	if m.byTask[ch.TaskID] == ch.ID {
		delete(m.byTask, ch.TaskID)
	}
	run.cancel = nil
}

func clipStarText(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}

func (m *StarLink) recordStageStartLocked(run *starRun, kind AgentKind) {
	ch := &run.chain
	if kind == AgentAdvisor {
		ch.Rounds++
	}
	r := ch.Rounds
	if r < 1 {
		r = 1
	}
	now := time.Now()
	id := fmt.Sprintf("%s-r%d-%s-%d", ch.ID, r, kind, len(ch.Nodes)+1)
	node := StarNode{
		ID: id, Kind: "stage", Stage: string(kind), Title: starStageTitle(kind),
		Status: StarNodeRunning, Round: r, StartedAt: now,
	}
	ch.Nodes = append(ch.Nodes, node)
	run.runningStage[kind] = id
	add := func(from, label string) {
		if from == "" || from == id {
			return
		}
		for _, e := range ch.Edges {
			if e.From == from && e.To == id {
				return
			}
		}
		ch.Edges = append(ch.Edges, StarEdge{From: from, To: id, Label: label})
	}
	if kind == AgentAdvisor && r > 1 {
		for _, from := range run.frontier[r-1] {
			add(from, "工具反馈")
		}
		if from := run.lastStage[r-1]; from != "" {
			add(from, "继续推进")
		}
	} else {
		add(run.lastStage[r], "阶段移交")
		for _, from := range run.frontier[r] {
			add(from, "上下文反馈")
		}
	}
	ch.UpdatedAt = now
}

func (m *StarLink) StageStarted(taskID string, kind AgentKind) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if run := m.activeLocked(taskID); run != nil {
		m.recordStageStartLocked(run, kind)
	}
}

func (m *StarLink) StageFinished(taskID string, kind AgentKind, events []AgentEvent, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run := m.activeLocked(taskID)
	if run == nil {
		return
	}
	id := run.runningStage[kind]
	if id == "" {
		return
	}
	delete(run.runningStage, kind)
	now := time.Now()
	for i := range run.chain.Nodes {
		n := &run.chain.Nodes[i]
		if n.ID != id {
			continue
		}
		n.FinishedAt = &now
		if now.After(n.StartedAt) {
			n.DurationMs = now.Sub(n.StartedAt).Milliseconds()
		}
		if err != nil {
			n.Status = StarNodeFailed
			n.Error = clipStarText(err.Error(), 1000)
		} else {
			n.Status = StarNodeSucceeded
		}
		n.Events = len(events)
		for _, ev := range events {
			if _, ok := ev.Payload["recommendation"].(Recommendation); ok {
				n.Recommendations++
			}
			if _, ok := ev.Payload["task"].(FollowupTask); ok {
				n.FollowupTasks++
			}
			if strings.Contains(strings.ToLower(ev.Type), "finding") {
				n.Findings++
			}
		}
		run.lastStage[n.Round] = id
		break
	}
	run.chain.UpdatedAt = now
}

func (m *StarLink) ToolStarted(taskID string, kind AgentKind, plan PlanTask) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run := m.activeLocked(taskID)
	if run == nil {
		return
	}
	parent := run.runningStage[kind]
	if parent == "" {
		return
	}
	key := planExecutionKey(plan)
	if run.runningTools[key] != "" {
		return
	}
	r := run.chain.Rounds
	if r < 1 {
		r = 1
	}
	now := time.Now()
	id := fmt.Sprintf("%s-r%d-%s-%d", run.chain.ID, r, kind, len(run.chain.Nodes)+1)
	target := strings.TrimSpace(plan.Target)
	run.chain.Nodes = append(run.chain.Nodes, StarNode{
		ID: id, Kind: "tool", Stage: string(kind), Tool: plan.Tool,
		Target: target, Title: clipStarText(plan.Action, 200), Status: StarNodeRunning,
		Round: r, StartedAt: now,
	})
	run.runningTools[key] = id
	// Include started attempts in the feedback frontier. A failed tool is still
	// a real observation and may cause the next round to choose another plan.
	run.frontier[r] = append(run.frontier[r], id)
	run.chain.Edges = append(run.chain.Edges, StarEdge{From: parent, To: id, Label: "生成计划"})
	run.chain.UpdatedAt = now
}

func (m *StarLink) ToolFinished(taskID string, kind AgentKind, plan PlanTask, result ToolResult, execErr error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	run := m.activeLocked(taskID)
	if run == nil {
		return
	}
	key := planExecutionKey(plan)
	id := run.runningTools[key]
	if id == "" {
		return
	}
	delete(run.runningTools, key)
	now := time.Now()
	for i := range run.chain.Nodes {
		n := &run.chain.Nodes[i]
		if n.ID != id {
			continue
		}
		n.FinishedAt = &now
		if now.After(n.StartedAt) {
			n.DurationMs = now.Sub(n.StartedAt).Milliseconds()
		}
		n.ExecutionStatus = result.ExecutionStatus
		n.ExitCode = result.ExitCode
		n.OutputBytes = result.OutputBytes
		n.Findings = len(result.Findings)
		n.Evidence = len(result.Evidence)
		if execErr != nil || result.ExecutionStatus != "ok" || result.ExitCode != 0 || result.Error != "" {
			n.Status = StarNodeFailed
			if result.Error != "" {
				n.Error = clipStarText(result.Error, 1000)
			} else if execErr != nil {
				n.Error = clipStarText(execErr.Error(), 1000)
			} else {
				n.Error = fmt.Sprintf("execution_status=%s exit_code=%d", result.ExecutionStatus, result.ExitCode)
			}
		} else {
			n.Status = StarNodeSucceeded
		}
		break
	}
	run.chain.UpdatedAt = now
}

func (m *StarLink) activeLocked(taskID string) *starRun {
	id := m.byTask[taskID]
	if id == "" {
		return nil
	}
	return m.runs[id]
}

func starStageTitle(kind AgentKind) string {
	switch kind {
	case AgentAttackSurface:
		return "攻击面分析"
	case AgentAdvisor:
		return "参谋决策"
	case AgentIntranet:
		return "内网拓扑"
	case AgentFollowup:
		return "续跳规划"
	case AgentPlanner:
		return "策略规划"
	default:
		return string(kind)
	}
}

// Get 返回指定星链的副本。
func (m *StarLink) Get(id string) (*StarChain, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	run, ok := m.runs[id]
	if !ok {
		return nil, ErrStarLinkNotFound
	}
	snap := run.snapshot()
	return &snap, nil
}

// List 返回调用方指定任务（为空则全部）的星链副本，新的在前。
func (m *StarLink) List(taskID string) []StarChain {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]StarChain, 0, len(m.order))
	for i := len(m.order) - 1; i >= 0; i-- {
		run := m.runs[m.order[i]]
		if run == nil || (taskID != "" && run.chain.TaskID != taskID) {
			continue
		}
		out = append(out, run.snapshot())
	}
	return out
}

// Cancel 取消指定任务级星链。已完成记录返回 ErrStarLinkNotRunning。
func (m *StarLink) Cancel(id string) (*StarChain, error) {
	m.mu.Lock()
	run, ok := m.runs[id]
	if !ok {
		m.mu.Unlock()
		return nil, ErrStarLinkNotFound
	}
	if run.chain.Status != StarLinkRunning || run.cancel == nil {
		snap := run.snapshot()
		m.mu.Unlock()
		return &snap, ErrStarLinkNotRunning
	}
	run.chain.CancelRequested = true
	run.chain.UpdatedAt = time.Now()
	cancel := run.cancel
	snap := run.snapshot()
	m.mu.Unlock()
	cancel()
	return &snap, nil
}
