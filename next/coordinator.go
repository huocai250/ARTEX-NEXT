package next

import (
	"context"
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
	seen   map[string]bool
	// Sink 事件落库回调，可空。
	Sink func(AgentEvent) error
}

func NewCoordinator(tasks *TaskManager) *Coordinator {
	return &Coordinator{handlers: map[AgentKind]AgentHandler{}, tasks: tasks, seen: map[string]bool{}}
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
		fp := taskID + "|" + string(kind) + "|" + ev.Type + "|" + ev.EvidenceRef
		c.seenMu.Lock()
		dup := c.seen[fp]
		c.seen[fp] = true
		c.seenMu.Unlock()
		if dup && ev.Type != "note" {
			continue // 防循环：同证据同类型只处理一次
		}
		if c.Sink != nil {
			if err := c.Sink(ev); err != nil {
				return nil, err
			}
		}
		out = append(out, ev)
	}
	return out, nil
}
