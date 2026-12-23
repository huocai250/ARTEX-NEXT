package next

import (
	"errors"
	"fmt"
	"sync"
	"time"
)

// TaskState 是任务状态机。
type TaskState string

const (
	TaskPending   TaskState = "pending"
	TaskRunning   TaskState = "running"
	TaskPaused    TaskState = "paused"
	TaskDone      TaskState = "done"
	TaskFailed    TaskState = "failed"
	TaskCancelled TaskState = "cancelled"
)

var validTransitions = map[TaskState][]TaskState{
	TaskPending: {TaskRunning, TaskCancelled},
	TaskRunning: {TaskPaused, TaskDone, TaskFailed, TaskCancelled},
	TaskPaused:  {TaskRunning, TaskCancelled},
}

// Quota 是任务级配额（持久化由上层经 Store 接口落库，解决 Pro 配额不落库问题）。
type Quota struct {
	MaxRounds int     `json:"max_rounds,omitempty"`
	MaxTokens int     `json:"max_tokens,omitempty"`
	MaxCost   float64 `json:"max_cost,omitempty"`
}

// Task 是一条受管任务。
type Task struct {
	ID        string
	Title     string
	Scope     Scope
	State     TaskState
	Quota     Quota
	Rounds    int
	Tokens    int
	Cost      float64
	CreatedAt time.Time
	UpdatedAt time.Time
}

// CheckQuota 在新一轮开始前校验配额。
func (t *Task) CheckQuota() error {
	if t.Quota.MaxRounds > 0 && t.Rounds >= t.Quota.MaxRounds {
		return fmt.Errorf("next: 任务 %s 轮次配额耗尽 %d/%d", t.ID, t.Rounds, t.Quota.MaxRounds)
	}
	if t.Quota.MaxTokens > 0 && t.Tokens >= t.Quota.MaxTokens {
		return fmt.Errorf("next: 任务 %s token 配额耗尽 %d/%d", t.ID, t.Tokens, t.Quota.MaxTokens)
	}
	if t.Quota.MaxCost > 0 && t.Cost >= t.Quota.MaxCost {
		return fmt.Errorf("next: 任务 %s 成本配额耗尽 %.4f/%.4f", t.ID, t.Cost, t.Quota.MaxCost)
	}
	return nil
}

// TaskStore 是任务持久化接口（生产实现走版本化迁移后的 next_tasks 表）。
type TaskStore interface {
	Save(t *Task) error
	Load(id string) (*Task, error)
}

// TaskManager 管理任务生命周期，线程安全。
type TaskManager struct {
	mu    sync.Mutex
	tasks map[string]*Task
	store TaskStore // 可空（纯内存）
	seq   int
}

func NewTaskManager(store TaskStore) *TaskManager {
	return &TaskManager{tasks: map[string]*Task{}, store: store}
}

func (m *TaskManager) Create(title string, scope Scope, quota Quota) (*Task, error) {
	if scope.Empty() {
		return nil, errors.New("next: 任务必须声明授权范围 Scope")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.seq++
	t := &Task{
		ID: fmt.Sprintf("task-%d", m.seq), Title: title, Scope: scope,
		State: TaskPending, Quota: quota, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}
	m.tasks[t.ID] = t
	if m.store != nil {
		if err := m.store.Save(t); err != nil {
			return nil, err
		}
	}
	cp := *t
	return &cp, nil
}

func (m *TaskManager) Get(id string) (*Task, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[id]
	if !ok {
		return nil, fmt.Errorf("next: 任务 %s 不存在", id)
	}
	cp := *t
	return &cp, nil
}

// Transition 做状态迁移校验并持久化。
func (m *TaskManager) Transition(id string, to TaskState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[id]
	if !ok {
		return fmt.Errorf("next: 任务 %s 不存在", id)
	}
	allowed := false
	for _, s := range validTransitions[t.State] {
		if s == to {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("next: 任务 %s 状态 %s -> %s 不允许", id, t.State, to)
	}
	t.State = to
	t.UpdatedAt = time.Now()
	if m.store != nil {
		return m.store.Save(t)
	}
	return nil
}

// Charge 记一轮消耗并校验配额（先记后查，超限返回错误供上层停机）。
func (m *TaskManager) Charge(id string, tokens int, cost float64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tasks[id]
	if !ok {
		return fmt.Errorf("next: 任务 %s 不存在", id)
	}
	t.Rounds++
	t.Tokens += tokens
	t.Cost += cost
	t.UpdatedAt = time.Now()
	if m.store != nil {
		if err := m.store.Save(t); err != nil {
			return err
		}
	}
	return t.CheckQuota()
}
