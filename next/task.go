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

// Quota 保留为用量展示字段（不再作为执行限制）。
type Quota struct {
	MaxRounds int     `json:"max_rounds,omitempty"`
	MaxTokens int     `json:"max_tokens,omitempty"`
	MaxCost   float64 `json:"max_cost,omitempty"`
}

// Task 是一条受管任务。
type Task struct {
	ID        string `json:"id"`
	Title     string `json:"title"`
	ProjectID string `json:"project_id,omitempty"`
	// Objective and LegacyID survive process restarts so autonomous work can
	// be recovered and legacy task views can still be correlated.
	Objective string    `json:"objective,omitempty"`
	LegacyID  string    `json:"legacy_id,omitempty"`
	Scope     Scope     `json:"scope"`
	State     TaskState `json:"state"`
	Quota     Quota     `json:"quota"`
	Rounds    int       `json:"rounds"`
	Tokens    int       `json:"tokens"`
	Cost      float64   `json:"cost"`
	// Automation is the durable runner checkpoint. ExecutedKeys contains only
	// successful plan fingerprints, so a crash-recovery never suppresses an
	// action that failed before it completed.
	Automation   *TaskAutomationSnapshot `json:"automation,omitempty"`
	ExecutedKeys []string                `json:"executed_keys,omitempty"`
	CreatedAt    time.Time               `json:"created_at"`
	UpdatedAt    time.Time               `json:"updated_at"`
}

// CheckQuota 保留为兼容接口：不再按配额拒绝（恒返回 nil）。
func (t *Task) CheckQuota() error {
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
	// OnCancel is an optional startup-wired cleanup hook (for example, to
	// withdraw queued outbound endpoint commands owned by the cancelled task).
	// It runs after the cancelled state is persisted and inflight tools aborted.
	OnCancel func(taskID string)
}

// TaskLister is optionally implemented by durable stores. Keeping it separate
// from TaskStore preserves compatibility with existing small test stores.
type TaskLister interface {
	ListTasks() ([]Task, error)
}

func NewTaskManager(store TaskStore) *TaskManager {
	return &TaskManager{tasks: map[string]*Task{}, store: store}
}

// cloneTask detaches every mutable field before a task crosses the manager
// boundary. Callers may serialize a returned task while background loops
// append executed fingerprints or publish a new automation snapshot.
func cloneTask(t *Task) Task {
	if t == nil {
		return Task{}
	}
	cp := *t
	cp.Scope.Hosts = append([]string(nil), t.Scope.Hosts...)
	cp.Scope.Domains = append([]string(nil), t.Scope.Domains...)
	cp.Scope.CIDRs = append([]string(nil), t.Scope.CIDRs...)
	cp.Scope.ExcludedHosts = append([]string(nil), t.Scope.ExcludedHosts...)
	cp.Scope.ExcludedDomains = append([]string(nil), t.Scope.ExcludedDomains...)
	cp.Scope.ExcludedCIDRs = append([]string(nil), t.Scope.ExcludedCIDRs...)
	cp.Scope.AllowedTestTypes = append([]string(nil), t.Scope.AllowedTestTypes...)
	cp.Scope.ForbiddenTestTypes = append([]string(nil), t.Scope.ForbiddenTestTypes...)
	cp.ExecutedKeys = append([]string(nil), t.ExecutedKeys...)
	if t.Automation != nil {
		snap := *t.Automation
		cp.Automation = &snap
	}
	return cp
}

// Create 内部路径（旧任务统一映射/Worker 本地任务）建任务；
// 对外 API 建任务走 CreateBound 强制绑定项目授权（第三轮中2）。
func (m *TaskManager) Create(title string, scope Scope, quota Quota) (*Task, error) {
	return m.create(title, "", scope, quota)
}

// CreateBound 绑定项目建任务：ProjectID 随任务落库。
func (m *TaskManager) CreateBound(title, projectID string, scope Scope, quota Quota) (*Task, error) {
	return m.create(title, projectID, scope, quota)
}

func (m *TaskManager) create(title, projectID string, scope Scope, quota Quota) (*Task, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	// ID 带随机后缀：重启后 seq 从 0 开始也不会覆盖落库旧任务。
	var t *Task
	for attempt := 0; attempt < 10; attempt++ {
		m.seq++
		id := fmt.Sprintf("task-%d-%s", m.seq, newID("")[:8])
		if _, exists := m.tasks[id]; exists {
			continue
		}
		if m.store != nil {
			if _, err := m.store.Load(id); err == nil {
				continue // 落库已有同 ID，换一个，绝不覆盖
			}
		}
		t = &Task{
			ID: id, Title: title, ProjectID: projectID, Scope: scope,
			State: TaskPending, Quota: quota, CreatedAt: time.Now(), UpdatedAt: time.Now(),
		}
		break
	}
	if t == nil {
		return nil, errors.New("next: 任务 ID 生成冲突")
	}
	m.tasks[t.ID] = t
	if m.store != nil {
		if err := m.store.Save(t); err != nil {
			delete(m.tasks, t.ID)
			return nil, err
		}
	}
	cp := cloneTask(t)
	return &cp, nil
}

func (m *TaskManager) Get(id string) (*Task, error) {
	m.mu.Lock()
	t, ok := m.tasks[id]
	if ok {
		cp := cloneTask(t)
		m.mu.Unlock()
		return &cp, nil
	}
	m.mu.Unlock()
	// 重启恢复：内存未命中时从落库读回并缓存。
	if m.store != nil {
		if lt, err := m.store.Load(id); err == nil && lt != nil {
			m.mu.Lock()
			if existing, ok := m.tasks[id]; ok {
				cp := cloneTask(existing)
				m.mu.Unlock()
				return &cp, nil
			}
			m.tasks[id] = lt
			cp := cloneTask(lt)
			m.mu.Unlock()
			return &cp, nil
		}
	}
	return nil, fmt.Errorf("next: 任务 %s 不存在", id)
}

// ensureLoaded 内部：取任务指针（落库恢复），调用方须持锁外使用后自行同步。
func (m *TaskManager) ensureLoaded(id string) (*Task, error) {
	m.mu.Lock()
	t, ok := m.tasks[id]
	m.mu.Unlock()
	if ok {
		return t, nil
	}
	if m.store != nil {
		if lt, err := m.store.Load(id); err == nil && lt != nil {
			m.mu.Lock()
			if existing, ok := m.tasks[id]; ok {
				m.mu.Unlock()
				return existing, nil
			}
			m.tasks[id] = lt
			m.mu.Unlock()
			return lt, nil
		}
	}
	return nil, fmt.Errorf("next: 任务 %s 不存在", id)
}

// Transition 做状态迁移校验并持久化。
func (m *TaskManager) Transition(id string, to TaskState) error {
	t, err := m.ensureLoaded(id)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	allowed := false
	for _, s := range validTransitions[t.State] {
		if s == to {
			allowed = true
		}
	}
	if !allowed {
		return fmt.Errorf("next: 任务 %s 状态 %s -> %s 不允许", id, t.State, to)
	}
	previousState, previousUpdated := t.State, t.UpdatedAt
	t.State = to
	t.UpdatedAt = time.Now()
	if m.store != nil {
		if err := m.store.Save(t); err != nil {
			t.State, t.UpdatedAt = previousState, previousUpdated
			return err
		}
	}
	return nil
}

// Charge 记一轮消耗（仅记账，不按配额限制）。
func (m *TaskManager) Charge(id string, tokens int, cost float64) error {
	t, err := m.ensureLoaded(id)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	previousRounds, previousTokens, previousCost, previousUpdated := t.Rounds, t.Tokens, t.Cost, t.UpdatedAt
	t.Rounds++
	t.Tokens += tokens
	t.Cost += cost
	t.UpdatedAt = time.Now()
	if m.store != nil {
		if err := m.store.Save(t); err != nil {
			t.Rounds, t.Tokens, t.Cost, t.UpdatedAt = previousRounds, previousTokens, previousCost, previousUpdated
			return err
		}
	}
	return nil
}

// UpdateAutomation persists a runner checkpoint. A copy of the snapshot is
// stored so a caller mutating its value cannot race with persistence.
func (m *TaskManager) UpdateAutomation(id string, snap TaskAutomationSnapshot) error {
	t, err := m.ensureLoaded(id)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := snap
	previous, previousUpdated := t.Automation, t.UpdatedAt
	t.Automation = &cp
	t.UpdatedAt = time.Now()
	if m.store != nil {
		if err := m.store.Save(t); err != nil {
			t.Automation, t.UpdatedAt = previous, previousUpdated
			return err
		}
	}
	return nil
}

// SetObjective records the user's original objective, including when the
// request arrived through the legacy task bridge.
func (m *TaskManager) SetObjective(id, objective string) error {
	t, err := m.ensureLoaded(id)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.Objective == objective {
		return nil
	}
	previous, previousUpdated := t.Objective, t.UpdatedAt
	t.Objective = objective
	t.UpdatedAt = time.Now()
	if m.store != nil {
		if err := m.store.Save(t); err != nil {
			t.Objective, t.UpdatedAt = previous, previousUpdated
			return err
		}
	}
	return nil
}

// SetLegacyID persists the mapping to a worker task once, never stealing an
// identity already owned by another unified task.
func (m *TaskManager) SetLegacyID(id, legacyID string) error {
	t, err := m.ensureLoaded(id)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if t.LegacyID != "" && t.LegacyID != legacyID {
		return fmt.Errorf("next: 任务 %s 已绑定旧任务 %s", id, t.LegacyID)
	}
	if t.LegacyID == legacyID {
		return nil
	}
	previous, previousUpdated := t.LegacyID, t.UpdatedAt
	t.LegacyID = legacyID
	t.UpdatedAt = time.Now()
	if m.store != nil {
		if err := m.store.Save(t); err != nil {
			t.LegacyID, t.UpdatedAt = previous, previousUpdated
			return err
		}
	}
	return nil
}

// MarkExecuted durably records a successful action fingerprint. The bounded
// set is part of the task checkpoint and prevents re-running side effects
// after a process restart. A persistence failure is returned to the caller.
func (m *TaskManager) MarkExecuted(id, key string) error {
	if key == "" {
		return nil
	}
	t, err := m.ensureLoaded(id)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, existing := range t.ExecutedKeys {
		if existing == key {
			return nil
		}
	}
	const maxExecutedKeys = 4096
	var next []string
	if len(t.ExecutedKeys) >= maxExecutedKeys {
		next = append([]string(nil), t.ExecutedKeys[1:]...)
		next = append(next, key)
	} else {
		next = append(append([]string(nil), t.ExecutedKeys...), key)
	}
	previousKeys, previousUpdated := t.ExecutedKeys, t.UpdatedAt
	t.ExecutedKeys = next
	t.UpdatedAt = time.Now()
	if m.store != nil {
		if err := m.store.Save(t); err != nil {
			t.ExecutedKeys, t.UpdatedAt = previousKeys, previousUpdated
			return err
		}
	}
	return nil
}

// Recoverable lists durable tasks without requiring the caller to guess IDs.
// Stores that cannot enumerate return an empty slice rather than pretending a
// task was recovered.
func (m *TaskManager) Recoverable() []Task {
	m.mu.Lock()
	known := make([]Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		known = append(known, cloneTask(t))
	}
	m.mu.Unlock()
	lister, ok := m.store.(TaskLister)
	if !ok {
		return known
	}
	persisted, err := lister.ListTasks()
	if err != nil {
		return known
	}
	m.mu.Lock()
	for i := range persisted {
		t := persisted[i]
		if _, exists := m.tasks[t.ID]; !exists {
			stored := cloneTask(&t)
			m.tasks[t.ID] = &stored
		}
	}
	out := make([]Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, cloneTask(t))
	}
	m.mu.Unlock()
	return out
}

// List 全部任务（内存 + 落库恢复的已缓存），按创建时间排序。
func (m *TaskManager) List() []Task {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, cloneTask(t))
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].CreatedAt.Before(out[i].CreatedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

// Cancel 取消任务并取消在途执行。
func (m *TaskManager) Cancel(id string) error {
	if err := m.Transition(id, TaskCancelled); err != nil {
		return err
	}
	CancelInflight(id)
	CancelInflight("task:" + id)
	if m.OnCancel != nil {
		m.OnCancel(id)
	}
	return nil
}
