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
	ID        string    `json:"id"`
	Title     string    `json:"title"`
	ProjectID string    `json:"project_id,omitempty"`
	Scope     Scope     `json:"scope"`
	State     TaskState `json:"state"`
	Quota     Quota     `json:"quota"`
	Rounds    int       `json:"rounds"`
	Tokens    int       `json:"tokens"`
	Cost      float64   `json:"cost"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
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

// Create 内部路径（旧任务统一映射/Worker 本地任务）建任务；
// 对外 API 建任务走 CreateBound 强制绑定项目授权（第三轮中2）。
func (m *TaskManager) Create(title string, scope Scope, quota Quota) (*Task, error) {
	return m.create(title, "", scope, quota)
}

// CreateBound 绑定项目授权建任务：project_id、授权主体、授权记录
// 必填，ProjectID 随任务落库（不再只改返回副本）。
func (m *TaskManager) CreateBound(title, projectID string, scope Scope, quota Quota) (*Task, error) {
	if projectID == "" {
		return nil, errors.New("next: 任务必须绑定项目 project_id（7.1）")
	}
	if scope.Subject == "" || scope.Record == "" {
		return nil, errors.New("next: 任务授权主体 subject 与授权记录 record 必填（7.1）")
	}
	return m.create(title, projectID, scope, quota)
}

func (m *TaskManager) create(title, projectID string, scope Scope, quota Quota) (*Task, error) {
	if scope.Empty() {
		return nil, errors.New("next: 任务必须声明授权范围 Scope")
	}
	if err := scope.ValidateRiskFields(); err != nil {
		return nil, err
	}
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
		if scope.EmergencyStopID == "" && scope.Subject == "" && scope.Record == "" {
			scope.EmergencyStopID = "task:" + id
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
	cp := *t
	return &cp, nil
}

func (m *TaskManager) Get(id string) (*Task, error) {
	m.mu.Lock()
	t, ok := m.tasks[id]
	if ok {
		cp := *t
		m.mu.Unlock()
		return &cp, nil
	}
	m.mu.Unlock()
	// 重启恢复：内存未命中时从落库读回并缓存。
	if m.store != nil {
		if lt, err := m.store.Load(id); err == nil && lt != nil {
			m.mu.Lock()
			m.tasks[id] = lt
			cp := *lt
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
	t.State = to
	t.UpdatedAt = time.Now()
	if m.store != nil {
		return m.store.Save(t)
	}
	return nil
}

// Charge 记一轮消耗并校验配额（先记后查，超限返回错误供上层停机）。
func (m *TaskManager) Charge(id string, tokens int, cost float64) error {
	t, err := m.ensureLoaded(id)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	t.Rounds++
	t.Tokens += tokens
	t.Cost += cost
	t.UpdatedAt = time.Now()
	if m.store != nil {
		if err := m.store.Save(t); err != nil {
			return err
		}
	}
	// 达到上限不算超限（下一轮 CheckQuota 阻断）；真正超过才报错。
	if t.Quota.MaxRounds > 0 && t.Rounds > t.Quota.MaxRounds {
		return fmt.Errorf("next: 任务 %s 轮次超限 %d/%d", t.ID, t.Rounds, t.Quota.MaxRounds)
	}
	if t.Quota.MaxTokens > 0 && t.Tokens > t.Quota.MaxTokens {
		return fmt.Errorf("next: 任务 %s token 超限 %d/%d", t.ID, t.Tokens, t.Quota.MaxTokens)
	}
	if t.Quota.MaxCost > 0 && t.Cost > t.Quota.MaxCost {
		return fmt.Errorf("next: 任务 %s 成本超限 %.4f/%.4f", t.ID, t.Cost, t.Quota.MaxCost)
	}
	return nil
}

// List 全部任务（内存 + 落库恢复的已缓存），按创建时间排序。
func (m *TaskManager) List() []Task {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, *t)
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

// Cancel 取消任务并取消在途执行（紧急停止联动）。
func (m *TaskManager) Cancel(id string) error {
	if err := m.Transition(id, TaskCancelled); err != nil {
		return err
	}
	CancelInflight(id)
	CancelInflight("task:" + id)
	return nil
}
