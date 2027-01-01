// 旧系统接入与统一任务：在途执行取消、旧资产/findings 喂入三大 AI
// 并回写、统一任务系统桥。旧执行路径安全门见 legacy_gate.go。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"fmt"
	"reflect"
	"sync"
	"time"
)

// --- 在途取消注册表（在途执行跟踪与取消） ---

var inflight = struct {
	sync.Mutex
	m map[string]map[int]context.CancelFunc
	n int
}{m: map[string]map[int]context.CancelFunc{}}

// RegisterInflight 注册一个可取消的在途执行，返回注销函数。
func RegisterInflight(key string, cancel context.CancelFunc) func() {
	inflight.Lock()
	inflight.n++
	id := inflight.n
	if inflight.m[key] == nil {
		inflight.m[key] = map[int]context.CancelFunc{}
	}
	inflight.m[key][id] = cancel
	inflight.Unlock()
	return func() {
		inflight.Lock()
		delete(inflight.m[key], id)
		inflight.Unlock()
	}
}

// CancelInflight 取消某 key 下全部在途执行，返回取消数。
func CancelInflight(key string) int {
	inflight.Lock()
	cancels := inflight.m[key]
	delete(inflight.m, key)
	inflight.Unlock()
	for _, c := range cancels {
		c()
	}
	return len(cancels)
}

// InflightCount 当前在途执行数（同一 cancel 多 key 注册只计一次）。
func InflightCount() int {
	inflight.Lock()
	defer inflight.Unlock()
	seen := map[uintptr]bool{}
	for _, m := range inflight.m {
		for _, c := range m {
			seen[reflect.ValueOf(c).Pointer()] = true
		}
	}
	return len(seen)
}

// CancelAllInflight 取消全部在途执行。
func CancelAllInflight() int {
	inflight.Lock()
	var cancels []context.CancelFunc
	seen := map[uintptr]bool{}
	for key, m := range inflight.m {
		for _, c := range m {
			if p := reflect.ValueOf(c).Pointer(); !seen[p] {
				seen[p] = true
				cancels = append(cancels, c)
			}
		}
		delete(inflight.m, key)
	}
	inflight.Unlock()
	for _, c := range cancels {
		c()
	}
	return len(cancels)
}

// CancelTaskInflight 取消指定任务名下的在途执行：传 "global" 取消全部，
// 其它 id 只取消该 id 与 "task:"+id 注册的在途，不误伤其它任务。
func CancelTaskInflight(id string) int {
	if id == "global" {
		return CancelAllInflight()
	}
	n := CancelInflight(id)
	n += CancelInflight("task:" + id)
	return n
}

// --- 旧执行路径安全门 ---

// --- 统一任务系统桥（旧任务 <-> next 任务） ---

// LegacyTaskRef 旧系统任务引用（explorations/tasks 表）。
type LegacyTaskRef struct {
	LegacyID string
	Title    string
	Scope    Scope
}

// UnifiedTasks 把旧任务映射进 next TaskManager（同一任务系统调度三大 AI），
// 映射关系进程内维护并可经回调持久化。
type UnifiedTasks struct {
	Tasks   *TaskManager
	mu      sync.Mutex
	byOld   map[string]string // legacyID -> nextTaskID
	byNext  map[string]string
	Persist func(legacyID, nextID string) error
}

func NewUnifiedTasks(tasks *TaskManager) *UnifiedTasks {
	return &UnifiedTasks{Tasks: tasks, byOld: map[string]string{}, byNext: map[string]string{}}
}

// Ensure 为旧任务确保一个 next 任务（已映射返回已有，不重复建）。
func (u *UnifiedTasks) Ensure(ref LegacyTaskRef) (*Task, error) {
	u.mu.Lock()
	if id, ok := u.byOld[ref.LegacyID]; ok {
		u.mu.Unlock()
		return u.Tasks.Get(id)
	}
	u.mu.Unlock()
	// After a restart the in-memory reverse map is empty. Reuse the durable
	// unified task carrying this legacy identity instead of creating a clone.
	for _, existing := range u.Tasks.Recoverable() {
		if existing.LegacyID == ref.LegacyID && ref.LegacyID != "" {
			u.mu.Lock()
			u.byOld[ref.LegacyID] = existing.ID
			u.byNext[existing.ID] = ref.LegacyID
			u.mu.Unlock()
			cp := existing
			return &cp, nil
		}
	}
	t, err := u.Tasks.Create(ref.Title, ref.Scope, Quota{})
	if err != nil {
		return nil, err
	}
	if ref.LegacyID != "" {
		if err := u.Tasks.SetLegacyID(t.ID, ref.LegacyID); err != nil {
			return t, err
		}
		t.LegacyID = ref.LegacyID
	}
	u.mu.Lock()
	u.byOld[ref.LegacyID] = t.ID
	u.byNext[t.ID] = ref.LegacyID
	u.mu.Unlock()
	if u.Persist != nil {
		if err := u.Persist(ref.LegacyID, t.ID); err != nil {
			return t, err
		}
	}
	return t, nil
}

// LegacyID 反查旧任务 ID（回写旧表用）。
func (u *UnifiedTasks) LegacyID(nextID string) (string, bool) {
	u.mu.Lock()
	defer u.mu.Unlock()
	id, ok := u.byNext[nextID]
	return id, ok
}

// Restore 启动恢复已持久化映射（legacyID -> nextID）。
func (u *UnifiedTasks) Restore(mappings map[string]string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	for legacyID, nextID := range mappings {
		u.byOld[legacyID] = nextID
		u.byNext[nextID] = legacyID
	}
}

// --- 旧资产/findings 喂入与回写（#1 闭环） ---

// LegacyAsset 旧 assets 表行（最小字段，server 层适配）。
type LegacyAsset struct {
	ID       string
	Kind     string
	Target   string
	Attrs    map[string]string
	Evidence string
}

// LegacyFinding 旧 findings 表行。
type LegacyFinding struct {
	ID       string
	Title    string
	Severity string
	Target   string
	Evidence string
}

// FeedLegacy 把旧资产/findings 转成三大 AI 输入并并入共享上下文。
func FeedLegacy(ctx context.Context, hub *ContextHub, taskID string,
	assets []LegacyAsset, findings []LegacyFinding) (assetsOut []Asset, findingsOut []Finding) {
	for _, a := range assets {
		kind := AssetKind(a.Kind)
		if kind == "" {
			kind = AssetDomain
		}
		ev := a.Evidence
		if ev == "" {
			ev = "legacy-asset:" + a.ID
		}
		assetsOut = append(assetsOut, Asset{ID: a.ID, Kind: kind, Target: a.Target, Attrs: a.Attrs, Evidence: ev})
	}
	for _, f := range findings {
		ev := f.Evidence
		if ev == "" {
			ev = "legacy-finding:" + f.ID
		}
		findingsOut = append(findingsOut, Finding{ID: f.ID, Title: f.Title, Severity: f.Severity, Target: f.Target, EvidenceRef: ev})
	}
	if hub != nil {
		hub.Update(ctx, taskID, func(sc *SharedContext) {
			sc.Findings = append(sc.Findings, findingsOut...)
			sc.History = append(sc.History, fmt.Sprintf("legacy feed: %d assets, %d findings at %s",
				len(assetsOut), len(findingsOut), time.Now().Format(time.RFC3339)))
		})
	}
	return assetsOut, findingsOut
}

// WritebackSink 把三大 AI 事件回写旧系统的回调接口（server 层实现落旧表）。
type WritebackSink interface {
	WriteEntry(ctx context.Context, taskID string, entry SurfaceEntry) error
	WriteFinding(ctx context.Context, taskID string, finding Finding) error
}

// CoordinatorSink 组合落库 Sink + 旧系统回写。
func CoordinatorSink(store func(AgentEvent) error, wb WritebackSink) func(AgentEvent) error {
	return func(ev AgentEvent) error {
		if store != nil {
			if err := store(ev); err != nil {
				return err
			}
		}
		if wb != nil {
			if entry, ok := ev.Payload["entry"].(SurfaceEntry); ok {
				if err := wb.WriteEntry(context.Background(), ev.TaskID, entry); err != nil {
					return err
				}
			}
			if finding, ok := ev.Payload["finding"].(Finding); ok {
				if err := wb.WriteFinding(context.Background(), ev.TaskID, finding); err != nil {
					return err
				}
			}
		}
		return nil
	}
}
