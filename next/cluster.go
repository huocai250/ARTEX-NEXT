// 混合/分布式部署集群注册与分发（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
// 参考项目：ARTEX、ARTEX-Pro、artex-Intranet-Extended-Edition（多节点/
// 混合部署思路）；本实现为内存注册表 + HTTP API，独立重写。
//
// 说明：此处做节点注册/心跳/按标签与负载分发的控制面逻辑（提示词
// §13.4 混合部署独立 Worker/远程 Agent、§13.5 多 Worker 与分布式调度、
// 集中审计）；组件经认证 API 通信——AuthToken 非空时 Handler 校验
// Bearer/X-Cluster-Token，admin JWT（server 鉴权层注入 RoleAdmin，
// 第五轮 M2）同样可用，不必持有集群 token。节点间任务传输本体与实机多节点联调
// （心跳间隔、故障转移、任务下发执行）待部署环境验证。
package next

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// 集群角色分离（第三轮低8）：Worker 身份（集群 token 认证）只能
// 注册/心跳/领取/回报，不能提交任务、不能分发、不能看节点清单；
// 提交/分发/取消是控制面（admin/operator 人类或 API token）职责。
type clusterWorkerKey struct{}

// WithClusterWorker 标记请求为集群 Worker 身份（server 鉴权层在
// X-Cluster-Token 校验通过后注入）。
func WithClusterWorker(ctx context.Context) context.Context {
	return context.WithValue(ctx, clusterWorkerKey{}, true)
}

// IsClusterWorker 请求是否为集群 Worker 身份。
func IsClusterWorker(ctx context.Context) bool {
	v, _ := ctx.Value(clusterWorkerKey{}).(bool)
	return v
}

// NodeStatus 节点状态。
const (
	NodeOnline   = "online"
	NodeDraining = "draining" // 不再接新任务，心跳仍可达
	NodeOffline  = "offline"
)

// Node 集群节点。Capacity 为可并行任务上限，Load 为当前已分发未释放数。
type Node struct {
	ID            string            `json:"id"`
	Addr          string            `json:"addr"`
	Labels        map[string]string `json:"labels,omitempty"`
	Capacity      int               `json:"capacity"`
	Load          int               `json:"load"`
	LastHeartbeat time.Time         `json:"last_heartbeat"`
	Status        string            `json:"status"`
}

// ErrNoNodeAvailable 无满足标签/容量/存活条件的节点。
var ErrNoNodeAvailable = errors.New("next: 无可用集群节点")

// ClusterStore 集群注册表接口（内存实现见 ClusterRegistry，
// 部署时可替换为落库/共享存储实现以支持多控制面）。
type ClusterStore interface {
	Register(n Node) error
	Heartbeat(id string) error
	List() []Node
	Alive(now time.Time, ttl time.Duration) []Node
	Dispatch(taskID string, requiredLabels map[string]string) (Node, error)
	Release(taskID string) bool
}

// ClusterAuditEvent 集中审计事件（注册/心跳/分发/释放）。
type ClusterAuditEvent struct {
	At     time.Time `json:"at"`
	Type   string    `json:"type"` // register|heartbeat|dispatch|release
	NodeID string    `json:"node_id,omitempty"`
	TaskID string    `json:"task_id,omitempty"`
	Detail string    `json:"detail,omitempty"`
}

// ClusterRegistry 内存集群注册表（并发安全）。
type ClusterRegistry struct {
	Now          func() time.Time        // 可注入时钟，默认 time.Now
	HeartbeatTTL time.Duration           // Dispatch 存活判定窗口，0=默认 30s
	AuthToken    string                  // 非空时 Handler 要求认证（§13.4 认证 API）
	Audit        func(ClusterAuditEvent) // 集中审计回调，可空

	mu          sync.Mutex
	nodes       map[string]*Node
	assignments map[string]string // taskID -> nodeID
}

var _ ClusterStore = (*ClusterRegistry)(nil)

func NewClusterRegistry() *ClusterRegistry {
	return &ClusterRegistry{
		Now: time.Now, HeartbeatTTL: 30 * time.Second,
		nodes: map[string]*Node{}, assignments: map[string]string{},
	}
}

func (r *ClusterRegistry) audit(ev ClusterAuditEvent) {
	if r.Audit == nil {
		return
	}
	ev.At = r.now()
	r.Audit(ev)
}

func (r *ClusterRegistry) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *ClusterRegistry) ttl() time.Duration {
	if r.HeartbeatTTL > 0 {
		return r.HeartbeatTTL
	}
	return 30 * time.Second
}

func cloneNode(n *Node) Node {
	out := *n
	if n.Labels != nil {
		out.Labels = make(map[string]string, len(n.Labels))
		for k, v := range n.Labels {
			out.Labels[k] = v
		}
	}
	return out
}

// Register 注册或更新节点。ID/Addr 必填，Capacity<=0 视为 1。
// 重复注册保留已有 Load（不丢失在途分发计数），刷新心跳与状态。
func (r *ClusterRegistry) Register(n Node) error {
	n.ID = strings.TrimSpace(n.ID)
	n.Addr = strings.TrimSpace(n.Addr)
	if n.ID == "" || n.Addr == "" {
		return errors.New("next: 节点 id/addr 必填")
	}
	if n.Capacity <= 0 {
		n.Capacity = 1
	}
	if n.Load < 0 {
		n.Load = 0
	}
	if n.Status == "" {
		n.Status = NodeOnline
	}
	if n.LastHeartbeat.IsZero() {
		n.LastHeartbeat = r.now()
	}
	r.mu.Lock()
	if old, ok := r.nodes[n.ID]; ok && n.Load == 0 {
		n.Load = old.Load
	}
	stored := cloneNode(&n)
	r.nodes[n.ID] = &stored
	r.mu.Unlock()
	r.audit(ClusterAuditEvent{Type: "register", NodeID: n.ID, Detail: n.Addr})
	return nil
}

// Heartbeat 刷新节点心跳并置 online（draining 节点保持 draining）。
func (r *ClusterRegistry) Heartbeat(id string) error {
	return r.heartbeat(id, nil)
}

// HeartbeatWithLoad 刷新心跳并同步节点自报负载（以较大者为准，
// 避免覆盖控制面已分发但节点尚未感知的任务计数）。
func (r *ClusterRegistry) HeartbeatWithLoad(id string, load int) error {
	return r.heartbeat(id, &load)
}

func (r *ClusterRegistry) heartbeat(id string, load *int) error {
	r.mu.Lock()
	n, ok := r.nodes[strings.TrimSpace(id)]
	if !ok {
		r.mu.Unlock()
		return fmt.Errorf("%w: 节点 %s 未注册", ErrToolNotFound, id)
	}
	n.LastHeartbeat = r.now()
	if n.Status != NodeDraining {
		n.Status = NodeOnline
	}
	if load != nil && *load > n.Load {
		n.Load = *load
	}
	nodeID := n.ID
	r.mu.Unlock()
	r.audit(ClusterAuditEvent{Type: "heartbeat", NodeID: nodeID})
	return nil
}

// List 全部节点（按 ID 排序，副本）。
func (r *ClusterRegistry) List() []Node {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Node, 0, len(r.nodes))
	for _, n := range r.nodes {
		out = append(out, cloneNode(n))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Alive 返回 now 时刻心跳未过期（ttl 内）且非 offline 的节点。
// ttl<=0 用注册表默认窗口。draining 节点仍算存活（但不接新任务）。
func (r *ClusterRegistry) Alive(now time.Time, ttl time.Duration) []Node {
	if ttl <= 0 {
		ttl = r.ttl()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Node
	for _, n := range r.nodes {
		if n.Status == NodeOffline || n.LastHeartbeat.IsZero() {
			continue
		}
		if now.Sub(n.LastHeartbeat) <= ttl {
			out = append(out, cloneNode(n))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func labelsMatch(have, required map[string]string) bool {
	for k, v := range required {
		if have[k] != v {
			return false
		}
	}
	return true
}

// Dispatch 为任务选节点：存活、online、标签全匹配、Load<Capacity，
// 按负载率（Load/Capacity）最低优先，其次 Load 低、ID 字典序。
// 选中后 Load+1 并记录 taskID 归属；同一 taskID 重复 Dispatch
// 返回原节点不重复计数。任务结束须 Release 释放。
func (r *ClusterRegistry) Dispatch(taskID string, requiredLabels map[string]string) (Node, error) {
	r.mu.Lock()
	if taskID != "" {
		if nodeID, ok := r.assignments[taskID]; ok {
			if n, ok := r.nodes[nodeID]; ok {
				out := cloneNode(n)
				r.mu.Unlock()
				return out, nil
			}
			delete(r.assignments, taskID)
		}
	}
	now, ttl := r.now(), r.ttl()
	var best *Node
	for _, n := range r.nodes {
		if n.Status != NodeOnline || n.LastHeartbeat.IsZero() || now.Sub(n.LastHeartbeat) > ttl {
			continue
		}
		if n.Load >= n.Capacity || !labelsMatch(n.Labels, requiredLabels) {
			continue
		}
		if best == nil || lessLoaded(n, best) {
			best = n
		}
	}
	if best == nil {
		r.mu.Unlock()
		return Node{}, fmt.Errorf("%w（标签 %v）", ErrNoNodeAvailable, requiredLabels)
	}
	best.Load++
	if taskID != "" {
		r.assignments[taskID] = best.ID
	}
	out := cloneNode(best)
	r.mu.Unlock()
	r.audit(ClusterAuditEvent{Type: "dispatch", NodeID: out.ID, TaskID: taskID})
	return out, nil
}

func lessLoaded(a, b *Node) bool {
	ra := float64(a.Load) / float64(a.Capacity)
	rb := float64(b.Load) / float64(b.Capacity)
	if ra != rb {
		return ra < rb
	}
	if a.Load != b.Load {
		return a.Load < b.Load
	}
	return a.ID < b.ID
}

// TryAssign 把任务绑定到指定领取节点（Claim 用，第三轮低8）：
// 节点须已注册、online、心跳新鲜、标签匹配、容量未满；已绑定
// 本节点时幂等成功。成功后 Load+1 并记录归属，Complete 时 Release。
func (r *ClusterRegistry) TryAssign(taskID, nodeID string, requiredLabels map[string]string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if assigned, ok := r.assignments[taskID]; ok {
		return assigned == nodeID
	}
	n, ok := r.nodes[nodeID]
	if !ok || n.Status != NodeOnline || n.LastHeartbeat.IsZero() ||
		r.now().Sub(n.LastHeartbeat) > r.ttl() ||
		n.Load >= n.Capacity || !labelsMatch(n.Labels, requiredLabels) {
		return false
	}
	n.Load++
	r.assignments[taskID] = nodeID
	return true
}

// Release 释放任务占用的节点容量。未知 taskID 返回 false。
func (r *ClusterRegistry) Release(taskID string) bool {
	r.mu.Lock()
	nodeID, ok := r.assignments[taskID]
	if !ok {
		r.mu.Unlock()
		return false
	}
	delete(r.assignments, taskID)
	if n, ok := r.nodes[nodeID]; ok && n.Load > 0 {
		n.Load--
	}
	r.mu.Unlock()
	r.audit(ClusterAuditEvent{Type: "release", NodeID: nodeID, TaskID: taskID})
	return true
}

// Handler 集群 HTTP API（须挂在既有鉴权之后）：
// POST /api/next/cluster/register、POST /heartbeat、
// GET /nodes、POST /dispatch。
func (r *ClusterRegistry) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/next/cluster/register", func(w http.ResponseWriter, req *http.Request) {
		var n Node
		if err := decodeJSONBody(w, req, &n); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求 JSON 无效"})
			return
		}
		if err := r.Register(n); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": n.ID})
	})
	mux.HandleFunc("POST /api/next/cluster/heartbeat", func(w http.ResponseWriter, req *http.Request) {
		var body struct {
			ID   string `json:"id"`
			Load *int   `json:"load,omitempty"`
		}
		if err := decodeJSONBody(w, req, &body); err != nil || body.ID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "id 必填"})
			return
		}
		var err error
		if body.Load != nil {
			err = r.HeartbeatWithLoad(body.ID, *body.Load)
		} else {
			err = r.Heartbeat(body.ID)
		}
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": body.ID})
	})
	mux.HandleFunc("GET /api/next/cluster/nodes", func(w http.ResponseWriter, req *http.Request) {
		if IsClusterWorker(req.Context()) {
			writeAPIError(w, http.StatusForbidden, "forbidden", "集群 Worker 无权查看节点清单（控制面职责）")
			return
		}
		nodes := r.List()
		alive := map[string]bool{}
		for _, n := range r.Alive(r.now(), 0) {
			alive[n.ID] = true
		}
		type item struct {
			Node
			Alive bool `json:"alive"`
		}
		items := make([]item, 0, len(nodes))
		for _, n := range nodes {
			items = append(items, item{n, alive[n.ID]})
		}
		writeJSON(w, http.StatusOK, map[string]any{"nodes": items})
	})
	mux.HandleFunc("POST /api/next/cluster/dispatch", func(w http.ResponseWriter, req *http.Request) {
		if IsClusterWorker(req.Context()) {
			writeAPIError(w, http.StatusForbidden, "forbidden", "集群 Worker 无权分发任务（控制面职责）")
			return
		}
		var body struct {
			TaskID         string            `json:"task_id"`
			RequiredLabels map[string]string `json:"required_labels,omitempty"`
			Labels         map[string]string `json:"labels,omitempty"` // 别名
		}
		if err := decodeJSONBody(w, req, &body); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求 JSON 无效"})
			return
		}
		labels := body.RequiredLabels
		if labels == nil {
			labels = body.Labels
		}
		node, err := r.Dispatch(body.TaskID, labels)
		if err != nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"task_id": body.TaskID, "node": node})
	})
	if r.AuthToken == "" {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if RoleFromContext(req.Context()) == RoleAdmin {
			mux.ServeHTTP(w, req) // admin JWT 已由 server 鉴权层验证
			return
		}
		token := req.Header.Get("X-Cluster-Token")
		if token == "" {
			token = strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		}
		if subtle.ConstantTimeCompare([]byte(token), []byte(r.AuthToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "集群 API 未认证"})
			return
		}
		mux.ServeHTTP(w, req)
	})
}

func decodeJSONBody(w http.ResponseWriter, req *http.Request, v any) error {
	return json.NewDecoder(http.MaxBytesReader(w, req.Body, 1<<20)).Decode(v)
}
