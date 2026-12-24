// 分布式任务下发执行闭环 + 发现补齐 + 内网补齐（复审 #7/#9/#10/#11）。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// --- 集群任务队列：下发 -> Worker 领取 -> 执行 -> 回报 -> Release ---

type ClusterTaskState string

const (
	ClusterPending   ClusterTaskState = "pending"
	ClusterAssigned  ClusterTaskState = "assigned"
	ClusterRunning   ClusterTaskState = "running"
	ClusterDone      ClusterTaskState = "done"
	ClusterFailed    ClusterTaskState = "failed"
	ClusterCancelled ClusterTaskState = "cancelled"
)

// ClusterTask 分布式任务（载荷为工具建议/计划 JSON，凭据不下发：只传引用）。
type ClusterTask struct {
	ID     string `json:"id"`
	TaskID string `json:"task_id"`
	Kind   string `json:"kind"` // tool|advisor|followup|attack-surface
	// Scope 任务授权范围（第六轮 H3）：Worker 本地 Scope 与任务
	// Scope 取交集执行，任一为空/交集为空拒绝；不再只凭 Worker
	// 本地 Scope 放行控制面未授权目标。
	Scope     Scope             `json:"scope,omitempty"`
	Payload   json.RawMessage   `json:"payload,omitempty"`
	Labels    map[string]string `json:"labels,omitempty"`
	NodeID    string            `json:"node_id,omitempty"`
	State     ClusterTaskState  `json:"state"`
	Result    json.RawMessage   `json:"result,omitempty"`
	Error     string            `json:"error,omitempty"`
	CreatedAt time.Time         `json:"created_at"`
	UpdatedAt time.Time         `json:"updated_at"`
}

// ClusterTaskStore 集群队列落库接口（PGStore 实现，重启恢复）。
type ClusterTaskStore interface {
	SaveClusterTask(ctx context.Context, t ClusterTask) error
	UpdateClusterTaskState(ctx context.Context, t ClusterTask) error
	LoadClusterTasks(ctx context.Context) ([]ClusterTask, error)
}

// ClusterQueue 任务队列（内存索引 + 落库持久化，状态一致：
// 同一任务只被一个节点领取；重启 Restore 恢复未完成任务）。
type ClusterQueue struct {
	Registry *ClusterRegistry
	Store    ClusterTaskStore // 非空时每次状态流转落库
	mu       sync.Mutex
	tasks    map[string]*ClusterTask
	order    []string
}

// persist 落库（Store 为空跳过）；失败返回错误不假装持久化。
func (q *ClusterQueue) persist(t ClusterTask, save bool) error {
	if q.Store == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if save {
		return q.Store.SaveClusterTask(ctx, t)
	}
	return q.Store.UpdateClusterTaskState(ctx, t)
}

// Restore 启动恢复：assigned/running 重置为 pending 重新分发，
// 终态保留为历史。返回恢复条数。
func (q *ClusterQueue) Restore(ctx context.Context) (int, error) {
	if q.Store == nil {
		return 0, nil
	}
	tasks, err := q.Store.LoadClusterTasks(ctx)
	if err != nil {
		return 0, err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, t := range tasks {
		if _, exists := q.tasks[t.ID]; exists {
			continue
		}
		stored := t
		if stored.State == ClusterAssigned || stored.State == ClusterRunning {
			stored.State = ClusterPending
			stored.NodeID = ""
		}
		q.tasks[stored.ID] = &stored
		q.order = append(q.order, stored.ID)
	}
	return len(tasks), nil
}

func NewClusterQueue(reg *ClusterRegistry) *ClusterQueue {
	return &ClusterQueue{Registry: reg, tasks: map[string]*ClusterTask{}}
}

// Submit 提交并尝试分发到节点（无节点时 pending 等待领取时再分发）。
func (q *ClusterQueue) Submit(t ClusterTask) (*ClusterTask, error) {
	if t.TaskID == "" || t.Kind == "" {
		return nil, fmt.Errorf("next: 集群任务 task_id/kind 必填")
	}
	if t.Scope.Empty() {
		return nil, fmt.Errorf("next: 集群任务 scope 必填（Worker 与本地 Scope 取交集执行，第六轮 H3）")
	}
	// 凭据不外发：载荷递归查明文凭据（只允许引用形态）。
	if err := checkNoPlaintextCreds(t.Payload); err != nil {
		return nil, err
	}
	for k, v := range t.Labels {
		if credKeyPattern.MatchString(k) && v != "" && !isSecretRef(v) {
			return nil, fmt.Errorf("next: 集群任务标签 %q 疑似明文凭据，拒绝下发", k)
		}
	}
	q.mu.Lock()
	if t.ID == "" {
		t.ID = newID("ctask_")
	}
	if _, exists := q.tasks[t.ID]; exists {
		cp := *q.tasks[t.ID]
		q.mu.Unlock()
		return &cp, nil // 幂等
	}
	t.State = ClusterPending
	t.CreatedAt = time.Now()
	t.UpdatedAt = t.CreatedAt
	stored := t
	q.tasks[t.ID] = &stored
	q.order = append(q.order, t.ID)
	if q.Registry != nil {
		if node, err := q.Registry.Dispatch(t.ID, t.Labels); err == nil {
			stored.NodeID = node.ID
			stored.State = ClusterAssigned
		}
	}
	cp := stored
	q.mu.Unlock()
	if err := q.persist(cp, true); err != nil {
		return &cp, fmt.Errorf("next: 集群任务落库失败: %w", err)
	}
	return &cp, nil
}

// Claim Worker 领取分配给本节点（或未分配且标签匹配）的下一个任务。
// 领取即绑定领取者（第三轮低8）：未分配任务经 Registry.TryAssign
// 绑定本节点（注册/在线/标签/容量校验），不再由 Dispatch 另选节点
// 后把任务发给领取者造成归属错位。
func (q *ClusterQueue) Claim(nodeID string, labels map[string]string) (*ClusterTask, bool) {
	if strings.TrimSpace(nodeID) == "" {
		return nil, false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, id := range q.order {
		t := q.tasks[id]
		if t.State != ClusterPending && t.State != ClusterAssigned {
			continue
		}
		if t.NodeID != "" && t.NodeID != nodeID {
			continue
		}
		if !labelsMatch(labels, t.Labels) {
			continue
		}
		if t.NodeID == "" {
			if q.Registry != nil && !q.Registry.TryAssign(t.ID, nodeID, t.Labels) {
				continue
			}
			t.NodeID = nodeID
		}
		t.State = ClusterRunning
		t.UpdatedAt = time.Now()
		cp := *t
		_ = q.persist(cp, false)
		return &cp, true
	}
	return nil, false
}

// Complete Worker 回报结果并 Release 节点容量（状态一致：终态不可再改）。
func (q *ClusterQueue) Complete(id, nodeID string, result json.RawMessage, runErr string) error {
	q.mu.Lock()
	t, ok := q.tasks[id]
	if !ok {
		q.mu.Unlock()
		return fmt.Errorf("next: 集群任务 %s 不存在", id)
	}
	if t.State == ClusterDone || t.State == ClusterFailed || t.State == ClusterCancelled {
		q.mu.Unlock()
		return fmt.Errorf("next: 集群任务 %s 已终态 %s，不可重复回报", id, t.State)
	}
	// node 绑定（第三轮低8）：回报必须带 node_id 且与领取绑定一致；
	// 空 node_id 不再绕过，未领取任务不可直接回报。
	if nodeID == "" || t.NodeID == "" || t.NodeID != nodeID {
		q.mu.Unlock()
		return fmt.Errorf("next: 集群任务 %s 归属节点 %q，%q 无权回报", id, t.NodeID, nodeID)
	}
	if len(result) > 0 {
		result = json.RawMessage(Redact(string(result)))
	}
	t.Result = result
	t.Error = Redact(runErr)
	if runErr != "" {
		t.State = ClusterFailed
	} else {
		t.State = ClusterDone
	}
	t.UpdatedAt = time.Now()
	cp := *t
	q.mu.Unlock()
	_ = q.persist(cp, false)
	if q.Registry != nil {
		q.Registry.Release(id)
	}
	return nil
}

// Cancel 取消任务并 Release。
func (q *ClusterQueue) Cancel(id string) bool {
	q.mu.Lock()
	t, ok := q.tasks[id]
	if !ok || t.State == ClusterDone || t.State == ClusterFailed {
		q.mu.Unlock()
		return false
	}
	t.State = ClusterCancelled
	t.UpdatedAt = time.Now()
	cp := *t
	q.mu.Unlock()
	_ = q.persist(cp, false)
	if q.Registry != nil {
		q.Registry.Release(id)
	}
	return true
}

func (q *ClusterQueue) List() []ClusterTask {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := make([]ClusterTask, 0, len(q.order))
	for _, id := range q.order {
		out = append(out, *q.tasks[id])
	}
	return out
}

// QueueHandler 集群任务 HTTP：submit/claim/complete/cancel/list。
func (q *ClusterQueue) QueueHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/next/cluster/tasks", func(w http.ResponseWriter, r *http.Request) {
		if IsClusterWorker(r.Context()) {
			writeAPIError(w, 403, "forbidden", "集群 Worker 无权提交任务（控制面职责，提交/回报角色分离）")
			return
		}
		var t ClusterTask
		if err := decodeJSONBody(w, r, &t); err != nil {
			writeAPIError(w, 400, "bad_request", "请求 JSON 无效")
			return
		}
		out, err := q.Submit(t)
		if err != nil {
			writeAPIError(w, 400, "bad_request", err.Error())
			return
		}
		writeJSON(w, 200, out)
	})
	mux.HandleFunc("POST /api/next/cluster/tasks/claim", func(w http.ResponseWriter, r *http.Request) {
		// 第六轮 H1：领取限集群 Worker 身份或 admin，普通 operator
		// （API token）不得冒领任务载荷。
		if !IsClusterWorker(r.Context()) && RoleFromContext(r.Context()) != RoleAdmin {
			writeAPIError(w, 403, "forbidden", "集群任务领取限 Worker/admin")
			return
		}
		var body struct {
			NodeID string            `json:"node_id"`
			Labels map[string]string `json:"labels,omitempty"`
		}
		if err := decodeJSONBody(w, r, &body); err != nil || body.NodeID == "" {
			writeAPIError(w, 400, "bad_request", "node_id 必填")
			return
		}
		t, ok := q.Claim(body.NodeID, body.Labels)
		if !ok {
			writeJSON(w, 200, map[string]any{"task": nil})
			return
		}
		writeJSON(w, 200, map[string]any{"task": t})
	})
	mux.HandleFunc("POST /api/next/cluster/tasks/complete", func(w http.ResponseWriter, r *http.Request) {
		// 第六轮 H1：回报限集群 Worker 身份或 admin，普通 operator
		// 不得伪造执行结果。
		if !IsClusterWorker(r.Context()) && RoleFromContext(r.Context()) != RoleAdmin {
			writeAPIError(w, 403, "forbidden", "集群任务回报限 Worker/admin")
			return
		}
		var body struct {
			ID     string          `json:"id"`
			NodeID string          `json:"node_id"`
			Result json.RawMessage `json:"result,omitempty"`
			Error  string          `json:"error,omitempty"`
		}
		if err := decodeJSONBody(w, r, &body); err != nil || body.ID == "" {
			writeAPIError(w, 400, "bad_request", "id 必填")
			return
		}
		if err := q.Complete(body.ID, body.NodeID, body.Result, body.Error); err != nil {
			writeAPIError(w, 409, "conflict", err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})
	mux.HandleFunc("GET /api/next/cluster/tasks", func(w http.ResponseWriter, r *http.Request) {
		if IsClusterWorker(r.Context()) {
			writeAPIError(w, 403, "forbidden", "集群 Worker 无权查看任务清单（控制面职责）")
			return
		}
		writeJSON(w, 200, map[string]any{"tasks": q.List()})
	})
	return mux
}

// RunClusterWorker Worker 执行循环：领取 -> 本地执行回调 -> 回报。
// executor 在 Worker 本地经 ToolSystem 全门控执行（调用方注入）。
func RunClusterWorker(ctx context.Context, queue *ClusterQueue, nodeID string,
	labels map[string]string, executor func(ctx context.Context, t ClusterTask) (json.RawMessage, error)) (int, error) {
	done := 0
	for {
		if ctx.Err() != nil {
			return done, ctx.Err()
		}
		t, ok := queue.Claim(nodeID, labels)
		if !ok {
			return done, nil
		}
		result, err := executor(ctx, *t)
		errText := ""
		if err != nil {
			errText = err.Error()
		}
		if cerr := queue.Complete(t.ID, nodeID, result, errText); cerr != nil {
			return done, cerr
		}
		done++
	}
}

// --- 发现补齐：子域名/API/目录/登录入口/指纹（从已有证据文本提取） ---

var (
	subdomainPattern = regexp.MustCompile(`\b[a-zA-Z0-9\-]+(?:\.[a-zA-Z0-9\-]+)+\b`)
	apiPathPattern   = regexp.MustCompile(`/(?:api|v\d+)(?:/[A-Za-z0-9_\-{}]+)+`)
	loginPattern     = regexp.MustCompile(`(?i)/(?:login|signin|sign-in|auth|admin|wp-login\.php|sso)(?:[/?\s'"]|$)`)
)

// ExtractDiscovery 从页面/JS/历史文本提取子域名、API 路径、登录入口、目录，
// 全部须在 Scope 内才产出资产（证据锚定来源）。
func ExtractDiscovery(scope Scope, sourceEvidence, text string) []Asset {
	seen := map[string]bool{}
	var out []Asset
	add := func(kind AssetKind, target string) {
		k := string(kind) + "|" + target
		if seen[k] {
			return
		}
		seen[k] = true
		out = append(out, Asset{
			ID: fmt.Sprintf("disc-%s-%d", kind, len(out)+1), Kind: kind,
			Target: target, Evidence: sourceEvidence,
		})
	}
	for _, host := range subdomainPattern.FindAllString(text, -1) {
		host = strings.ToLower(host)
		if scope.Allows(host) && strings.Count(host, ".") >= 2 {
			add(AssetSubdomain, host)
		}
	}
	// API/登录/目录需要基址：用 Scope 首个域名拼。
	base := ""
	if len(scope.Domains) > 0 {
		base = scope.Domains[0]
	} else if len(scope.Hosts) > 0 {
		base = scope.Hosts[0]
	}
	if base != "" {
		for _, p := range apiPathPattern.FindAllString(text, -1) {
			add(AssetAPI, "https://"+base+p)
		}
		for _, m := range loginPattern.FindAllString(text, -1) {
			path := strings.TrimRight(m, "/? \t'\"")
			if path == "" {
				path = "/login"
			}
			add(AssetLogin, "https://"+base+path)
		}
		for _, dir := range []string{"/admin/", "/backup/", "/uploads/", "/.git/", "/swagger", "/actuator"} {
			if strings.Contains(text, dir) {
				add(AssetFile, "https://"+base+dir)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out
}

// FingerprintFromHeaders 从响应头识别技术栈指纹（完整呈现）。
func FingerprintFromHeaders(headers map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range headers {
		switch strings.ToLower(k) {
		case "server", "x-powered-by", "x-aspnet-version", "x-generator":
			out[strings.ToLower(k)] = v
		}
	}
	joined := strings.ToLower(fmt.Sprint(headers))
	for tech, marker := range map[string]string{
		"nginx": "nginx", "apache": "apache", "iis": "microsoft-iis",
		"php": "php", "asp.net": "asp.net", "tomcat": "tomcat",
		"cloudflare": "cloudflare", "wordpress": "wordpress",
	} {
		if strings.Contains(joined, marker) {
			out["tech_"+tech] = "detected"
		}
	}
	return out
}

// AssetChange 资产变化追踪一条。
type AssetChange struct {
	Kind   string `json:"kind"` // added|removed|changed
	Target string `json:"target"`
	Detail string `json:"detail,omitempty"`
}

// DiffAssets 历史 vs 当前资产变化（攻击面变化追踪）。
func DiffAssets(history, current []Asset) []AssetChange {
	old := map[string]Asset{}
	for _, a := range history {
		old[normalizeTarget(a.Target)] = a
	}
	now := map[string]Asset{}
	for _, a := range current {
		now[normalizeTarget(a.Target)] = a
	}
	var out []AssetChange
	for k, a := range now {
		if o, ok := old[k]; !ok {
			out = append(out, AssetChange{Kind: "added", Target: a.Target})
		} else if fmt.Sprint(o.Attrs) != fmt.Sprint(a.Attrs) {
			out = append(out, AssetChange{Kind: "changed", Target: a.Target, Detail: "指纹/属性变化"})
		}
	}
	for k, a := range old {
		if _, ok := now[k]; !ok {
			out = append(out, AssetChange{Kind: "removed", Target: a.Target})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Target < out[j].Target })
	return out
}

// --- 内网补齐：LDAP/Kerberos/DB 服务识别、域节点、域权限采集 ---

// IntranetServiceKind 按端口/服务名归类（含 LDAP/Kerberos/DB）。
func IntranetServiceKind(port int, name string) string {
	if n, ok := WellKnownService(port); ok && name == "" {
		name = n
	}
	switch strings.ToLower(name) {
	case "ldap", "ldaps":
		return "directory"
	case "kerberos":
		return "kerberos"
	case "mssql", "mysql", "postgresql", "oracle", "redis", "mongodb":
		return "database"
	case "smb", "netbios":
		return "file-share"
	case "rdp", "winrm-http", "winrm-https", "ssh", "telnet", "vnc":
		return "remote-admin"
	default:
		return "other"
	}
}

// DomainNodes 为每个域生成拓扑 domain 节点 + 主机归属边。
func DomainNodes(hosts []HostAsset) ([]TopoNode, []TopoEdge) {
	domains := map[string]bool{}
	var nodes []TopoNode
	var edges []TopoEdge
	for _, h := range hosts {
		if h.Domain == "" {
			continue
		}
		if !domains[h.Domain] {
			domains[h.Domain] = true
			nodes = append(nodes, TopoNode{
				ID: "domain:" + h.Domain, Kind: "domain", Label: h.Domain,
				Critical: true, UpdatedAt: time.Now(),
			})
		}
		edges = append(edges, TopoEdge{
			From: h.ID, To: "domain:" + h.Domain, Kind: "member-of",
			Evidence: h.Evidence, Confidence: ConfConfirmed,
		})
	}
	return nodes, edges
}

// CollectDomainPrivileges 从身份/关系采集域权限风险（Domain Admins 等）。
func CollectDomainPrivileges(identities []Identity, relations []Relation) []PrivRisk {
	var out []PrivRisk
	highGroups := []string{"domain admins", "enterprise admins", "schema admins", "administrators", "backup operators"}
	for _, id := range identities {
		for _, priv := range id.Privileges {
			lower := strings.ToLower(priv)
			for _, g := range highGroups {
				if strings.Contains(lower, g) {
					out = append(out, PrivRisk{
						IdentityID: id.ID, Kind: "high-priv-exposed", Severity: "high",
						Detail:   fmt.Sprintf("身份 %s 拥有高权限 %s（域 %s）", id.Name, priv, id.Domain),
						Evidence: id.Evidence,
					})
				}
			}
			if strings.Contains(lower, "delegation") || strings.Contains(lower, "委派") {
				out = append(out, PrivRisk{
					IdentityID: id.ID, Kind: "delegation", Severity: "high",
					Detail: "身份 " + id.Name + " 存在委派配置: " + priv, Evidence: id.Evidence,
				})
			}
		}
		if id.Kind == "service-account" && len(id.Privileges) > 0 {
			out = append(out, PrivRisk{
				IdentityID: id.ID, Kind: "service-account", Severity: "medium",
				Detail: "服务账户 " + id.Name + " 权限: " + strings.Join(id.Privileges, ","), Evidence: id.Evidence,
			})
		}
	}
	for _, r := range relations {
		if r.Kind == "trust" {
			out = append(out, PrivRisk{
				IdentityID: r.From, Kind: "domain-trust", Severity: "medium",
				Detail: fmt.Sprintf("域信任 %s -> %s", r.From, r.To), Evidence: r.Evidence,
			})
		}
	}
	return out
}

// MarkPathControlledVerified 受控验证完成后把路径标记 controlled-verified
// （凭据不外发：只记状态与证据引用）。
func MarkPathControlledVerified(path *AttackPath, evidenceRef string) {
	path.Kind = PathControlled
	path.Status = "COMPLETED"
	if evidenceRef != "" {
		path.Evidence = append(path.Evidence, evidenceRef)
	}
}

// --- 参谋工具结果回喂 + 续跳执行下一轮（#10） ---

// AdvisorFeedback 把工具执行结果回喂共享上下文，供参谋下一轮调度。
func AdvisorFeedback(ctx context.Context, hub *ContextHub, taskID string, results []ToolResult) {
	if hub == nil {
		return
	}
	hub.Update(ctx, taskID, func(sc *SharedContext) {
		for _, r := range results {
			sc.History = append(sc.History, fmt.Sprintf("tool %s %s -> %s findings=%d",
				r.ToolName, r.Target, r.ExecutionStatus, len(r.Findings)))
			for _, f := range r.Findings {
				if m, ok := f.(map[string]any); ok {
					title, _ := m["title"].(string)
					sev, _ := m["severity"].(string)
					id, _ := m["id"].(string)
					if title != "" {
						sc.Findings = append(sc.Findings, Finding{
							ID: id, Title: title, Severity: sev, Target: r.Target,
							EvidenceRef: "tool:" + r.ToolName + ":" + r.Target,
						})
					}
				}
			}
		}
	})
}

// RunFollowupRounds 续跳执行下一轮：生成 -> （已批准的）执行 -> 结果回喂 -> 下一轮，
// 受深度/总量/时间限制。execute 为 nil 时只生成待审批不执行。
func RunFollowupRounds(ctx context.Context, coord *Coordinator, taskID, objective string,
	maxRounds int, deadline time.Duration) (*PipelineResult, error) {
	if maxRounds <= 0 {
		maxRounds = 3
	}
	if deadline > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, deadline)
		defer cancel()
	}
	res := &PipelineResult{TaskID: taskID}
	for round := 0; round < maxRounds; round++ {
		if ctx.Err() != nil {
			res.StopNote = "时间上限: " + ctx.Err().Error()
			return res, ctx.Err()
		}
		events, err := coord.Dispatch(ctx, taskID, AgentFollowup, map[string]any{
			"objective": objective, "depth": round,
		})
		if err != nil {
			// followup 未开启/无证据不硬失败：记 StopNote 正常返回。
			res.StopNote = "followup 跳过: " + err.Error()
			if coord.Hub != nil {
				res.Shared = coord.Hub.Get(ctx, taskID)
			}
			return res, nil
		}
		res.Stages = append(res.Stages, fmt.Sprintf("followup-round-%d", round+1))
		res.Events = append(res.Events, events...)
		generated := 0
		for _, ev := range events {
			if _, ok := ev.Payload["task"].(FollowupTask); ok {
				generated++
			}
		}
		if generated == 0 {
			res.StopNote = "无新续跳任务，停止"
			break
		}
		// 参谋复核本轮续跳（工具结果/建议回喂经 Hub 自动传递）。
		if _, err := coord.Dispatch(ctx, taskID, AgentAdvisor, map[string]any{"objective": objective}); err != nil {
			res.StopNote = "advisor 跳过: " + err.Error()
			break
		}
		res.Stages = append(res.Stages, fmt.Sprintf("advisor-round-%d", round+1))
	}
	if coord.Hub != nil {
		res.Shared = coord.Hub.Get(ctx, taskID)
	}
	return res, nil
}
