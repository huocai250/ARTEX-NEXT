// Phase 9 查询 API + next 任务管理（作者：火柴(huocai250)，AGPL-3.0）
// 挂入旧 server mux 后与旧 API 同走 JWT 鉴权；此处只定义 handler。
package next

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
)

// QueryAPI 提供前端列表/统计/配额/用量查询，Store 为空时明确 503 不编造。
type QueryAPI struct {
	Store    *PGStore
	Tasks    *TaskManager
	Hub      *ContextHub  // 可空：创建任务时把 objective 写入共享上下文
	Projects ProjectStore // 项目授权绑定（第三轮中2）；为空时用内存项目库
	mu       sync.Mutex
}

// projects 返回项目库（未接线时惰性内存库，绑定仍强制、仅不持久）。
func (api *QueryAPI) projects() ProjectStore {
	api.mu.Lock()
	defer api.mu.Unlock()
	if api.Projects == nil {
		api.Projects = NewMemoryProjectStore()
	}
	return api.Projects
}

func (api *QueryAPI) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/next/health", api.health)
	mux.HandleFunc("GET /api/next/stats", api.stats)
	mux.HandleFunc("GET /api/next/quota", api.quota)
	mux.HandleFunc("GET /api/next/usage", api.usage)
	mux.HandleFunc("GET /api/next/attack-surface/entries", api.entries)
	mux.HandleFunc("GET /api/next/advisor/records", api.advice)
	mux.HandleFunc("GET /api/next/intranet/topology", api.topology)
	mux.HandleFunc("GET /api/next/tools/executions", api.executions)
	mux.HandleFunc("GET /api/next/migrations", api.migrations)
	mux.HandleFunc("POST /api/next/migrations/rollback", api.rollback)
	mux.HandleFunc("POST /api/next/migrations/backup", api.backup)
	mux.HandleFunc("POST /api/next/tasks", api.createTask)
	mux.HandleFunc("POST /api/next/tasks/{id}/start", api.startTask)
	mux.HandleFunc("GET /api/next/tasks/{id}", api.getTask)
}

func (api *QueryAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	api.Register(mux)
	return mux
}

func (api *QueryAPI) needStore(w http.ResponseWriter) bool {
	if api.Store == nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]any{"error": "next store 未接线（无 PG）"})
		return false
	}
	return true
}

func limitOf(r *http.Request) int {
	n, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	return n
}

// listMeta 第八轮截断回告：列表响应明示 returned/limit/truncated，
// 返回数达到 limit 时 truncated=true（可能还有更多，不静默截断）。
func listMeta(returned, limit int) map[string]any {
	eff := limit
	if eff <= 0 || eff > 1000 {
		eff = 200
	}
	return map[string]any{"returned": returned, "limit": eff,
		"truncated": returned >= eff}
}

func (api *QueryAPI) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subsystem": "next",
		"store_wired": api.Store != nil})
}
func (api *QueryAPI) stats(w http.ResponseWriter, r *http.Request) {
	if !api.needStore(w) {
		return
	}
	out, err := api.Store.Stats(r.Context())
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, out)
}
func (api *QueryAPI) quota(w http.ResponseWriter, r *http.Request) {
	if !api.needStore(w) {
		return
	}
	out, err := api.Store.ListQuota(r.Context(), r.URL.Query().Get("task_id"))
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	if out == nil {
		out = []QuotaRow{}
	}
	writeJSON(w, 200, map[string]any{"quota": out})
}
func (api *QueryAPI) usage(w http.ResponseWriter, r *http.Request) {
	if !api.needStore(w) {
		return
	}
	out, err := api.Store.UsageSummary(r.Context(), r.URL.Query().Get("task_id"))
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, out)
}
func (api *QueryAPI) entries(w http.ResponseWriter, r *http.Request) {
	if !api.needStore(w) {
		return
	}
	out, err := api.Store.ListSurfaceEntries(r.Context(), r.URL.Query().Get("task_id"), limitOf(r))
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	if out == nil {
		out = []SurfaceEntry{}
	}
	writeJSON(w, 200, map[string]any{"entries": out, "meta": listMeta(len(out), limitOf(r))})
}
func (api *QueryAPI) advice(w http.ResponseWriter, r *http.Request) {
	if !api.needStore(w) {
		return
	}
	out, err := api.Store.ListAdvice(r.Context(), r.URL.Query().Get("task_id"), limitOf(r))
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	if out == nil {
		out = []Recommendation{}
	}
	writeJSON(w, 200, map[string]any{"records": out, "meta": listMeta(len(out), limitOf(r))})
}
func (api *QueryAPI) topology(w http.ResponseWriter, r *http.Request) {
	if !api.needStore(w) {
		return
	}
	out, err := api.Store.ListIntranet(r.Context(), r.URL.Query().Get("task_id"))
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, out)
}
func (api *QueryAPI) executions(w http.ResponseWriter, r *http.Request) {
	if !api.needStore(w) {
		return
	}
	out, err := api.Store.ListToolExecutions(r.Context(), r.URL.Query().Get("task_id"), limitOf(r))
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	if out == nil {
		out = []ToolAuditRecord{}
	}
	writeJSON(w, 200, map[string]any{"executions": out, "meta": listMeta(len(out), limitOf(r))})
}
func (api *QueryAPI) migrations(w http.ResponseWriter, r *http.Request) {
	if !api.needStore(w) {
		return
	}
	applied, err := api.Store.Applied(r.Context())
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	all, err := LoadMigrations()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	type item struct {
		Version int    `json:"version"`
		Name    string `json:"name"`
		Applied bool   `json:"applied"`
	}
	items := []item{}
	for _, m := range all {
		_, ok := applied[m.Version]
		items = append(items, item{m.Version, m.Name, ok})
	}
	writeJSON(w, 200, map[string]any{"migrations": items})
}

type createTaskRequest struct {
	Title     string `json:"title"`
	ProjectID string `json:"project_id,omitempty"`
	Scope     Scope  `json:"scope"`
	Quota     Quota  `json:"quota"`
	Objective string `json:"objective,omitempty"` // 任务目标，写入共享上下文供参谋/续跳消费
}

// createTask 建任务强制绑定项目授权（V4.0 7.1，第三轮中2；
// 第八轮 H2 防自授）：
//   - 带 project_id：项目必须存在；主体/记录与项目不一致拒绝（为空
//     时以项目为准补齐）；任务 Scope 必须是项目 Scope 子集，项目级
//     排除/禁止/时间窗/并发速率约束并入任务（只能收窄不能放宽）。
//     operator 只能走这条路（绑定既有项目，Scope 不可自授）。
//   - 不带 project_id：仅 admin 可按请求的主体/记录/Scope 建项目
//     并绑定（建项目授权本身是 admin 动作，与 POST /projects
//     同口径）；operator/viewer 无 project_id 直接 403，绝不
//     自动建项目把自声明 Scope 变成授权。未注入角色的独立部署
//     （role=""，无角色门控）按 admin 口径兼容既有调用。
func (api *QueryAPI) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]any{"error": "请求 JSON 无效"})
		return
	}
	if req.Scope.Empty() {
		writeAPIError(w, 400, "bad_request", "任务必须声明授权范围 Scope（7.1）")
		return
	}
	projects := api.projects()
	var project *Project
	if strings.TrimSpace(req.ProjectID) != "" {
		p, err := projects.GetProject(r.Context(), req.ProjectID)
		if err != nil {
			writeAPIError(w, 400, "bad_request", "project_id 对应项目不存在: "+req.ProjectID)
			return
		}
		project = p
		if req.Scope.Subject != "" && req.Scope.Subject != project.Subject {
			writeAPIError(w, 400, "bad_request", "授权主体 subject 与项目不一致")
			return
		}
		if req.Scope.Record != "" && req.Scope.Record != project.Record {
			writeAPIError(w, 400, "bad_request", "授权记录 record 与项目不一致")
			return
		}
		if err := ScopeWithin(req.Scope, project.Scope); err != nil {
			writeAPIError(w, 400, "out_of_scope", err.Error())
			return
		}
		req.Scope = MergeProjectConstraints(req.Scope, project.Scope)
	} else {
		// 第八轮 H2：无既有项目时建项目=自授 Scope，仅 admin。
		if role := RoleFromContext(r.Context()); role != "" && role != RoleAdmin {
			writeAPIError(w, 403, "forbidden",
				"operator 不可自授 Scope：建任务须绑定既有 project_id，或由 admin 创建项目授权")
			return
		}
		if req.Scope.Subject == "" || req.Scope.Record == "" {
			writeAPIError(w, 400, "bad_request", "授权主体 subject 与授权记录 record 必填（7.1）")
			return
		}
		name := strings.TrimSpace(req.Title)
		if name == "" {
			name = req.Scope.Subject + " 评估项目"
		}
		project = &Project{Name: name, Subject: req.Scope.Subject,
			Record: req.Scope.Record, Scope: req.Scope}
		if err := projects.SaveProject(r.Context(), project); err != nil {
			writeAPIError(w, 400, "bad_request", "项目授权落库失败: "+err.Error())
			return
		}
	}
	t, err := api.Tasks.CreateBound(req.Title, project.ID, req.Scope, req.Quota)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	if api.Hub != nil && req.Objective != "" {
		api.Hub.Update(r.Context(), t.ID, func(sc *SharedContext) { sc.Objective = req.Objective })
	}
	writeJSON(w, 201, map[string]any{"id": t.ID, "title": t.Title, "state": t.State,
		"project_id": t.ProjectID})
}
func (api *QueryAPI) startTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := api.Tasks.Transition(id, TaskRunning); err != nil {
		writeJSON(w, 409, map[string]any{"error": err.Error()})
		return
	}
	t, _ := api.Tasks.Get(id)
	writeJSON(w, 200, map[string]any{"id": t.ID, "state": t.State})
}
func (api *QueryAPI) getTask(w http.ResponseWriter, r *http.Request) {
	t, err := api.Tasks.Get(r.PathValue("id"))
	if err != nil {
		// 内存未命中时尝试落库恢复（重启后）。
		if api.Store != nil {
			if lt, lerr := api.Store.Load(r.PathValue("id")); lerr == nil {
				writeJSON(w, 200, map[string]any{"id": lt.ID, "title": lt.Title, "state": lt.State,
					"rounds": lt.Rounds, "tokens": lt.Tokens, "cost": lt.Cost, "restored": true})
				return
			}
		}
		writeJSON(w, 404, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "title": t.Title, "state": t.State,
		"project_id": t.ProjectID,
		"rounds":     t.Rounds, "tokens": t.Tokens, "cost": t.Cost})
}

// rollback 回滚入口（admin 角色门控在中间件）：须 confirm=true，
// 先真备份快照再事务回滚（PGStore.RollbackTo）。
func (api *QueryAPI) rollback(w http.ResponseWriter, r *http.Request) {
	if !api.needStore(w) {
		return
	}
	var req struct {
		ToVersion int  `json:"to_version"`
		Confirm   bool `json:"confirm"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	if !req.Confirm {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "回滚须 confirm=true")
		return
	}
	done, err := api.Store.RollbackTo(r.Context(), req.ToVersion)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{
			"error": err.Error(), "code": "internal", "rolled_back": done})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rolled_back": done})
}

// backup 真备份快照入口（admin）。
func (api *QueryAPI) backup(w http.ResponseWriter, r *http.Request) {
	if !api.needStore(w) {
		return
	}
	var req struct {
		Note string `json:"note"`
	}
	_ = decodeJSON(w, r, &req, 1<<20)
	prefix, err := api.Store.BackupSnapshot(r.Context(), req.Note)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "snapshot": prefix})
}
