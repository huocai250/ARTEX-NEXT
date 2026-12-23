// Phase 9 查询 API + next 任务管理（作者：火柴(huocai250)，AGPL-3.0）
// 挂入旧 server mux 后与旧 API 同走 JWT 鉴权；此处只定义 handler。
package next

import (
	"encoding/json"
	"net/http"
	"strconv"
)

// QueryAPI 提供前端列表/统计/配额/用量查询，Store 为空时明确 503 不编造。
type QueryAPI struct {
	Store *PGStore
	Tasks *TaskManager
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
	writeJSON(w, 200, map[string]any{"entries": out})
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
	writeJSON(w, 200, map[string]any{"records": out})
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
	writeJSON(w, 200, map[string]any{"executions": out})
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
	Title string `json:"title"`
	Scope Scope  `json:"scope"`
	Quota Quota  `json:"quota"`
}

func (api *QueryAPI) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, 400, map[string]any{"error": "请求 JSON 无效"})
		return
	}
	t, err := api.Tasks.Create(req.Title, req.Scope, req.Quota)
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, 201, map[string]any{"id": t.ID, "title": t.Title, "state": t.State})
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
		"rounds": t.Rounds, "tokens": t.Tokens, "cost": t.Cost})
}
