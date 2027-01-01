package next

import (
	"errors"
	"net/http"
	"strings"
)

// StarLinkAPI 是星链启动/观测/取消接口。它复用 next 的鉴权外壳，并通过
// StarLink 调用真实的 Coordinator.RunClosedLoop，不在 HTTP 层伪造节点。
type StarLinkAPI struct {
	Manager *StarLink
}

func (api *StarLinkAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/next/starlink", api.list)
	mux.HandleFunc("POST /api/next/starlink/run", api.run)
	mux.HandleFunc("GET /api/next/starlink/{id}", api.get)
	mux.HandleFunc("POST /api/next/starlink/{id}/cancel", api.cancel)
	return mux
}

func (api *StarLinkAPI) list(w http.ResponseWriter, r *http.Request) {
	if api == nil || api.Manager == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "星链管理器未接线")
		return
	}
	taskID := strings.TrimSpace(r.URL.Query().Get("task_id"))
	chains := api.Manager.List(taskID)
	running := 0
	for _, c := range chains {
		if c.Status == StarLinkRunning {
			running++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"chains": chains, "running": running})
}

func (api *StarLinkAPI) run(w http.ResponseWriter, r *http.Request) {
	if api == nil || api.Manager == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "星链管理器未接线")
		return
	}
	var req struct {
		TaskID    string `json:"task_id"`
		Objective string `json:"objective"`
	}
	if !decodeJSON(w, r, &req, 64<<10) {
		return
	}
	chain, err := api.Manager.Start(req.TaskID, req.Objective)
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"chain": chain})
}

func (api *StarLinkAPI) get(w http.ResponseWriter, r *http.Request) {
	if api == nil || api.Manager == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "星链管理器未接线")
		return
	}
	chain, err := api.Manager.Get(r.PathValue("id"))
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"chain": chain})
}

func (api *StarLinkAPI) cancel(w http.ResponseWriter, r *http.Request) {
	if api == nil || api.Manager == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "星链管理器未接线")
		return
	}
	chain, err := api.Manager.Cancel(r.PathValue("id"))
	if err != nil {
		if errors.Is(err, ErrStarLinkNotRunning) && chain != nil {
			writeAPIError(w, http.StatusConflict, "not_running", "星链已经结束，无需取消")
			return
		}
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"chain": chain})
}

func (api *StarLinkAPI) writeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrStarLinkNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, ErrStarLinkTaskRequired), errors.Is(err, ErrStarLinkObjectiveLong):
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, ErrStarLinkTaskNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, ErrStarLinkTaskNotRun), errors.Is(err, ErrStarLinkAlreadyRunning):
		writeAPIError(w, http.StatusConflict, "conflict", err.Error())
	default:
		writeAPIError(w, http.StatusInternalServerError, "internal_error", err.Error())
	}
}
