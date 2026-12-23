// 自动参谋独立 API handler（Phase 4）。作者：火柴(huocai250)，参考 ARTEX-Pro 接口形态，AGPL-3.0。
package next

import (
	"encoding/json"
	"errors"
	"net/http"
)

// AdvisorAPI 提供 POST /api/next/advisor 与 GET 健康检查。前端参谋页 Phase 8 消费。
type AdvisorAPI struct {
	Advisor *Advisor
	Tasks   *TaskManager
}

type advisorRequest struct {
	TaskID string       `json:"task_id"`
	Input  AdvisorInput `json:"input"`
}

func (api *AdvisorAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/next/advisor", api.advise)
	mux.HandleFunc("GET /api/next/advisor/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subsystem": string(AgentAdvisor)})
	})
	return mux
}

func (api *AdvisorAPI) advise(w http.ResponseWriter, r *http.Request) {
	var req advisorRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请求 JSON 无效"})
		return
	}
	task, err := api.Tasks.Get(req.TaskID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "任务不存在"})
		return
	}
	if task.State != TaskRunning {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "任务未运行"})
		return
	}
	res, err := api.Advisor.Advise(r.Context(), task, req.Input)
	if err != nil {
		status := http.StatusInternalServerError
		if isOutOfScope(err) {
			status = http.StatusForbidden
		} else if errors.Is(err, ErrQuotaExceeded) {
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}
