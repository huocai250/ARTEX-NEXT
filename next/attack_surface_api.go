// 攻击面独立 API handler（Phase 3）。作者：火柴(huocai250)，参考 ARTEX-Pro 接口形态，AGPL-3.0。
package next

import (
	"encoding/json"
	"net/http"
)

// AttackSurfaceAPI 提供 POST /api/next/attack-surface 与 GET 健康检查。
// 前端攻击面页（Phase 8）消费此接口；本阶段只交付后端。
type AttackSurfaceAPI struct {
	Analyzer *AttackSurface
	Tasks    *TaskManager
}

type attackSurfaceRequest struct {
	TaskID string  `json:"task_id"`
	Assets []Asset `json:"assets"`
}

func (api *AttackSurfaceAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/next/attack-surface", api.analyze)
	mux.HandleFunc("GET /api/next/attack-surface/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subsystem": string(AgentAttackSurface)})
	})
	return mux
}

func (api *AttackSurfaceAPI) analyze(w http.ResponseWriter, r *http.Request) {
	var req attackSurfaceRequest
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
	res, err := api.Analyzer.Analyze(r.Context(), task, req.Assets)
	if err != nil {
		status := http.StatusInternalServerError
		if isOutOfScope(err) {
			status = http.StatusForbidden
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func isOutOfScope(err error) bool {
	return err != nil && (contains(err.Error(), ErrOutOfScope.Error()))
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
