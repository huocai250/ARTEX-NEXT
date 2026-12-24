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
	Coord   *Coordinator
}

type advisorRequest struct {
	TaskID string       `json:"task_id"`
	Input  AdvisorInput `json:"input"`
}

func (api *AdvisorAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/next/advisor", api.advise)
	mux.HandleFunc("GET /api/next/advisor/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subsystem": string(AgentAdvisor), "enabled": api.Advisor.IsEnabled()})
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
	var res *AdviceResult
	if api.Coord != nil {
		input := map[string]any{"objective": req.Input.Objective, "project_id": req.Input.ProjectID}
		if len(req.Input.Entries) > 0 {
			input["entries"] = req.Input.Entries
		}
		if len(req.Input.Findings) > 0 {
			input["findings"] = req.Input.Findings
		}
		if len(req.Input.History) > 0 {
			input["history"] = req.Input.History
		}
		var events []AgentEvent
		events, err = api.Coord.Dispatch(r.Context(), req.TaskID, AgentAdvisor, input)
		if err == nil {
			res = &AdviceResult{}
			for _, ev := range events {
				if rec, ok := ev.Payload["recommendation"].(Recommendation); ok {
					res.Recommendations = append(res.Recommendations, rec)
				}
				if d, ok := ev.Payload["degraded"].(bool); ok {
					res.Degraded = d
				}
			}
		}
	} else {
		res, err = api.Advisor.Advise(r.Context(), task, req.Input)
	}
	if err != nil {
		status := http.StatusInternalServerError
		if isOutOfScope(err) {
			status = http.StatusForbidden
		} else if errors.Is(err, ErrQuotaExceeded) {
			status = http.StatusTooManyRequests
		} else if errors.Is(err, ErrSystemDisabled) {
			status = http.StatusConflict
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}
