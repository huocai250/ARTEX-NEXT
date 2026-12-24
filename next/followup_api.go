// 自动续跳独立 API handler（Phase 5）。作者：火柴(huocai250)，参考 ARTEX-Pro 接口形态，AGPL-3.0。
package next

import (
	"encoding/json"
	"errors"
	"net/http"
)

// FollowupAPI 提供 POST /api/next/followup、GET 链恢复与健康检查。前端续跳页 Phase 8 消费。
type FollowupAPI struct {
	Followup *Followup
	Tasks    *TaskManager
	Coord    *Coordinator
}

type followupRequest struct {
	TaskID string        `json:"task_id"`
	Input  FollowupInput `json:"input"`
}

func (api *FollowupAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/next/followup", api.run)
	mux.HandleFunc("GET /api/next/followup/chain", api.chain)
	mux.HandleFunc("GET /api/next/followup/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subsystem": string(AgentFollowup), "enabled": api.Followup.IsEnabled()})
	})
	return mux
}

func (api *FollowupAPI) run(w http.ResponseWriter, r *http.Request) {
	var req followupRequest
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
	var res *FollowupResult
	if api.Coord != nil {
		input := map[string]any{
			"objective": req.Input.Objective, "project_id": req.Input.ProjectID,
			"depth": req.Input.Depth,
		}
		if len(req.Input.Results) > 0 {
			input["results"] = req.Input.Results
		}
		if len(req.Input.Findings) > 0 {
			input["findings"] = req.Input.Findings
		}
		if len(req.Input.Advice) > 0 {
			input["advice"] = req.Input.Advice
		}
		if len(req.Input.SeenFingerprints) > 0 {
			input["seen_fingerprints"] = req.Input.SeenFingerprints
		}
		if len(req.Input.History) > 0 {
			input["history"] = req.Input.History
		}
		var events []AgentEvent
		events, err = api.Coord.Dispatch(r.Context(), req.TaskID, AgentFollowup, input)
		if err == nil {
			res = &FollowupResult{Depth: req.Input.Depth}
			for _, ev := range events {
				if t, ok := ev.Payload["task"].(FollowupTask); ok {
					res.Tasks = append(res.Tasks, t)
				}
				if d, ok := ev.Payload["degraded"].(bool); ok {
					res.Degraded = d
				}
			}
		}
	} else {
		res, err = api.Followup.Run(r.Context(), task, req.Input)
	}
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, ErrFollowupDisabled):
			status = http.StatusConflict
		case isOutOfScope(err):
			status = http.StatusForbidden
		case errors.Is(err, ErrQuotaExceeded):
			status = http.StatusTooManyRequests
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// chain 中断恢复：GET /api/next/followup/chain?task_id=...
func (api *FollowupAPI) chain(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("task_id")
	if taskID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "task_id 必填"})
		return
	}
	tasks, fps, err := api.Followup.Resume(r.Context(), taskID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": tasks, "fingerprints": fps})
}
