// 内网评估独立 API（Phase 6）。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"encoding/json"
	"errors"
	"net/http"
)

// IntranetAPI 提供 POST /api/next/intranet 与健康检查。前端拓扑页 Phase 8 消费。
type IntranetAPI struct {
	Intranet *Intranet
	Tasks    *TaskManager
	Coord    *Coordinator
	Hub      *ContextHub
}

type intranetRequest struct {
	TaskID string        `json:"task_id"`
	Input  IntranetInput `json:"input"`
}

func (api *IntranetAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/next/intranet", api.run)
	mux.HandleFunc("GET /api/next/intranet/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subsystem": string(AgentIntranet)})
	})
	return mux
}

func (api *IntranetAPI) run(w http.ResponseWriter, r *http.Request) {
	var req intranetRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8<<20)).Decode(&req); err != nil {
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
	var res *IntranetResult
	if api.Coord != nil {
		var events []AgentEvent
		events, err = api.Coord.Dispatch(r.Context(), req.TaskID, AgentIntranet,
			map[string]any{"intranet": req.Input})
		if err == nil {
			for _, ev := range events {
				if v, ok := ev.Payload["result"].(*IntranetResult); ok {
					res = v
				}
			}
			if res == nil {
				res = &IntranetResult{}
			}
		}
	} else {
		res, err = api.Intranet.Assess(r.Context(), task, req.Input)
	}
	if err == nil && api.Hub != nil {
		// 内网路径/凭据发现并入共享上下文，供参谋/报告消费。
		api.Hub.Update(r.Context(), req.TaskID, func(sc *SharedContext) {
			sc.Paths = res.Paths
			sc.CredFindings = res.Cred
		})
	}
	if err != nil {
		status := http.StatusInternalServerError
		switch {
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
