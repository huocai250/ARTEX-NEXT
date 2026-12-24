// 工具系统独立 API（Phase 7）。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"encoding/json"
	"errors"
	"net/http"
)

// ToolAPI 提供 GET /api/next/tools、POST /api/next/tools/execute、健康检查。
// 前端工具页 Phase 8 消费；执行仍走 ToolSystem 全部门控。
type ToolAPI struct {
	Tools  *ToolSystem
	Tasks  *TaskManager
	Logger *Logger // 注册审计（admin 注册外部二进制必须留痕）
}

type toolExecuteRequest struct {
	TaskID     string         `json:"task_id"`
	Suggestion ToolSuggestion `json:"suggestion"`
}

func (api *ToolAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/next/tools", func(w http.ResponseWriter, r *http.Request) {
		type item struct {
			ToolDef
			Healthy bool   `json:"healthy"`
			Health  string `json:"health"`
		}
		var items []item
		for _, d := range api.Tools.Defs() {
			ok, msg := api.Tools.Health(d.Name)
			items = append(items, item{d, ok, msg})
		}
		writeJSON(w, http.StatusOK, map[string]any{"tools": items})
	})
	mux.HandleFunc("GET /api/next/tools/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "subsystem": "tools", "count": len(api.Tools.Defs())})
	})
	mux.HandleFunc("POST /api/next/tools/execute", api.execute)
	// 扩展注册（admin，requiredRole 已升 admin）：注册外部工具
	// 定义，禁覆盖内置/硬编码目标；解释器类 admin 可注册（第六轮
	// 放宽，风险下限 HIGH/CRITICAL 审批兜底），非 admin 角色
	// （含未注入角色的独立部署直调）走严格口径拒绝解释器。
	mux.HandleFunc("POST /api/next/tools/register", func(w http.ResponseWriter, r *http.Request) {
		var d ToolDef
		if !decodeJSON(w, r, &d, 1<<20) {
			return
		}
		register := api.Tools.RegisterExternalDef
		if RoleFromContext(r.Context()) == RoleAdmin {
			register = api.Tools.RegisterExternalDefAdmin
		}
		if err := register(d); err != nil {
			if api.Logger != nil {
				api.Logger.WithCategory(LogAudit).Warn(r.Context(), "external tool register denied",
					"tool", d.Name, "path", d.Path, "role", string(RoleFromContext(r.Context())),
					"reason", err.Error())
			}
			writeAPIError(w, 400, "bad_request", err.Error())
			return
		}
		if api.Logger != nil {
			api.Logger.WithCategory(LogAudit).Warn(r.Context(), "external tool registered",
				"tool", d.Name, "path", d.Path, "risk", d.Risk.String(),
				"role", string(RoleFromContext(r.Context())))
		}
		ok, note := api.Tools.Health(d.Name)
		effective := d.Risk
		if floor := ExternalToolRiskFloor(d); effective < floor {
			effective = floor // 解释器/ssh 类/无 target 风险下限 HIGH
		}
		writeJSON(w, 201, map[string]any{"ok": true, "name": d.Name, "healthy": ok,
			"health": note, "risk": effective.String()})
	})
	return mux
}

func (api *ToolAPI) execute(w http.ResponseWriter, r *http.Request) {
	var req toolExecuteRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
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
	res, err := api.Tools.ExecuteSuggestion(r.Context(), task, req.Suggestion)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, ErrOutOfScope), errors.Is(err, ErrCriticalOff), errors.Is(err, ErrNotApproved):
			status = http.StatusForbidden
		case errors.Is(err, ErrParamInvalid), errors.Is(err, ErrEvidenceMissing):
			status = http.StatusBadRequest
		case errors.Is(err, ErrToolNotFound):
			status = http.StatusNotFound
		case errors.Is(err, ErrToolUnavailable):
			status = http.StatusServiceUnavailable
		}
		writeJSON(w, status, map[string]any{"error": err.Error(), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}
