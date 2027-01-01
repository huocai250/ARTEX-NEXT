package server

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"

	"github.com/Autumn-27/artex/config"
)

const maxEnvironmentSettingsBody = 1 << 20

// runtimeSettingsSource is the narrow surface needed by the HTTP layer. It is
// implemented by the process-wide config.RuntimeSettings manager.
type runtimeSettingsSource interface {
	View() config.RuntimeSettingsView
	Update(expected uint64, changes map[string]*string) (config.RuntimeSettingsView, error)
}

type environmentSettingsHandler struct {
	source  runtimeSettingsSource
	restart func()
}

func newEnvironmentSettingsHandler(source runtimeSettingsSource, restart func()) http.Handler {
	return &environmentSettingsHandler{source: source, restart: restart}
}

func (s *Server) registerEnvironmentSettingsRoutes(mux *http.ServeMux) {
	var source runtimeSettingsSource
	if active := config.ActiveRuntimeSettings(); active != nil {
		source = active
	}
	handler := newEnvironmentSettingsHandler(source, requestRestart)
	mux.Handle("/api/settings/environment", handler)
	mux.Handle("/api/settings/environment/restart", handler)
}

func (h *environmentSettingsHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case "/api/settings/environment":
		switch r.Method {
		case http.MethodGet:
			h.get(w)
		case http.MethodPut:
			h.put(w, r)
		default:
			w.Header().Set("Allow", "GET, PUT")
			writeErrorEnvelope(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 GET 或 PUT", nil)
		}
	case "/api/settings/environment/restart":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			writeErrorEnvelope(w, http.StatusMethodNotAllowed, "method_not_allowed", "仅支持 POST", nil)
			return
		}
		h.postRestart(w)
	default:
		writeErrorEnvelope(w, http.StatusNotFound, "not_found", "接口不存在", nil)
	}
}

func (h *environmentSettingsHandler) available(w http.ResponseWriter) bool {
	if h.source == nil {
		writeErrorEnvelope(w, http.StatusServiceUnavailable, "settings_unavailable", "运行环境设置尚未完成初始化", nil)
		return false
	}
	return true
}

func (h *environmentSettingsHandler) get(w http.ResponseWriter) {
	if !h.available(w) {
		return
	}
	writeJSON(w, http.StatusOK, h.source.View())
}

type environmentSettingsUpdateRequest struct {
	ExpectedRevision *uint64            `json:"expected_revision"`
	Values           map[string]*string `json:"values"`
}

func (h *environmentSettingsHandler) put(w http.ResponseWriter, r *http.Request) {
	if !h.available(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxEnvironmentSettingsBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	var request environmentSettingsUpdateRequest
	if err := dec.Decode(&request); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErrorEnvelope(w, http.StatusRequestEntityTooLarge, "request_too_large", "请求体过大", nil)
			return
		}
		writeErrorEnvelope(w, http.StatusBadRequest, "invalid_request", "请求 JSON 格式无效或包含未知字段", nil)
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeErrorEnvelope(w, http.StatusBadRequest, "invalid_request", "请求体只能包含一个 JSON 对象", nil)
		return
	}
	if request.ExpectedRevision == nil {
		writeErrorEnvelope(w, http.StatusBadRequest, "invalid_request", "expected_revision 必填，用于防止覆盖其他页面刚保存的修改", nil)
		return
	}
	if request.Values == nil {
		writeErrorEnvelope(w, http.StatusBadRequest, "invalid_request", "values 必须是变量名到字符串或 null 的 JSON 对象", nil)
		return
	}
	if len(request.Values) > 256 {
		writeErrorEnvelope(w, http.StatusBadRequest, "invalid_request", "单次最多修改 256 个变量", nil)
		return
	}
	view, err := h.source.Update(*request.ExpectedRevision, request.Values)
	if err == nil {
		writeJSON(w, http.StatusOK, view)
		return
	}
	var updateErr *config.RuntimeEnvUpdateError
	if errors.As(err, &updateErr) {
		if updateErr.Conflict {
			writeErrorEnvelope(w, http.StatusConflict, "revision_conflict", "设置已被其他页面或进程更新，请刷新后重新确认要修改的值", map[string]any{
				"expected_revision": updateErr.Expected,
				"actual_revision":   updateErr.Actual,
			})
			return
		}
		if len(updateErr.Fields) > 0 {
			writeErrorEnvelope(w, http.StatusBadRequest, "invalid_environment", "部分环境变量未通过校验，本次未保存任何修改", map[string]any{"fields": updateErr.Fields})
			return
		}
	}
	// Persistence failures are logged server-side for diagnosis, but the API
	// never echoes raw filesystem errors or form values.
	log.Printf("[settings] 保存运行环境设置失败: %v", err)
	writeErrorEnvelope(w, http.StatusInternalServerError, "settings_save_failed", "保存运行环境设置失败，未应用本次修改", nil)
}

func (h *environmentSettingsHandler) postRestart(w http.ResponseWriter) {
	if !h.available(w) {
		return
	}
	if h.restart == nil {
		writeErrorEnvelope(w, http.StatusServiceUnavailable, "restart_unavailable", "当前启动方式不支持主动重启，请手动重启 ARTEX 进程", nil)
		return
	}
	// Closing the channel only asks main to exit with the existing supervised
	// restart code. In-flight tasks stop with the process; the UI warns first.
	h.restart()
	writeJSON(w, http.StatusAccepted, map[string]any{"restarting": true})
}
