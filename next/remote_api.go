package next

import (
	"errors"
	"net/http"
)

// RemoteAPI 暴露的是真实会话生命周期与受限动作，不提供任意代理或凭据读取。
type RemoteAPI struct {
	Manager *RemoteManager
}

func (api *RemoteAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/next/remote/sessions", api.list)
	mux.HandleFunc("POST /api/next/remote/sessions", api.register)
	mux.HandleFunc("GET /api/next/remote/sessions/{id}", api.get)
	mux.HandleFunc("DELETE /api/next/remote/sessions/{id}", api.remove)
	mux.HandleFunc("POST /api/next/remote/reconnect", api.reconnect)
	mux.HandleFunc("POST /api/next/remote/sessions/{id}/ping", api.ping)
	mux.HandleFunc("POST /api/next/remote/sessions/{id}/offline", api.offline)
	mux.HandleFunc("POST /api/next/remote/sessions/{id}/actions", api.run)
	return mux
}

func (api *RemoteAPI) available(w http.ResponseWriter) bool {
	if api == nil || api.Manager == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "远控会话管理器未接线")
		return false
	}
	return true
}

func (api *RemoteAPI) list(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	sessions := api.Manager.List()
	online := 0
	for _, session := range sessions {
		if session.Online {
			online++
		}
	}
	resp := map[string]any{
		"sessions": sessions, "total": len(sessions), "online": online,
	}
	if err := api.Manager.PersistenceError(); err != nil {
		resp["persistence_error"] = err.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (api *RemoteAPI) register(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var input RemoteRegistration
	if !decodeJSON(w, r, &input, 0) {
		return
	}
	session, err := api.Manager.Register(r.Context(), input)
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"session": session})
}

func (api *RemoteAPI) get(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	session, ok := api.Manager.Get(r.PathValue("id"))
	if !ok {
		api.writeError(w, ErrRemoteNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": session})
}

func (api *RemoteAPI) ping(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	session, err := api.Manager.Ping(r.Context(), r.PathValue("id"))
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": session})
}

func (api *RemoteAPI) reconnect(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	// 批量操作逐个记录真实结果；个别远端离线不是整个请求失败，也不影响其他会话。
	writeJSON(w, http.StatusOK, api.Manager.ReconnectOffline(r.Context()))
}

func (api *RemoteAPI) offline(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	id := r.PathValue("id")
	ok, err := api.Manager.DisconnectChecked(id)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "persistence_error", err.Error())
		return
	}
	if !ok {
		api.writeError(w, ErrRemoteNotFound)
		return
	}
	session, _ := api.Manager.Get(id)
	writeJSON(w, http.StatusOK, map[string]any{"session": session})
}

func (api *RemoteAPI) remove(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	id := r.PathValue("id")
	ok, err := api.Manager.DeleteChecked(r.Context(), id)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "credential_cleanup_failed", err.Error())
		return
	}
	if !ok {
		api.writeError(w, ErrRemoteNotFound)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true, "id": id})
}

func (api *RemoteAPI) run(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	// 16 MiB 原始文件的标准 Base64 约 22 MiB，给 JSON 字段和路径留出余量。
	r.Body = http.MaxBytesReader(w, r.Body, 24<<20)
	var input RemoteAction
	if !decodeJSON(w, r, &input, 0) {
		return
	}
	result, session, err := api.Manager.Run(r.Context(), r.PathValue("id"), input)
	if err != nil {
		api.writeError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": result, "session": session})
}

func (api *RemoteAPI) writeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrRemoteNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "远控会话不存在或已移除")
	case errors.Is(err, ErrParamInvalid):
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, ErrRemoteCapacity):
		writeAPIError(w, http.StatusConflict, "capacity", "远控会话已达 256 个上限，请先移除不再使用的会话")
	case errors.Is(err, ErrRemoteOffline):
		writeAPIError(w, http.StatusConflict, "offline", "远控会话已断开，请先 ping 重新探测或重新登记")
	default:
		writeAPIError(w, http.StatusBadGateway, "remote_error", err.Error())
	}
}
