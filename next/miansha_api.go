package next

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"
)

// MianshaAPI exposes the operator control plane and the separately
// bearer-authenticated endpoint enrollment/poll/result protocol. The agent
// handler must be mounted outside the operator JWT middleware; it performs its
// own enrollment-token and per-agent token checks.
type MianshaAPI struct {
	Hub         *MianshaHub
	EnrollToken string
}

func (api *MianshaAPI) available(w http.ResponseWriter) bool {
	if api == nil || api.Hub == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "MianSha 控制面未接线")
		return false
	}
	return true
}

// Handler is the operator-facing API. Mount it under /api/next/miansha.
func (api *MianshaAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/next/miansha/agents", api.listAgents)
	mux.HandleFunc("DELETE /api/next/miansha/agents/{agent_id}", api.revokeAgent)
	mux.HandleFunc("GET /api/next/miansha/commands", api.listCommands)
	mux.HandleFunc("POST /api/next/miansha/commands", api.enqueue)
	mux.HandleFunc("POST /api/next/miansha/commands/cancel", api.cancelCommand)
	mux.HandleFunc("POST /api/next/miansha/commands/retry", api.retryCommand)
	mux.HandleFunc("GET /api/next/miansha/results", api.results)
	return mux
}

// AgentHandler is the endpoint-facing API. It authenticates every poll/result
// request with the per-agent bearer token; registration additionally requires
// the configured enrollment token. Mount it on the raw server mux.
func (api *MianshaAPI) AgentHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/miansha/agent/register", api.agentRegister)
	mux.HandleFunc("POST /api/miansha/agent/poll", api.agentPoll)
	mux.HandleFunc("POST /api/miansha/agent/result", api.agentResult)
	return mux
}

func (api *MianshaAPI) writeHubError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrMianshaUnauthorized):
		writeAPIError(w, http.StatusUnauthorized, "unauthorized", "agent 凭据无效")
	case errors.Is(err, ErrMianshaNotFound):
		writeAPIError(w, http.StatusNotFound, "not_found", "agent 或命令不存在")
	case errors.Is(err, ErrMianshaInvalid):
		writeAPIError(w, http.StatusBadRequest, "invalid_request", err.Error())
	case errors.Is(err, ErrMianshaBusy):
		writeAPIError(w, http.StatusTooManyRequests, "busy", "agent 或待发命令数量已达上限")
	case errors.Is(err, ErrMianshaConflict):
		writeAPIError(w, http.StatusConflict, "conflict", err.Error())
	case errors.Is(err, ErrMianshaTaskCancelled):
		writeAPIError(w, http.StatusConflict, "task_cancelled", "所属任务已取消，不能继续入队或重跑该任务的命令；如需新的操作请显式创建不带原任务归属的新命令")
	default:
		writeAPIError(w, http.StatusInternalServerError, "internal_error", err.Error())
	}
}

func (api *MianshaAPI) listAgents(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	agents := api.Hub.ListAgents()
	online := 0
	for _, a := range agents {
		if a.Online {
			online++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": agents, "total": len(agents), "online": online})
}

func (api *MianshaAPI) revokeAgent(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	agentID := strings.TrimSpace(r.PathValue("agent_id"))
	if agentID == "" {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "agent_id 不能为空")
		return
	}
	summary, err := api.Hub.RevokeAgent(agentID)
	if err != nil {
		api.writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (api *MianshaAPI) enqueue(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 24<<20)
	var req struct {
		AgentID string `json:"agent_id"`
		MianshaCommand
	}
	if !decodeJSON(w, r, &req, 0) {
		return
	}
	cmd, err := api.Hub.Enqueue(strings.TrimSpace(req.AgentID), req.MianshaCommand)
	if err != nil {
		api.writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"command": cmd})
}

func (api *MianshaAPI) listCommands(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	agentID := strings.TrimSpace(r.URL.Query().Get("agent_id"))
	commands, err := api.Hub.ListCommands(agentID)
	if err != nil {
		api.writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent_id": agentID, "commands": commands, "total": len(commands)})
}

type mianshaCommandActionRequest struct {
	AgentID   string `json:"agent_id"`
	CommandID string `json:"command_id"`
}

func (api *MianshaAPI) cancelCommand(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req mianshaCommandActionRequest
	if !decodeJSON(w, r, &req, 0) {
		return
	}
	result, err := api.Hub.CancelCommand(strings.TrimSpace(req.AgentID), strings.TrimSpace(req.CommandID))
	if err != nil {
		api.writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": true, "result": result})
}

func (api *MianshaAPI) retryCommand(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req mianshaCommandActionRequest
	if !decodeJSON(w, r, &req, 0) {
		return
	}
	cmd, err := api.Hub.RetryCommand(strings.TrimSpace(req.AgentID), strings.TrimSpace(req.CommandID))
	if err != nil {
		api.writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"command": cmd})
}

func (api *MianshaAPI) results(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	agentID := strings.TrimSpace(r.URL.Query().Get("agent_id"))
	results, err := api.Hub.Results(agentID)
	if err != nil {
		api.writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agent_id": agentID, "results": results, "total": len(results)})
}

func mianshaBearer(r *http.Request) string {
	scheme, token, ok := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

func mianshaEnrollAllowed(configured, supplied string) bool {
	if configured == "" {
		return false
	}
	a := sha256.Sum256([]byte(configured))
	b := sha256.Sum256([]byte(supplied))
	return subtle.ConstantTimeCompare(a[:], b[:]) == 1
}

func (api *MianshaAPI) agentRegister(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		EnrollToken string `json:"enroll_token"`
		MianshaRegistration
	}
	if !decodeJSON(w, r, &req, 0) {
		return
	}
	if strings.TrimSpace(api.EnrollToken) == "" {
		writeAPIError(w, http.StatusServiceUnavailable, "enrollment_disabled", "未配置 ARTEX_NEXT_MIANSHA_ENROLL_TOKEN，拒绝注册")
		return
	}
	if !mianshaEnrollAllowed(api.EnrollToken, req.EnrollToken) {
		writeAPIError(w, http.StatusForbidden, "forbidden", "注册令牌无效")
		return
	}
	id, token, err := api.Hub.Register(req.MianshaRegistration)
	if err != nil {
		api.writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"agent_id": id, "agent_token": token, "poll_interval_seconds": 2,
	})
}

func (api *MianshaAPI) agentPoll(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		AgentID string `json:"agent_id"`
	}
	if !decodeJSON(w, r, &req, 0) {
		return
	}
	commands, err := api.Hub.Poll(req.AgentID, mianshaBearer(r))
	if err != nil {
		api.writeHubError(w, err)
		return
	}
	if commands == nil {
		commands = []MianshaCommand{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"commands": commands})
}

func (api *MianshaAPI) agentResult(w http.ResponseWriter, r *http.Request) {
	if !api.available(w) {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 24<<20)
	var req struct {
		AgentID string        `json:"agent_id"`
		Result  MianshaResult `json:"result"`
	}
	if !decodeJSON(w, r, &req, 0) {
		return
	}
	if err := api.Hub.SubmitResult(req.AgentID, mianshaBearer(r), req.Result); err != nil {
		api.writeHubError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"accepted": true, "command_id": req.Result.CommandID})
}
