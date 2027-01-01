// 第一轮复审 API 补齐（#12/#15/#16/#20/#21/#22）：项目、任务列表/取消、
// 健康深检、按 TaskID 查日志、网关状态/健康、模型启停、请求/错误日志、
// Prompt 调试、报告、发现提取/变化、续跳多轮、流式 SSE。
// 统一错误格式 writeAPIError。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

type RepairAPI struct {
	Tasks       *TaskManager
	Coord       *Coordinator
	Projects    ProjectStore
	Store       *PGStore
	PromptDebug PromptDebugStore
	LLMAdmin    *LLMAdminAPI
	Usage       *UsageTracker
	Tools       *ToolSystem
	Hub         *ContextHub
	Logger      *Logger
}

func (api *RepairAPI) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/next/tasks", api.listTasks)
	mux.HandleFunc("POST /api/next/tasks/{id}/cancel", api.cancelTask)
	mux.HandleFunc("GET /api/next/projects", api.listProjects)
	mux.HandleFunc("POST /api/next/projects", api.createProject)
	mux.HandleFunc("GET /api/next/health/deep", api.healthDeep)
	mux.HandleFunc("GET /api/next/logs", api.logsByTask)
	mux.HandleFunc("GET /api/next/llm/gateways", api.gateways)
	mux.HandleFunc("POST /api/next/llm/gateways/{name}/health", api.gatewayHealth)
	mux.HandleFunc("POST /api/next/llm/models/{id}/toggle", api.modelToggle)
	mux.HandleFunc("GET /api/next/llm/logs", api.llmLogs)
	mux.HandleFunc("GET /api/next/prompt-debug", api.promptDebug)
	mux.HandleFunc("GET /api/next/reports", api.listReports)
	mux.HandleFunc("POST /api/next/reports", api.createReport)
	mux.HandleFunc("POST /api/next/discovery/extract", api.discoveryExtract)
	mux.HandleFunc("POST /api/next/discovery/diff", api.discoveryDiff)
	mux.HandleFunc("POST /api/next/followup/rounds", api.followupRounds)
	mux.HandleFunc("POST /api/next/llm/stream", api.llmStream)
	mux.HandleFunc("GET /api/next/platform", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, CurrentPlatform())
	})
}

func (api *RepairAPI) listTasks(w http.ResponseWriter, r *http.Request) {
	tasks := api.Tasks.List()
	if tasks == nil {
		tasks = []Task{}
	}
	writeJSON(w, 200, map[string]any{"tasks": tasks})
}

func (api *RepairAPI) cancelTask(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := api.Tasks.Cancel(id); err != nil {
		writeAPIError(w, 409, "conflict", err.Error())
		return
	}
	if api.Coord != nil {
		api.Coord.ClearSeen(id)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "state": TaskCancelled})
}

func (api *RepairAPI) listProjects(w http.ResponseWriter, r *http.Request) {
	if api.Projects == nil {
		writeAPIError(w, 503, "unavailable", "项目存储未接线")
		return
	}
	out, err := api.Projects.ListProjects(r.Context())
	if err != nil {
		writeAPIError(w, 500, "internal", err.Error())
		return
	}
	if out == nil {
		out = []Project{}
	}
	writeJSON(w, 200, map[string]any{"projects": out})
}

func (api *RepairAPI) createProject(w http.ResponseWriter, r *http.Request) {
	if api.Projects == nil {
		writeAPIError(w, 503, "unavailable", "项目存储未接线")
		return
	}
	var p Project
	if !decodeJSON(w, r, &p, 1<<20) {
		return
	}
	if err := api.Projects.SaveProject(r.Context(), &p); err != nil {
		writeAPIError(w, 400, "bad_request", err.Error())
		return
	}
	writeJSON(w, 201, p)
}

func (api *RepairAPI) healthDeep(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{"ok": true, "platform": CurrentPlatform()}
	if api.Store != nil {
		if _, err := api.Store.Stats(r.Context()); err != nil {
			out["ok"] = false
			out["store_error"] = Redact(err.Error())
		} else {
			out["store"] = "ok"
		}
	} else {
		out["store"] = "not_wired"
	}
	if api.Tools != nil {
		health := map[string]string{}
		for _, d := range api.Tools.Defs() {
			ok, note := api.Tools.Health(d.Name)
			if ok {
				health[d.Name] = "ok"
			} else {
				health[d.Name] = note
			}
		}
		out["tools"] = health
	}
	if api.LLMAdmin != nil && api.LLMAdmin.CurrentStack() != nil {
		stack := api.LLMAdmin.CurrentStack()
		out["models"] = stack.ModelIDs()
		gws := []map[string]any{}
		for _, g := range stack.Gateways {
			gws = append(gws, g.Snapshot())
		}
		out["gateways"] = gws
	}
	if api.Coord != nil {
		out["agents"] = api.Coord.Registered()
	}
	writeJSON(w, 200, out)
}

// logsByTask 按 TaskID 查执行链（工具执行 + 用量 + 共享历史）。
func (api *RepairAPI) logsByTask(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("task_id")
	if taskID == "" {
		writeAPIError(w, 400, "bad_request", "task_id 必填")
		return
	}
	out := map[string]any{"task_id": taskID}
	if api.Store != nil {
		if execs, err := api.Store.ListToolExecutions(r.Context(), taskID, limitOf(r)); err == nil {
			out["executions"] = execs
		}
		if usage, err := api.Store.UsageSummary(r.Context(), taskID); err == nil {
			out["usage"] = usage
		}
	}
	if api.Hub != nil {
		sc := api.Hub.Get(r.Context(), taskID)
		out["history"] = sc.History
		out["findings"] = sc.Findings
	}
	writeJSON(w, 200, out)
}

func (api *RepairAPI) gateways(w http.ResponseWriter, r *http.Request) {
	if api.LLMAdmin == nil || api.LLMAdmin.CurrentStack() == nil {
		writeAPIError(w, 503, "unavailable", "LLM 栈未接线")
		return
	}
	var out []map[string]any
	for _, g := range api.LLMAdmin.CurrentStack().Gateways {
		out = append(out, g.Snapshot())
	}
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"gateways": out})
}

func (api *RepairAPI) gatewayHealth(w http.ResponseWriter, r *http.Request) {
	if api.LLMAdmin == nil || api.LLMAdmin.CurrentStack() == nil {
		writeAPIError(w, 503, "unavailable", "LLM 栈未接线")
		return
	}
	g, ok := api.LLMAdmin.CurrentStack().Gateways[r.PathValue("name")]
	if !ok {
		writeAPIError(w, 404, "not_found", "网关不存在")
		return
	}
	err := g.CheckHealth(r.Context(), nil)
	writeJSON(w, 200, map[string]any{"gateway": g.Snapshot(), "error": errText(err)})
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return Redact(err.Error())
}

func (api *RepairAPI) modelToggle(w http.ResponseWriter, r *http.Request) {
	if api.LLMAdmin == nil || api.LLMAdmin.CurrentStack() == nil {
		writeAPIError(w, 503, "unavailable", "LLM 栈未接线")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	id := r.PathValue("id")
	stack := api.LLMAdmin.CurrentStack()
	if !stack.Registry.SetEnabled(id, req.Enabled) {
		writeAPIError(w, 404, "not_found", "模型不存在")
		return
	}
	// 同步配置持久化（管理中心启停落库）。
	cfg := stack.Config
	for i := range cfg.Models {
		if cfg.Models[i].ID == id {
			cfg.Models[i].Enabled = req.Enabled
		}
	}
	if api.LLMAdmin.Store != nil {
		_ = api.LLMAdmin.Store.SaveLLMConfig(r.Context(), cfg)
	}
	writeJSON(w, 200, map[string]any{"ok": true, "id": id, "enabled": req.Enabled})
}

func (api *RepairAPI) llmLogs(w http.ResponseWriter, r *http.Request) {
	if api.Usage == nil {
		writeAPIError(w, 503, "unavailable", "用量追踪未接线")
		return
	}
	taskID := r.URL.Query().Get("task_id")
	onlyErrors := r.URL.Query().Get("errors") == "1"
	api.Usage.mu.Lock()
	var out []map[string]any
	for i := len(api.Usage.records) - 1; i >= 0 && len(out) < 200; i-- {
		rec := api.Usage.records[i]
		if taskID != "" && rec.TaskID != taskID {
			continue
		}
		if onlyErrors && rec.Status == "ok" {
			continue
		}
		out = append(out, map[string]any{
			"task_id": rec.TaskID, "purpose": rec.Purpose, "model": rec.Model,
			"provider": rec.Provider, "gateway": rec.Gateway, "status": rec.Status,
			"input_tokens": rec.Usage.InputTokens, "output_tokens": rec.Usage.OutputTokens,
			"cost": rec.Cost, "duration_ms": rec.Duration.Milliseconds(), "at": rec.At,
		})
	}
	api.Usage.mu.Unlock()
	if out == nil {
		out = []map[string]any{}
	}
	writeJSON(w, 200, map[string]any{"logs": out})
}

func (api *RepairAPI) promptDebug(w http.ResponseWriter, r *http.Request) {
	if api.PromptDebug == nil {
		writeAPIError(w, 503, "unavailable", "Prompt 调试存储未接线")
		return
	}
	out, err := api.PromptDebug.ListPromptDebug(r.Context(), r.URL.Query().Get("task_id"), limitOf(r))
	if err != nil {
		writeAPIError(w, 500, "internal", err.Error())
		return
	}
	if out == nil {
		out = []PromptDebugRecord{}
	}
	writeJSON(w, 200, map[string]any{"records": out})
}

func (api *RepairAPI) listReports(w http.ResponseWriter, r *http.Request) {
	if api.Store == nil {
		writeAPIError(w, 503, "unavailable", "报告存储未接线（无 PG）")
		return
	}
	out, err := api.Store.ListReports(r.Context(), r.URL.Query().Get("task_id"), limitOf(r))
	if err != nil {
		writeAPIError(w, 500, "internal", err.Error())
		return
	}
	if out == nil {
		out = []ReportRecord{}
	}
	writeJSON(w, 200, map[string]any{"reports": out})
}

func (api *RepairAPI) createReport(w http.ResponseWriter, r *http.Request) {
	if api.Store == nil {
		writeAPIError(w, 503, "unavailable", "报告存储未接线（无 PG）")
		return
	}
	var rec ReportRecord
	if !decodeJSON(w, r, &rec, 4<<20) {
		return
	}
	if strings.TrimSpace(rec.Content) == "" {
		writeAPIError(w, 400, "bad_request", "报告 content 必填")
		return
	}
	if err := api.Store.SaveReport(r.Context(), &rec); err != nil {
		writeAPIError(w, 500, "internal", err.Error())
		return
	}
	writeJSON(w, 201, rec)
}

func (api *RepairAPI) discoveryExtract(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Scope    Scope  `json:"scope"`
		Evidence string `json:"evidence"`
		Text     string `json:"text"`
	}
	if !decodeJSON(w, r, &req, 4<<20) {
		return
	}
	assets := ExtractDiscovery(req.Scope, req.Evidence, req.Text)
	writeJSON(w, 200, map[string]any{"assets": assets, "fingerprints": FingerprintFromHeaders(map[string]string{})})
}

func (api *RepairAPI) discoveryDiff(w http.ResponseWriter, r *http.Request) {
	var req struct {
		History []Asset `json:"history"`
		Current []Asset `json:"current"`
	}
	if !decodeJSON(w, r, &req, 4<<20) {
		return
	}
	writeJSON(w, 200, map[string]any{"changes": DiffAssets(req.History, req.Current)})
}

func (api *RepairAPI) followupRounds(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID     string `json:"task_id"`
		Objective  string `json:"objective"`
		MaxRounds  int    `json:"max_rounds"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	if api.Coord == nil {
		writeAPIError(w, 503, "unavailable", "Coordinator 未接线")
		return
	}
	// max_rounds / timeout_sec remain accepted for request compatibility,
	// but the loop runs until completion or request cancellation.
	res, err := RunFollowupRounds(r.Context(), api.Coord, req.TaskID, req.Objective, req.MaxRounds, 0)
	if err != nil && res == nil {
		writeAPIError(w, 500, "internal", err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"stages": res.Stages, "stop_note": res.StopNote, "shared": res.Shared,
		"mode": res.Mode, "rounds": res.Rounds, "round_trace": res.RoundTrace,
		"stop_reason": res.StopReason, "achieved": res.Achieved,
		"verified_evidence": res.VerifiedEvidence, "remote_recovery": res.RemoteRecovery,
		"error": errText(err),
	})
}

// llmStream 流式 SSE 生产调用：经 AgentClient 选模型后流式下发。
// 无流式能力的客户端降级为整段返回一个 chunk（明确标注 degraded）。
func (api *RepairAPI) llmStream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Agent    string    `json:"agent"`
		TaskID   string    `json:"task_id"`
		Messages []Message `json:"messages"`
		Tools    []LLMTool `json:"tools,omitempty"`
		Images   []string  `json:"images,omitempty"`
	}
	if !decodeJSON(w, r, &req, 4<<20) {
		return
	}
	if api.LLMAdmin == nil || api.LLMAdmin.CurrentStack() == nil {
		writeAPIError(w, 503, "unavailable", "LLM 栈未接线")
		return
	}
	if len(req.Messages) == 0 {
		writeAPIError(w, 400, "bad_request", "messages 必填")
		return
	}
	kind := AgentKind(req.Agent)
	if kind == "" {
		kind = AgentAdvisor
	}
	client := api.LLMAdmin.CurrentStack().AgentClient(kind)
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeAPIError(w, 500, "internal", "不支持流式响应")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	send := func(v any) {
		raw, _ := json.Marshal(v)
		fmt.Fprintf(w, "data: %s\n\n", raw)
		flusher.Flush()
	}
	llmReq := Request{Messages: req.Messages, TaskID: req.TaskID, Purpose: string(kind), Tools: req.Tools, Images: req.Images}
	if sc, ok := client.(StreamClient); ok {
		err := sc.StreamComplete(r.Context(), llmReq, func(chunk StreamChunk) error {
			send(map[string]any{"text": chunk.Text, "tool_calls": chunk.ToolCalls, "done": chunk.Done})
			return nil
		})
		if err != nil {
			send(map[string]any{"error": Redact(err.Error())})
		}
		return
	}
	resp, err := client.Complete(r.Context(), llmReq)
	if err != nil {
		send(map[string]any{"error": Redact(err.Error())})
		return
	}
	send(map[string]any{"text": resp.Text, "tool_calls": resp.ToolCalls, "done": true, "degraded": "non-streaming client"})
}
