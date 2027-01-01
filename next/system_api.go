// 系统 API：闭环 pipeline / Evidence/Review/Report / 审批流 / 开关 /
// 紧急停止（V4.0 4.3/5.6-5.8/7.1/7.2）。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"net/http"
	"os"
	"strings"
)

// SystemAPI 聚合跨子系统接口，全部经 Coordinator Dispatch 生产调用。
type SystemAPI struct {
	Coord     *Coordinator
	Tasks     *TaskManager
	Approvals *ApprovalManager
	Tools     *ToolSystem
	Followup  *Followup
	Surface   *AttackSurface // 三大 AI 开关（attack-surface）
	Advisor   *Advisor       // 三大 AI 开关（advisor）
	Hub       *ContextHub
	Logger    *Logger
	Sessions  *SessionManager     // 紧急停止时撤销全部会话/隧道
	Store     *PGStore            // 紧急停止持久化（重启仍停）
	Secrets   WritableSecretStore // 密钥库写入口（nil 用 OSKeyring）
	// DefaultOff 五项开关表（UI 开关/自检明示，全部默认开；
	// CRITICAL 开关已移除，不存在第六项）。server 接线注入
	// 真实状态与切换；为空时按环境变量明示五项且
	// wired=false（不可切换，不假装可控）。其中 session
	// 恒开不可关、tool_exec 只管外部二进制执行器，见
	// DefaultOffSwitches 的 Note。
	DefaultOff []DefaultOffSwitch
	// DiscoveryMaxHosts M1 发现上限 UI 可调接线：Get 读当前值、
	// Set 运行时调整（server 注入，调整后发现开关重开同值）。
	DiscoveryMaxHostsGet func() int
	DiscoveryMaxHostsSet func(int) int
}

// DefaultOffSwitch 五项开关一项：真实状态 + 运行时切换，全部
// 默认开。字段名 DefaultOff 保留兼容既有 API/UI（恒 false）。
type DefaultOffSwitch struct {
	ID         string // tool_exec/session/probe/discovery/egress
	Name       string
	Env        string // 对应环境变量
	DefaultOff bool   // 兼容字段：五项均默认开，恒 false
	// Note 如实说明该开关的实际作用范围（假开关/半开关必须
	// 明示，不让 UI 把它说成总开关）。
	Note    string
	Enabled func() bool
	Toggle  func(on bool) error // nil=不可运行时切换（session 恒开）
}

// DefaultOffSwitches 五项清单（顺序固定，UI/自检同口径），
// 全部默认开。注意两项名实边界：
//   - tool_exec 只控制外部二进制执行器（ExecRunner）；关掉后
//     10 个内置进程内适配器照常执行，不是工具执行总开关。
//   - session 恒开：开关门控已移除，ARTEX_NEXT_SESSION 与
//     UI 切换均无效，状态如实回报恒开且不可切换。
func DefaultOffSwitches() []DefaultOffSwitch {
	return []DefaultOffSwitch{
		{ID: "tool_exec", Name: "外部工具执行器", Env: "ARTEX_NEXT_TOOL_EXEC",
			Note: "只控制外部二进制执行器；关掉后内置进程内适配器照常执行"},
		{ID: "session", Name: "session/隧道", Env: "ARTEX_NEXT_SESSION",
			Note: "恒开，不可关闭（ARTEX_NEXT_SESSION 与运行时切换均无效）"},
		{ID: "probe", Name: "资产探测", Env: "ARTEX_NEXT_PROBE"},
		{ID: "discovery", Name: "内网发现", Env: "ARTEX_NEXT_DISCOVERY"},
		{ID: "egress", Name: "egress 出口代理", Env: "ARTEX_NEXT_EGRESS"},
	}
}

func (api *SystemAPI) Handler() http.Handler {
	mux := http.NewServeMux()
	api.Register(mux)
	return mux
}

func (api *SystemAPI) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/next/pipeline", api.pipeline)
	mux.HandleFunc("POST /api/next/evidence", api.evidence)
	mux.HandleFunc("POST /api/next/review", api.review)
	mux.HandleFunc("POST /api/next/report", api.report)
	mux.HandleFunc("GET /api/next/shared-context", api.sharedContext)
	mux.HandleFunc("GET /api/next/approvals", api.listApprovals)
	mux.HandleFunc("POST /api/next/approvals/{id}/decide", api.decideApproval)
	mux.HandleFunc("POST /api/next/approvals/{id}/execute", api.executeApproval)
	mux.HandleFunc("POST /api/next/followup/enabled", api.followupEnabled)
	mux.HandleFunc("GET /api/next/systems", api.listSystems)
	mux.HandleFunc("POST /api/next/systems/{id}/toggle", api.toggleSystem)
	mux.HandleFunc("POST /api/next/tools/critical", api.toolsCritical)
	mux.HandleFunc("POST /api/next/systems/default-off/{id}/toggle", api.toggleDefaultOff)
	mux.HandleFunc("POST /api/next/systems/discovery-max-hosts", api.setDiscoveryMaxHosts)
	mux.HandleFunc("GET /api/next/approvals/archive", api.exportApprovals)
	mux.HandleFunc("POST /api/next/approvals/archive", api.importApprovals)
	mux.HandleFunc("POST /api/next/cluster/approvals/verify", api.verifyClusterApproval)
	mux.HandleFunc("POST /api/next/secrets", api.setSecret)
	mux.HandleFunc("DELETE /api/next/secrets/{name}", api.deleteSecret)
	mux.HandleFunc("GET /api/next/secrets/{name}/exists", api.secretExists)
	mux.HandleFunc("POST /api/next/emergency-stop", api.emergencyStop)
	mux.HandleFunc("GET /api/next/openapi.yaml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(OpenAPIYAML())
	})
}

func (api *SystemAPI) runningTask(w http.ResponseWriter, taskID string) (*Task, bool) {
	task, err := api.Tasks.Get(taskID)
	if err != nil {
		writeAPIError(w, http.StatusNotFound, "not_found", "任务不存在")
		return nil, false
	}
	if task.State != TaskRunning {
		writeAPIError(w, http.StatusConflict, "conflict", "任务未运行")
		return nil, false
	}
	return task, true
}

func (api *SystemAPI) pipeline(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID    string  `json:"task_id"`
		Objective string  `json:"objective"`
		Assets    []Asset `json:"assets"`
	}
	if !decodeJSON(w, r, &req, 4<<20) {
		return
	}
	if _, ok := api.runningTask(w, req.TaskID); !ok {
		return
	}
	res, err := api.Coord.RunClosedLoop(r.Context(), req.TaskID, req.Objective, req.Assets)
	// 手动推进同样要落定任务状态，否则任务永远停在 running。
	SettleTaskAfterClosedLoop(api.Tasks, req.TaskID, res, err)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"task_id": res.TaskID, "stages": res.Stages, "shared": res.Shared,
			"stop_note": res.StopNote, "error": err.Error(), "code": errorCode(err),
			"stop_reason": res.StopReason, "rounds": res.Rounds,
			"remote_recovery": res.RemoteRecovery,
		})
		return
	}
	// 截断/去重回告：执行结果、去重数与停止说明一并返回，
	// 不静默丢弃流水线产出。pending_approvals 兼容字段恒 0
	// （计划直接执行、从不送审，0 不是"无待审批拦截"）。
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id": res.TaskID, "stages": res.Stages, "shared": res.Shared,
		"executions": res.Executions, "pending_approvals": res.PendingApprovals,
		"deduped": res.Deduped, "stop_note": res.StopNote,
		"mode": res.Mode, "rounds": res.Rounds, "round_trace": res.RoundTrace,
		"stop_reason": res.StopReason, "achieved": res.Achieved,
		"verified_evidence": res.VerifiedEvidence,
		"remote_recovery":   res.RemoteRecovery,
	})
}

func (api *SystemAPI) dispatchSimple(w http.ResponseWriter, r *http.Request, kind AgentKind, input map[string]any, taskID string) {
	if _, ok := api.runningTask(w, taskID); !ok {
		return
	}
	events, err := api.Coord.Dispatch(r.Context(), taskID, kind, input)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, errorCode(err), err.Error())
		return
	}
	// note 事件 payload 即结构化结果。
	for _, ev := range events {
		if ev.Type == "note" {
			writeJSON(w, http.StatusOK, ev.Payload)
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": len(events)})
}

func (api *SystemAPI) evidence(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID   string         `json:"task_id"`
		Entries  []SurfaceEntry `json:"entries"`
		Findings []Finding      `json:"findings"`
	}
	if !decodeJSON(w, r, &req, 4<<20) {
		return
	}
	input := map[string]any{}
	if len(req.Entries) > 0 {
		input["entries"] = req.Entries
	}
	if len(req.Findings) > 0 {
		input["findings"] = req.Findings
	}
	api.dispatchSimple(w, r, AgentEvidence, input, req.TaskID)
}

func (api *SystemAPI) review(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID string           `json:"task_id"`
		Advice []Recommendation `json:"advice"`
	}
	if !decodeJSON(w, r, &req, 4<<20) {
		return
	}
	input := map[string]any{}
	if len(req.Advice) > 0 {
		input["advice"] = req.Advice
	}
	api.dispatchSimple(w, r, AgentReview, input, req.TaskID)
}

func (api *SystemAPI) report(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID string `json:"task_id"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	api.dispatchSimple(w, r, AgentReport, map[string]any{}, req.TaskID)
}

func (api *SystemAPI) sharedContext(w http.ResponseWriter, r *http.Request) {
	taskID := r.URL.Query().Get("task_id")
	if taskID == "" || api.Hub == nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "task_id 必填")
		return
	}
	writeJSON(w, http.StatusOK, api.Hub.Get(r.Context(), taskID))
}

func (api *SystemAPI) listApprovals(w http.ResponseWriter, r *http.Request) {
	if api.Approvals == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "审批未接线")
		return
	}
	out := api.Approvals.List(r.Context(), r.URL.Query().Get("task_id"), r.URL.Query().Get("status"))
	if out == nil {
		out = []Approval{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"approvals": out})
}

func (api *SystemAPI) decideApproval(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Approve   bool   `json:"approve"`
		DecidedBy string `json:"decided_by"`
		Reason    string `json:"reason"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	if strings.TrimSpace(req.DecidedBy) == "" {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "decided_by 必填（审批人）")
		return
	}
	a, err := api.Approvals.Decide(r.Context(), r.PathValue("id"), req.Approve, req.DecidedBy, req.Reason)
	if err != nil {
		status := http.StatusInternalServerError
		if err == ErrApprovalNotFound {
			status = http.StatusNotFound
		} else if err == ErrApprovalDecided {
			status = http.StatusConflict
		}
		writeAPIError(w, status, errorCode(err), err.Error())
		return
	}
	writeJSON(w, http.StatusOK, a)
}

// executeApproval 批准后执行流转：仅 approved 可执行，执行走工具参数校验后直接运行（无范围/审批门控）。
func (api *SystemAPI) executeApproval(w http.ResponseWriter, r *http.Request) {
	a, err := api.Approvals.Get(r.PathValue("id"))
	if err != nil {
		// 重启后内存为空时从落库回填。
		_ = api.Approvals.List(r.Context(), "", "")
		a, err = api.Approvals.Get(r.PathValue("id"))
		if err != nil {
			writeAPIError(w, http.StatusNotFound, "not_found", "审批记录不存在")
			return
		}
	}
	if a.Status != "approved" {
		writeAPIError(w, http.StatusConflict, "conflict", "审批状态 "+a.Status+" 不可执行（须先批准）")
		return
	}
	if a.Plan == nil || a.Plan.Tool == "" {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "批准计划无工具，不可自动执行")
		return
	}
	task, ok := api.runningTask(w, a.TaskID)
	if !ok {
		return
	}
	res, err := api.Tools.ExecuteApprovedPlan(r.Context(), task, *a.Plan, "approval", a.ID)
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{
			"error": err.Error(), "code": errorCode(err), "result": res})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// systemSwitch 三大 AI 开关表：id -> (读, 写)。未接线子系统返回 nil。
func (api *SystemAPI) systemSwitch(id string) (get func() bool, set func(bool)) {
	switch id {
	case string(AgentAttackSurface):
		if api.Surface != nil {
			return api.Surface.IsEnabled, api.Surface.SetEnabled
		}
	case string(AgentAdvisor):
		if api.Advisor != nil {
			return api.Advisor.IsEnabled, api.Advisor.SetEnabled
		}
	case string(AgentFollowup):
		if api.Followup != nil {
			return api.Followup.IsEnabled, api.Followup.SetEnabled
		}
	}
	return nil, nil
}

// listSystems 三大 AI 开关当前状态（前端 AI 控制中心读真实状态，不靠默认猜）。
func (api *SystemAPI) listSystems(w http.ResponseWriter, r *http.Request) {
	type item struct {
		ID      string `json:"id"`
		Enabled bool   `json:"enabled"`
		Wired   bool   `json:"wired"`
	}
	items := []item{}
	for _, id := range []string{string(AgentAttackSurface), string(AgentAdvisor), string(AgentFollowup)} {
		get, _ := api.systemSwitch(id)
		it := item{ID: id, Wired: get != nil}
		if get != nil {
			it.Enabled = get()
		}
		items = append(items, it)
	}
	// 开关 UI 状态：session/followup 状态（critical 与 emergency 已移除）。
	extra := map[string]any{
		"session_enabled":  api.Sessions != nil && api.Sessions.Enabled(),
		"followup_enabled": api.Followup != nil && api.Followup.IsEnabled(),
	}
	// 五项开关明示：真实状态/环境变量/可切换/作用范围说明，
	// UI 与自检同读。session 恒开且 toggleable=false；
	// tool_exec 的 note 说明它只管外部二进制执行器。
	type offItem struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Env        string `json:"env"`
		Enabled    bool   `json:"enabled"`
		DefaultOff bool   `json:"default_off"`
		Wired      bool   `json:"wired"`
		Toggleable bool   `json:"toggleable"`
		Note       string `json:"note,omitempty"`
	}
	switches := api.DefaultOff
	if len(switches) == 0 {
		switches = DefaultOffSwitches()
	}
	offItems := []offItem{}
	for _, sw := range switches {
		it := offItem{ID: sw.ID, Name: sw.Name, Env: sw.Env,
			DefaultOff: sw.DefaultOff, Wired: sw.Enabled != nil,
			Toggleable: sw.Toggle != nil, Note: sw.Note}
		if sw.Enabled != nil {
			it.Enabled = sw.Enabled()
		} else if sw.ID == "session" {
			it.Enabled = true // 恒开：未接线时也不按环境变量假报可关
		} else if sw.DefaultOff {
			it.Enabled = envOn(os.Getenv(sw.Env))
		} else {
			it.Enabled = envDefaultOn(os.Getenv(sw.Env))
		}
		offItems = append(offItems, it)
	}
	discMax := DiscoveryMaxHostsFromEnv(os.Getenv)
	if api.DiscoveryMaxHostsGet != nil {
		discMax = api.DiscoveryMaxHostsGet()
	}
	writeJSON(w, http.StatusOK, map[string]any{"systems": items,
		"switches": extra, "default_off": offItems,
		"discovery_max_hosts":     discMax,
		"discovery_max_hosts_env": "ARTEX_NEXT_DISCOVERY_MAX_HOSTS"})
}

// toggleDefaultOff 五项开关运行时切换（admin，requiredRole 强制）：
// 未接线/不可切换明确 409 并说明原因，不假装已切换。
func (api *SystemAPI) toggleDefaultOff(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var target *DefaultOffSwitch
	for i := range api.DefaultOff {
		if api.DefaultOff[i].ID == id {
			target = &api.DefaultOff[i]
		}
	}
	if target == nil {
		writeAPIError(w, http.StatusNotFound, "not_found", "开关 "+id+" 不存在或未接线")
		return
	}
	if target.Toggle == nil {
		msg := "开关 " + id + " 不可运行时切换（改环境变量 " + target.Env + " 后重启）"
		if target.Note != "" {
			msg = "开关 " + id + " 不可运行时切换：" + target.Note
		}
		writeAPIError(w, http.StatusConflict, "conflict", msg)
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	if err := target.Toggle(req.Enabled); err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal", err.Error())
		return
	}
	enabled := req.Enabled
	if target.Enabled != nil {
		enabled = target.Enabled()
	}
	if api.Logger != nil {
		api.Logger.WithCategory(LogAudit).Warn(r.Context(),
			"default-off switch toggled", "id", id, "enabled", enabled)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id,
		"enabled": enabled, "default_off": target.DefaultOff, "env": target.Env,
		"note": target.Note})
}

// toggleSystem 三大 AI 开关：POST {enabled} -> {id, enabled}。关闭后对应
// 子系统 Analyze/Advise/Run 直接拒绝（ErrSystemDisabled/ErrFollowupDisabled）。
func (api *SystemAPI) toggleSystem(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	get, set := api.systemSwitch(id)
	if set == nil {
		writeAPIError(w, http.StatusNotFound, "not_found", "子系统 "+id+" 不存在或未接线")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	set(req.Enabled)
	if api.Logger != nil {
		api.Logger.WithCategory(LogAudit).Warn(r.Context(), "ai system toggled", "id", id, "enabled", req.Enabled)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "id": id, "enabled": get()})
}

func (api *SystemAPI) followupEnabled(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	api.Followup.SetEnabled(req.Enabled)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": api.Followup.IsEnabled()})
}

func (api *SystemAPI) toolsCritical(w http.ResponseWriter, r *http.Request) {
	writeAPIError(w, http.StatusGone, "gone", "CRITICAL 开关已移除")
}

func (api *SystemAPI) emergencyStop(w http.ResponseWriter, r *http.Request) {
	writeAPIError(w, http.StatusGone, "gone", "紧急停止已移除")
}

// setDiscoveryMaxHosts M1：UI 调发现上限（admin）。未接线 409。
func (api *SystemAPI) setDiscoveryMaxHosts(w http.ResponseWriter, r *http.Request) {
	if api.DiscoveryMaxHostsSet == nil {
		writeAPIError(w, http.StatusConflict, "conflict",
			"发现上限未接线（改 ARTEX_NEXT_DISCOVERY_MAX_HOSTS 后重启）")
		return
	}
	var req struct {
		MaxHosts int `json:"max_hosts"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	if req.MaxHosts <= 0 {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "max_hosts 须为正整数")
		return
	}
	got := api.DiscoveryMaxHostsSet(ClampDiscoveryMaxHosts(req.MaxHosts))
	if api.Logger != nil {
		api.Logger.WithCategory(LogAudit).Warn(r.Context(),
			"discovery max hosts set", "max_hosts", got)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "discovery_max_hosts": got})
}

// exportApprovals 低项：批准档案导出（迁移用，无凭据值）。
func (api *SystemAPI) exportApprovals(w http.ResponseWriter, r *http.Request) {
	if api.Approvals == nil {
		writeAPIError(w, http.StatusConflict, "conflict", "审批器未接线")
		return
	}
	writeJSON(w, http.StatusOK, api.Approvals.ExportApprovals(r.Context()))
}

// importApprovals 低项：批准档案导入（不复活已消费/过期批准）。
func (api *SystemAPI) importApprovals(w http.ResponseWriter, r *http.Request) {
	if api.Approvals == nil {
		writeAPIError(w, http.StatusConflict, "conflict", "审批器未接线")
		return
	}
	var arc ApprovalArchive
	if !decodeJSON(w, r, &arc, 16<<20) {
		return
	}
	imported, skipped, err := api.Approvals.ImportApprovals(r.Context(), arc)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true,
		"imported": imported, "skipped": skipped})
}
