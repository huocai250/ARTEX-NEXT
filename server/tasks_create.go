package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"log"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

type createTaskReq struct {
	Schedule             *scheduleRequest `json:"schedule,omitempty"`
	Name                 string           `json:"name,omitempty"` // 可选任务名称;省略/空=未命名
	CategoryID           *int64           `json:"category_id,omitempty"`
	Description          string           `json:"description"`
	Goal                 string           `json:"goal"`
	LLMProfileID         *int64           `json:"llm_profile_id,omitempty"`  // 指定运行本任务的 LLM 配置;省略/null=用激活配置
	LLMProfileIDs        []int64          `json:"llm_profile_ids,omitempty"` // 有序任务级配置链;第一项初始生效
	SourceTaskIDs        []string         `json:"source_task_ids,omitempty"` // 仅直接、只读继承的来源任务
	CompanyIDs           []int64          `json:"company_ids,omitempty"`     // 关联企业范围并快照关联当前企业资产;不复制资产或强制生成意图
	NoResultSeconds      int              `json:"no_result_seconds"`
	NoResultMinFindings  int              `json:"no_result_min_findings"`
	NoResultMinSeverity  string           `json:"no_result_min_severity"`
	TimeoutSeconds       int              `json:"timeout_seconds"`             // 任务级超时(秒);0/省略=不限时
	PlanHeartbeatSeconds int              `json:"plan_heartbeat_seconds"`      // planner 心跳触发间隔(秒);0/省略=默认600(10min);下限=默认=600,低于自动抬到600
	SeedFirstIntent      *bool            `json:"seed_first_intent,omitempty"` // 创建时直接下发一条种子意图(内容=描述+目标),让 worker 免等首轮 planner 直接开跑;省略/null=默认关闭,走标准先规划再执行。显式传 true 才开(CTF 常一 work 解决时可省掉开跑前的 planner 轮)。
	ShareGlobalAssets    bool             `json:"share_global_assets"`
	CoverageEnabled      *bool            `json:"coverage_enabled,omitempty"` // 资产覆盖度功能;省略/null=默认开(true)。false=关闭覆盖度计算/展示/自动累积范围+隐藏 add_task_scope/list_untested_assets。company 关联不受影响。
	Remark               string           `json:"remark,omitempty"`           // 任务备注(最多2000字);空=无
	WorkerCount          int              `json:"worker_count,omitempty"`     // 本任务 Worker 数;0/省略=用全局默认;上限50
	// InterceptRules 任务级资产拦截/允许规则(创建时录入,存 task_intercept_rules,不进全局表)。
	InterceptRules []taskInterceptRuleReq `json:"intercept_rules,omitempty"`
	ProxyRoute     *ProxyRouteInput       `json:"proxy_route,omitempty"` // 任务容器出口代理配置(inherit/direct/pool/proxy)
}

// taskCreateError is a rejected task creation: an HTTP-style status plus a
// message that is safe to show to the caller.
type taskCreateError struct {
	Status int
	Msg    string
	Code   string
	Params map[string]any
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	t, cerr := s.createTaskFromRequest(req)
	if cerr != nil {
		if cerr.Code != "" {
			writeProductError(w, cerr.Status, cerr.Code, cerr.Msg, cerr.Params)
		} else {
			writeErr(w, cerr.Status, cerr.Msg)
		}
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	s.applyTaskProxyDTO(&dto)
	writeJSON(w, 201, dto)
}

// createTaskFromRequest validates a creation request, stores the task and
// launches it. It is the single creation path shared by POST /api/tasks and the
// MCP spawn_task tool, so both apply identical validation.
func (s *Server) createTaskFromRequest(req createTaskReq) (*Task, *taskCreateError) {
	if strings.TrimSpace(req.Description) == "" {
		req.Description = "未命名任务"
	}
	if len(req.LLMProfileIDs) == 0 && req.LLMProfileID != nil {
		req.LLMProfileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		return nil, &taskCreateError{Status: 400, Msg: err.Error()}
	}
	if err := db.NormalizeNoResultOptions(&db.TaskCreateOptions{NoResultSeconds: req.NoResultSeconds, NoResultMinFindings: req.NoResultMinFindings, NoResultMinSeverity: req.NoResultMinSeverity}); err != nil {
		return nil, &taskCreateError{Status: 400, Msg: err.Error()}
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		return nil, &taskCreateError{Status: 400, Msg: fmt.Sprintf("关联任务最多选择 %d 个", db.MaxTaskSourceCount)}
	}
	sourceIDs := make([]int64, 0, len(req.SourceTaskIDs))
	seenSources := map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			return nil, &taskCreateError{Status: 400, Msg: "关联任务 id 无效或重复"}
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			return nil, &taskCreateError{Status: 400, Msg: fmt.Sprintf("关联任务 #%d 不存在", id)}
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		return nil, &taskCreateError{Status: 400, Msg: fmt.Sprintf("关联企业无效：最多选择 %d 个有效企业", db.MaxTaskCompanyCount)}
	}
	req.CompanyIDs = companyIDs
	interceptRules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		return nil, &taskCreateError{Status: 400, Msg: "任务级拦截规则无效：" + err.Error()}
	}
	var schedule *db.TaskScheduleInput
	if req.Schedule != nil {
		input := s.scheduleInput(*req.Schedule, nil)
		input.TaskIDs = nil
		if err := db.ValidateTaskScheduleInput(input); err != nil {
			return nil, &taskCreateError{Status: 400, Msg: err.Error()}
		}
		if err := s.validateScheduleProxy(&input, nil); err != nil {
			if verr, ok := err.(*proxyRouteValidationError); ok {
				return nil, &taskCreateError{Status: 400, Msg: verr.msg, Code: verr.code, Params: verr.params}
			}
			return nil, &taskCreateError{Status: 400, Msg: err.Error()}
		}
		schedule = &input
	}
	var validatedProxy *ProxyRouteInput
	if req.ProxyRoute != nil {
		norm, err := s.validateAndNormalizeProxyRoute(*req.ProxyRoute, nil)
		if err != nil {
			if verr, ok := err.(*proxyRouteValidationError); ok {
				return nil, &taskCreateError{Status: 400, Msg: verr.msg, Code: verr.code, Params: verr.params}
			}
			return nil, &taskCreateError{Status: 400, Msg: "任务代理配置无效：" + err.Error()}
		}
		if norm.Mode != "inherit" {
			validatedProxy = &ProxyRouteInput{
				Mode:        norm.Mode,
				ProxyPoolID: norm.ProxyPoolID,
				ProxyURL:    norm.ProxyURL,
				Note:        norm.Note,
			}
		}
	} else if schedule != nil && schedule.ProxyMode != "" && schedule.ProxyMode != "inherit" {
		validatedProxy = &ProxyRouteInput{
			Mode:        schedule.ProxyMode,
			ProxyPoolID: schedule.ProxyPoolID,
			ProxyURL:    schedule.ProxyURL,
		}
	}
	if validatedProxy != nil && schedule != nil && (schedule.ProxyMode == "" || schedule.ProxyMode == "inherit") {
		schedule.ProxyMode = validatedProxy.Mode
		schedule.ProxyPoolID = validatedProxy.ProxyPoolID
		schedule.ProxyURL = validatedProxy.ProxyURL
	}
	remark, err := normalizeRemark(req.Remark)
	if err != nil {
		return nil, &taskCreateError{Status: 400, Msg: err.Error()}
	}
	if req.WorkerCount < 0 {
		return nil, &taskCreateError{Status: 400, Msg: "Worker 运行数量不能为负数"}
	}
	if req.WorkerCount > db.MaxTaskWorkerCount {
		return nil, &taskCreateError{Status: 400, Msg: fmt.Sprintf("Worker 运行数量最多 %d", db.MaxTaskWorkerCount)}
	}
	t, err := s.m.CreateTaskWithOptions(req.Description, req.Goal, db.TaskCreateOptions{
		Schedule: schedule,
		Name:     strings.TrimSpace(req.Name), CategoryID: req.CategoryID,
		SourceTaskIDs: sourceIDs, CompanyIDs: req.CompanyIDs, LLMProfileIDs: req.LLMProfileIDs,
		NoResultSeconds: req.NoResultSeconds, NoResultMinFindings: req.NoResultMinFindings, NoResultMinSeverity: req.NoResultMinSeverity,
		TimeoutSeconds: req.TimeoutSeconds, PlanHeartbeatSeconds: req.PlanHeartbeatSeconds,
		CoverageEnabled:   req.CoverageEnabled,
		ShareGlobalAssets: req.ShareGlobalAssets,
		Remark:            remark,
		WorkerCount:       req.WorkerCount,
		InterceptRules:    interceptRules,
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
			return nil, &taskCreateError{Status: 400, Msg: "任务分类不存在或无效"}
		}
		if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
			return nil, &taskCreateError{Status: 400, Msg: "关联企业不存在或无效"}
		}
		return nil, &taskCreateError{Status: 500, Msg: err.Error()}
	}
	if newDesc, newGoal, copied := transferDraftUploadsToTask(s.m.dir, t.ID, req.Description, req.Goal); copied > 0 {
		req.Description, req.Goal = newDesc, newGoal
		t.Description, t.Goal = newDesc, newGoal
		if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil && s.m.pg != nil {
			_, _ = s.m.pg.Exec(`UPDATE tasks SET description=$2, goal=$3 WHERE id=$1`, id, newDesc, newGoal)
		}
	}
	if validatedProxy != nil {
		if _, err := s.setContainerProxyRoute("task", t.ID, *validatedProxy); err != nil {
			log.Printf("[task] 新建任务 #%s 应用代理路由失败: %v", t.ID, err)
		}
	}
	log.Printf("[task] 新建任务 #%s «%s» 目标: %s", t.ID, req.Description, req.Goal)
	// 共享的建后流程(seed + 种子意图 + 后台目标分解 + engine.Run),与 spawn_task 复用同一段。
	// launchTask 内部异步,不阻塞 UI —— 目标分解在后台可见地进行。
	if schedule == nil || schedule.StartImmediately {
		s.launchTask(t, req.Description+" "+req.Goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
	} else {
		s.engine.Pause(t.ID, agent.AbortPausedBySchedule)
	}
	return t, nil
}

func (s *Server) validateTaskProfileIDs(ids []int64) error {
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return fmt.Errorf("LLM 配置 id 无效或重复")
		}
		seen[id] = true
		if p, err := s.m.pg.ProfileByID(id); err == nil && p != nil && p.Format == "jev" {
			return db.ErrJevProfileJudgeOnly
		}
		if _, ok := s.loadProfileConfig(id); !ok {
			return fmt.Errorf("LLM 配置 #%d 不存在或未设置 API Key", id)
		}
	}
	return nil
}

func (s *Server) updateTaskLLMProfiles(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// 任何生命周期状态(含终态)都可以改链:任务结束后主 Agent 对话仍走这条链,
	// 模型不可用时不换链就等于把已完成任务的交互一起锁死。
	before := t.llmStateSnapshot()
	var req struct {
		LLMProfileIDs      []int64 `json:"llm_profile_ids"`
		ActiveLLMProfileID *int64  `json:"active_llm_profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	active := int64(0)
	if req.ActiveLLMProfileID != nil {
		active = *req.ActiveLLMProfileID
	}
	reopened, err := s.m.ReplaceTaskLLMProfiles(t.ID, req.LLMProfileIDs, active)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Profile edits affect only subsequent LLM calls. Existing in-flight calls
	// retain their provider. Concurrency reconciliation treats ActiveLLMCalls as a
	// live slot and postpones an unavailable task's pause/queue transition until
	// the call returns; a nudge lets an idle running task resume promptly.
	t.Notify()
	go s.reconcileConcurrency()
	llmState := t.llmStateSnapshot()
	result := map[string]any{
		"id": t.ID, "llm_profile_ids": llmState.ProfileIDs,
		"active_llm_profile_id": llmState.ActiveID,
		"llm_failover_state":    llmState.FailoverState, "reopened_intents": reopened,
	}
	if !sameOptionalID(before.ActiveID, llmState.ActiveID) {
		event := s.emitManualTaskLLMSwitch(t, before.ActiveID, llmState.ActiveID)
		result["switch_event"] = activityDTO(event)
	}
	writeJSON(w, 200, result)
}

var (
	reURL    = regexp.MustCompile(`https?://[^\s'"]+`)
	reIPPort = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?`)
	reDomain = regexp.MustCompile(`\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::(\d{1,5}))?`)
)

// parseTarget extracts a target (scheme, host, port) from free text, supporting
// full URLs, IP[:port] and domain[:port]. ok=false when nothing parseable.
func parseTarget(text string) (scheme, host string, port int, ok bool) {
	text = strings.TrimSpace(text)
	if m := reURL.FindString(text); m != "" {
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			host = strings.ToLower(u.Hostname())
			port = portOr(u.Port(), defaultPort(scheme))
			return scheme, host, port, true
		}
	}
	if m := reIPPort.FindStringSubmatch(text); m != nil {
		host = m[1]
		port = portOr(m[2], 80)
		return schemeForPort(port), host, port, true
	}
	if m := reDomain.FindStringSubmatch(text); m != nil {
		host = strings.ToLower(m[1])
		if m[2] == "" {
			return "https", host, 443, true
		}
		port = portOr(m[2], 443)
		return schemeForPort(port), host, port, true
	}
	return "", "", 0, false
}

func portOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}
func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}
func schemeForPort(p int) string {
	if p == 443 || p == 8443 {
		return "https"
	}
	return "http"
}

// llmHost returns the host of the configured LLM endpoint (to keep it out of scope).
func (s *Server) llmHost() string {
	host, _ := s.llmHostPort()
	return host
}

// llmHostPort returns host and explicit port of the LLM endpoint.
// 网关排除按 host:port 精确匹配：本地 LLM（如 127.0.0.1:18098）
// 不能连带吞掉同主机不同端口的本地靶场目标（如 127.0.0.1:18099）。
func (s *Server) llmHostPort() (string, string) {
	s.cfgMu.Lock()
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if base == "" {
		return "", ""
	}
	if u, err := url.Parse(base); err == nil {
		return strings.ToLower(u.Hostname()), u.Port()
	}
	return "", ""
}

// isLLMGateway 目标是否就是 LLM 网关本身（同 host 且同端口；
// 网关无显式端口时按默认端口口径，调用方传解析后的目标端口）。
func (s *Server) isLLMGateway(host string, port int) bool {
	gw, gwPort := s.llmHostPort()
	if gw == "" || !strings.EqualFold(host, gw) {
		return false
	}
	if gwPort == "" {
		return port == 80 || port == 443 || port == 0
	}
	p, err := strconv.Atoi(gwPort)
	return err == nil && port == p
}

func (s *Server) seed(t *Task, text string) {
	scheme, host, port, ok := parseTarget(text)
	if !ok {
		log.Printf("[seed] task %s: 未能从 %q 解析出目标 host/IP，不创建站点（请手动配置 scope）", t.ID, text)
		return
	}
	// P0-1 guard: never treat the configured LLM gateway as a target.
	if s.isLLMGateway(host, port) {
		log.Printf("[seed] task %s: 目标 %q 是 LLM 网关，拒绝作为渗透目标", t.ID, host)
		return
	}

	u := scheme + "://" + host
	if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
		u += ":" + strconv.Itoa(port)
	}
	var rootID int64
	if as := s.m.Assets(); as != nil {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		if net.ParseIP(host) != nil {
			rootID, _ = as.UpsertIP(db.UpsertIPReq{IP: host, TaskID: taskID})
		} else if scheme == "https" || scheme == "http" {
			rootID, _ = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u, TaskID: taskID})
		} else {
			rootID, _ = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: taskID})
		}
		if rootID > 0 {
			_ = as.SetTaskAssetSource(taskID, rootID, "task", "由任务描述或目标初始化", nil)
		}
	}
	// anchor the seeded assets to this task's begin root as lineage/provenance
	// (the asset graph is global and shared; anchoring no longer gates reads).
	if rootID > 0 {
		if begin, _ := t.Store.OriginFactID(); begin > 0 {
			_ = t.Store.Anchor(begin, rootID)
		}
	}
	log.Printf("[seed] task %s: 目标站点 %s", t.ID, u)
	// 不在这里 Notify:首轮是否触发统一由 engine.Run 的 HasActiveIntent 决定(种子意图任务
	// 跳过首轮)。seed 早于 Run 执行,若在此 Notify 会 buffered 到通道、被 plannerLoop 启动时
	// 消费掉而绕过 Run 的门控 → 种子任务仍误触发首轮。
}

// seedIntentSummary builds the text of the seed intent. The seed exists to start a
// worker without waiting for a planner round, so it has to describe the FIRST
// step, not the objective. With the objective as the task text a worker tries to
// do everything in one run - it scans, downloads, pokes and reports nothing,
// because no step was ever defined. The objective goes in as context, clearly
// marked as such.
func seedIntentSummary(goal, description string) string {
	target := seedTargetHint(goal)
	msg := "起始侦察：先盘点 " + target + " 的攻击面（域名解析、开放端口、HTTP 指纹与技术栈、可见入口），把发现逐条记录为事实，并给出下一步建议。不要试图在这一步完成整个目标。" + "\n" +
		"任务目标（供参考，不要整体执行）：" + goal + "\n" + "任务描述：" + description
	return msg
}

// seedTargetHint pulls the first URL or bare domain out of the goal so the intent
// names a concrete target instead of a pronoun.
func seedTargetHint(goal string) string {
	for _, f := range strings.Fields(goal) {
		c := strings.Trim(f, "，。,.();;:：()[]<>\u0022'")
		c = strings.TrimPrefix(c, "https://")
		c = strings.TrimPrefix(c, "http://")
		if i := strings.IndexAny(c, "/?#"); i > 0 {
			c = c[:i]
		}
		if strings.Contains(c, ".") && !strings.ContainsAny(c, " ") {
			return c
		}
	}
	return "目标"
}

// seedFirstIntent writes ONE open intent (summary = 描述+目标) into the task's
// frontier at creation, so a worker can claim and run it immediately without first
// waiting a planner round. Mirrors a planner top-level intent: it links from the
// origin fact (RelDerivedFrom) so it still traces back to a fact node. Best-effort —
// a failure just falls back to the normal planner-driven flow.
func (s *Server) seedFirstIntent(t *Task) {
	summary := seedIntentSummary(t.Goal, t.Description)
	id, err := t.Store.AddIntent(map[string]any{"summary": summary}, 8, nil, "seed")
	if err != nil {
		log.Printf("[seed] task %s: 下发种子意图失败: %v", t.ID, err)
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	log.Printf("[seed] task %s: 已下发种子意图 #%d", t.ID, id)
}
