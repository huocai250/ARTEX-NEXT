// ARTEX NEXT 生产接线（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0）
// next/ 子系统挂入旧 server mux：与旧 API 同走 requireAuth JWT 鉴权，
// 单管理员映射 admin 角色；/api/next/v1/* 与 /api/next/* 等价。
// LLM 多供应商/多网关/多模型经 next.LLMStack 接线（默认 DeepSeek V4.1
// Flash 配置，Key 只存环境变量名），旧 llmpool 作兜底故障转移。
package server

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/artex/internal/toolguard"
	"github.com/Autumn-27/artex/next"
)

type nextSystem struct {
	store     *next.PGStore
	tasks     *next.TaskManager
	coord     *next.Coordinator
	tools     *next.ToolSystem
	llmAdmin  *next.LLMAdminAPI
	hub       *next.ContextHub
	approvals *next.ApprovalManager
	sessions  *next.SessionManager
	followup  *next.Followup
	cluster   *next.ClusterRegistry
	queue     *next.ClusterQueue
	projects  next.ProjectStore
	logger    *next.Logger
	unified   *next.UnifiedTasks
	egress    *next.EgressProxy
	strategy  *next.StrategyAgent
	autoMu    sync.Mutex
	auto      map[int64]autoPipelineStatus
	// 任务目标自动授权：Scope 缓存 + 已授权 egress 白名单（egress
	// 后启动时并入，不必手填 .env）。
	scopeMu        sync.Mutex
	scopeCache     map[int64]cachedTaskScope
	egressAllowMu  sync.Mutex
	egressAllowAdd []string
}

type cachedTaskScope struct {
	scope next.Scope
	at    time.Time
}

// registerNextRoutes 构建 next 子系统并注册 /api/next/* 到主 mux。
func (s *Server) registerNextRoutes(mux *http.ServeMux) {
	logger := next.NewLogger(slog.LevelInfo)
	if logPath := os.Getenv("ARTEX_NEXT_LOG_FILE"); logPath != "" {
		if fl, err := next.NewFileLogger(logPath, slog.LevelInfo, 10<<20, 5); err == nil {
			logger = fl
			log.Printf("[next] 文件日志轮转已启用: %s", logPath)
		} else {
			log.Printf("[next] 文件日志启用失败（用 stderr）: %v", err)
		}
	}
	var store *next.PGStore
	if s.m != nil && s.m.pg != nil && s.m.pg.DB != nil {
		store = next.NewPGStore(s.m.pg.DB)
	}
	var taskStore next.TaskStore
	var quota next.QuotaStore
	if store != nil {
		taskStore = store
		quota = store
	}
	tasks := next.NewTaskManager(taskStore)

	prompts := next.NewPromptManager()
	prompts.RegisterDefaults()
	if dir, err := next.LoadPromptsFromDirs(prompts, next.PromptDirCandidates()); err != nil {
		log.Printf("[next] prompts 目录未加载（用内置模板）: %v", err)
	} else {
		log.Printf("[next] prompts 已加载: %s (%v)", dir, prompts.Names())
	}

	var approvalStore next.ApprovalStore
	var sharedStore next.SharedStore
	if store != nil {
		approvalStore = store
		sharedStore = store
	}
	approvals := next.NewApprovalManager(approvalStore)
	approvals.Logger = logger
	hub := next.NewContextHub(sharedStore)

	// 执行模式：审批模式（默认）/ 范围内自动执行（HIGH 范围内自动批准，
	// CRITICAL 始终人工）。后端统一实例，三大 AI/内网/工具/旧路径共用。
	execMode := next.ExecutionModeFromEnv(os.Getenv)
	execMode.Logger = logger
	if execMode.Mode() == next.ModeScopedAuto {
		log.Printf("[next] 执行模式=范围内自动执行（HIGH 范围内自动批准，CRITICAL 仍人工审批）")
	}
	reg := next.NewToolRegistry()
	reg.Approver = approvals.Approver()
	reg.Mode = execMode
	// CRITICAL 共享开关：工具/session/legacy 同源，API 切换一处全生效。
	criticalSwitch := next.NewCriticalSwitch(envOn(os.Getenv("ARTEX_NEXT_ENABLE_CRITICAL")))
	reg.Critical = criticalSwitch
	reg.EnableCritical = criticalSwitch.Enabled()
	if criticalSwitch.Enabled() {
		log.Printf("[next] CRITICAL 已显式开启（工具/session/横向/旧路径统一口径，仍须审批）")
	}
	tools := next.NewToolSystem(reg)
	tools.MaxOutput = next.ToolMaxOutputFromEnv(os.Getenv) // 第十二轮上限可配
	tools.Logger = logger
	tools.Approvals = approvals
	if store != nil {
		tools.Audit = store
	}
	if err := tools.RegisterBuiltinsFromEnv(os.Getenv); err != nil {
		log.Printf("[next] register builtin tools: %v", err)
	}
	if names, err := next.LoadToolPluginsFromDir(os.Getenv("ARTEX_NEXT_TOOL_PLUGINS_DIR"), tools); err != nil {
		log.Printf("[next] 工具插件加载失败: %v", err)
	} else if len(names) > 0 {
		log.Printf("[next] 工具插件已注册: %v", names)
	}
	if next.ExecEnabledFromEnv(os.Getenv) {
		tools.Runner = next.ExecRunner{}
		log.Printf("[next] 真实工具执行器已开启（仍受范围/审批/CRITICAL 门控）")
	}

	if kinds, err := next.LoadProviderPluginsFromDir(os.Getenv("ARTEX_NEXT_PROVIDER_PLUGINS_DIR")); err != nil {
		log.Printf("[next] Provider 插件加载失败: %v", err)
	} else if len(kinds) > 0 {
		log.Printf("[next] Provider 插件已注册: %v", kinds)
	}
	usage := next.NewUsageTracker()
	usage.Logger = logger
	if store != nil {
		usage.Sink = store.SaveUsage
	}
	fallback := nextLLMAdapter{s: s, usage: usage, logger: logger}
	cfg := next.DefaultLLMConfig(os.Getenv)
	var configStore next.LLMConfigStore = &next.MemoryLLMConfigStore{}
	if store != nil {
		configStore = store
		if saved, ok, err := store.LoadLLMConfig(context.Background()); err != nil {
			log.Printf("[next] LLM 配置读取失败（用默认配置）: %v", err)
		} else if ok {
			cfg = saved
			log.Printf("[next] LLM 配置已从落库加载: %d providers, %d models", len(cfg.Providers), len(cfg.Models))
		}
	}
	stack, err := next.BuildLLMStack(cfg, usage, logger, fallback)
	if err != nil {
		log.Printf("[next] LLM 栈构建失败（降级默认配置）: %v", err)
		stack, _ = next.BuildLLMStack(next.DefaultLLMConfig(os.Getenv), usage, logger, fallback)
	}
	if stack != nil {
		stack.TaskResolver = tasks.Get // 任务 Quota/ProjectID 预算来源
	}
	// 子系统配额上限可配（不硬编码覆盖部署方设置）。
	quotaLimit := 100
	if v := os.Getenv("ARTEX_NEXT_QUOTA_LIMIT"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			quotaLimit = n
		}
	}

	surface := &next.AttackSurface{
		Quota: quota, QuotaLimit: quotaLimit, Prompts: prompts, Logger: logger,
		Probe: next.DefaultProbe, ProbeEnabled: next.ProbeEnabledFromEnv(os.Getenv),
	}
	if v := os.Getenv("ARTEX_NEXT_MAX_ASSETS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			surface.MaxAssets = n
		}
	}
	advisor := &next.Advisor{Tools: reg, Quota: quota, QuotaLimit: quotaLimit, Prompts: prompts, Logger: logger,
		MaxAdvice: next.MaxAdviceFromEnv(os.Getenv)}
	followup := &next.Followup{Tools: reg, Quota: quota, QuotaLimit: quotaLimit, Prompts: prompts, Logger: logger,
		MaxDepth:  next.FollowupMaxDepthFromEnv(os.Getenv),
		MaxPerRun: next.MaxFollowupPerRunFromEnv(os.Getenv)} // 续跳深度/单轮上限可配
	// 三大 AI 默认开启（第六轮放宽）；ARTEX_NEXT_FOLLOWUP=off/false/0/no 显式关闭。
	if envOff(os.Getenv("ARTEX_NEXT_FOLLOWUP")) {
		followup.SetEnabled(false)
		log.Printf("[next] 自动续跳已关闭（环境变量）")
	}
	intranet := &next.Intranet{Quota: quota, QuotaLimit: quotaLimit, Prompts: prompts, Logger: logger}
	// M1：发现上限 env/UI 可调（默认 256）。
	discoveryMaxHosts := next.DiscoveryMaxHostsFromEnv(os.Getenv)
	if next.DiscoveryEnabledFromEnv(os.Getenv) {
		intranet.Discover = next.IntranetDiscoverFromScope(discoveryMaxHosts)
		log.Printf("[next] 内网发现已开启（授权范围+限速门控，上限 %d）", discoveryMaxHosts)
	}
	strategy := &next.StrategyAgent{Tools: reg, Prompts: prompts, Logger: logger, Quota: quota, QuotaLimit: quotaLimit, ToolExec: tools}
	evidence := &next.EvidenceAgent{Prompts: prompts, Logger: logger, Quota: quota, QuotaLimit: quotaLimit}
	review := &next.ReviewAgent{Prompts: prompts, Logger: logger, Tools: reg}
	report := &next.ReportAgent{Prompts: prompts, Logger: logger}
	if store != nil {
		surface.Store = store
		advisor.Store = store
		followup.Store = store
		intranet.Store = store
	}
	applyStack := func(st *next.LLMStack) {
		if st == nil {
			return
		}
		surface.LLM = st.AgentClient(next.AgentAttackSurface)
		advisor.LLM = st.AgentClient(next.AgentAdvisor)
		followup.LLM = st.AgentClient(next.AgentFollowup)
		strategy.LLM = st.AgentClient(next.AgentStrategy)
		intranet.LLM = st.AgentClient(next.AgentIntranet)
		evidence.LLM = st.AgentClient(next.AgentEvidence)
		review.LLM = st.AgentClient(next.AgentReview)
		report.LLM = st.AgentClient(next.AgentReport)
	}
	applyStack(stack)
	llmAdmin := &next.LLMAdminAPI{
		Stack: stack, Store: configStore, Usage: usage, Logger: logger,
		Fallback: fallback, OnChange: applyStack,
		OnSave: s.syncProfilesFromNext,    // 管理中心→模型接入回写
		OnGet:  s.syncNextLLMFromProfiles, // 读配置前先镜像激活状态，默认模型不显示旧值
	}
	s.nextLLMAdmin = llmAdmin
	s.installProfileKeyResolver() // profile:<id> Key 引用解析
	s.syncNextLLMFromProfiles()   // 启动即镜像模型接入（统一数据源）

	unified := next.NewUnifiedTasks(tasks)
	if store != nil {
		unified.Persist = func(legacyID, nextID string) error {
			return store.SaveUnifiedMapping(context.Background(), legacyID, nextID)
		}
		if mappings, err := store.LoadUnifiedMappings(context.Background()); err == nil && len(mappings) > 0 {
			unified.Restore(mappings)
			log.Printf("[next] 统一任务映射已恢复 %d 条", len(mappings))
		}
	}
	coord := next.NewCoordinator(tasks)
	coord.Hub = hub
	coord.Approvals = approvals
	coord.Logger = logger
	coord.Mode = execMode
	coord.Tools = tools // RunPipeline LOW/MEDIUM 计划自动真执行（H2）
	writeback := &legacyWriteback{s: s, unified: unified}
	if store != nil {
		coord.Sink = next.CoordinatorSink(store.SaveEvent, writeback)
	} else {
		coord.Sink = next.CoordinatorSink(nil, writeback)
	}
	_ = coord.Register(next.AgentAttackSurface, surface.Handler())
	_ = coord.Register(next.AgentAdvisor, advisor.Handler())
	_ = coord.Register(next.AgentStrategy, strategy.Handler())
	_ = coord.Register(next.AgentFollowup, followup.Handler())
	_ = coord.Register(next.AgentIntranet, intranet.Handler())
	_ = coord.Register(next.AgentEvidence, evidence.Handler())
	_ = coord.Register(next.AgentReview, review.Handler())
	_ = coord.Register(next.AgentReport, report.Handler())
	// 旧 Planner 引用：旧 Planner 为探索事件驱动（agent.Planner），此处以
	// 参谋策略 handler 承接 planner kind，共享上下文/findings 自动喂入；
	// 旧探索 intent 仍由旧 Planner 生成（统一任务映射见 UnifiedTasks）。
	_ = coord.Register(next.AgentPlanner, strategy.Handler())
	// 横向验证执行器：真实受控验证（TCP 可达+横幅），不再是桩（H3）。
	next.LateralExecutor = next.DefaultLateralExecutor

	sessions := next.NewSessionManager(next.SessionConfig{
		Enabled:         !envOff(os.Getenv("ARTEX_NEXT_SESSION")), // 第九轮 M2 默认开，=off 显式关
		Approver:        approvals.Approver(),
		Dialer:          next.DefaultDialer,
		Critical:        criticalSwitch,
		Approvals:       approvals,
		LateralExecutor: next.DefaultLateralExecutor,
		ScopeResolver: func(taskID string) (next.Scope, bool) {
			task, err := tasks.Get(taskID)
			if err != nil {
				return next.Scope{}, false
			}
			return task.Scope, true
		},
		Audit: func(ev next.SessionAuditEvent) {
			logger.WithCategory(next.LogAudit).Info(context.Background(),
				"session audit", "action", ev.Action, "outcome", ev.Outcome,
				"session_id", ev.SessionID, "target", ev.Target, "risk", ev.Risk)
		},
	})

	// 集群注册表：Worker 经 X-Cluster-Token 注册/心跳（ARTEX_CLUSTER_TOKEN，
	// 与 deploy/worker-entrypoint.sh、HYBRID-DISTRIBUTED.md 约定一致）；
	// 未设 token 时集群 API 只走 JWT 登录鉴权。
	cluster := next.NewClusterRegistry()
	cluster.AuthToken = os.Getenv("ARTEX_CLUSTER_TOKEN")
	cluster.Audit = func(ev next.ClusterAuditEvent) {
		logger.WithCategory(next.LogAudit).Info(context.Background(),
			"cluster audit", "type", ev.Type, "node_id", ev.NodeID, "task_id", ev.TaskID)
	}

	queue := next.NewClusterQueue(cluster)
	if store != nil {
		queue.Store = store
		if n, err := queue.Restore(context.Background()); err != nil {
			log.Printf("[next] 集群队列恢复失败: %v", err)
		} else if n > 0 {
			log.Printf("[next] 集群队列已恢复 %d 条任务", n)
		}
	}
	var projects next.ProjectStore = next.NewMemoryProjectStore()
	var promptDebug next.PromptDebugStore = &next.MemoryPromptDebugStore{}
	if store != nil {
		projects = store
		promptDebug = store
		if n, err := store.LoadEmergencyStops(context.Background()); err == nil && n > 0 {
			log.Printf("[next] 已恢复 %d 条紧急停止", n)
		}
	}
	// 旧执行路径安全门：Bash/自定义工具/MCP/WebFetch 经 Scope/紧急
	// 停止/CRITICAL 审批；网络相关解释器/脚本与跟随重定向须真实出口
	// 管控（第四轮 H2）：显式声明 ARTEX_NEXT_LEGACY_CONTAINED=on
	// （宿主机防火墙只放行授权范围），或 Docker 沙箱+透明网关实际
	// 运行（嵌入式网关在位或外部网关 90s 内有心跳）。仅 egress 环境
	// 代理不算——raw socket 可绕，用户 globalProxy 还会覆盖它。
	var egressProxy *next.EgressProxy
	legacyGate := &next.LegacyGate{
		Scope: next.ScopeFromEnv(os.Getenv), Critical: criticalSwitch,
		Approvals: approvals, Mode: execMode, Logger: logger,
		Strict:    envOn(os.Getenv("ARTEX_NEXT_LEGACY_GATE_STRICT")),
		Contained: s.legacyContained,
		// 任务目标即授权范围：执行 ctx 带 TaskID 时自动解析该任务
		// 目标为 Scope（并加入 egress 白名单），不必手填 .env。
		ScopeResolver: s.taskGateScope,
	}
	toolguard.SetGate(func(ctx context.Context, kind, detail string) error {
		if wd := toolguard.WorkDirFrom(ctx); wd != "" {
			ctx = next.WithLegacyWorkDir(ctx, wd)
		}
		return legacyGate.Check(ctx, kind, detail)
	})
	toolguard.SetInflightRegistrar(next.RegisterInflight)
	// egress 接主链路（H5）：固定监听地址，白名单=Scope 域名/主机/CIDR，
	// 黑名单=Scope 排除名单，上游可配；启动后注入 Manager 流量路由
	// （capture 关时 agent 直连 egress，capture 开时作 MITM 上游）。
	// egress 可经 UI 开关运行时启停（start/stop 同口径注入/
	// 清除 Manager 路由）；第九轮 M2 默认开（=off 显式关），
	// 白名单为空时代理全拒，不产生未授权出口。
	startEgress := func() error {
		if egressProxy != nil {
			return nil
		}
		allow := append(append([]string{}, legacyGate.Scope.Hosts...), legacyGate.Scope.CIDRs...)
		for _, d := range legacyGate.Scope.Domains {
			// 第九轮 L1：裸域含基域+子域（补 base+"*.base"），
			// 通配条目只含真子域（只补 "*.base"，不放基域）。
			base, wild := next.DomainEntryParts(d)
			if wild {
				allow = append(allow, "*."+base)
			} else {
				allow = append(allow, base, "*."+base)
			}
		}
		deny := append(append([]string{}, legacyGate.Scope.ExcludedHosts...),
			legacyGate.Scope.ExcludedCIDRs...)
		for _, d := range legacyGate.Scope.ExcludedDomains {
			base, wild := next.DomainEntryParts(d)
			if wild {
				deny = append(deny, "*."+base)
			} else {
				deny = append(deny, base, "*."+base)
			}
		}
		if s.nextSys != nil {
			s.nextSys.egressAllowMu.Lock()
			allow = append(allow, s.nextSys.egressAllowAdd...)
			s.nextSys.egressAllowMu.Unlock()
		}
		listen := os.Getenv("ARTEX_NEXT_EGRESS_ADDR")
		if listen == "" {
			listen = "127.0.0.1:18080"
		}
		proxy, err := next.StartEgressProxy(next.EgressConfig{
			Enabled: true, ListenAddr: listen, AllowHosts: allow, DenyHosts: deny,
			AllowPrivateResolved: envOn(os.Getenv("ARTEX_NEXT_EGRESS_ALLOW_PRIVATE")),
			EnforceSNI:           !envOff(os.Getenv("ARTEX_NEXT_EGRESS_SNI")), // 低项默认开，=off 关
			WAFEnabled:           envOn(os.Getenv("ARTEX_NEXT_EGRESS_WAF")),   // 低项默认关（授权载荷不误挡）
			UpstreamProxy:        os.Getenv("ARTEX_NEXT_EGRESS_UPSTREAM"),
			Audit: func(ev next.EgressAuditEvent) {
				logger.WithCategory(next.LogAudit).Info(context.Background(),
					"egress audit", "host", ev.Host, "allowed", ev.Allowed, "reason", ev.Reason)
			},
		})
		if err != nil {
			return err
		}
		egressProxy = proxy
		if s.nextSys != nil {
			s.nextSys.egress = proxy
		}
		if s.m != nil {
			s.m.SetNextEgressProxy(proxy.URL())
		}
		log.Printf("[next] egress 代理已启动并接入主流量链: %s（白名单 %v 黑名单 %v）",
			proxy.URL(), allow, deny)
		return nil
	}
	stopEgress := func() error {
		if egressProxy == nil {
			return nil
		}
		err := egressProxy.Close()
		egressProxy = nil
		if s.nextSys != nil {
			s.nextSys.egress = nil
		}
		if s.m != nil {
			s.m.SetNextEgressProxy("")
		}
		log.Printf("[next] egress 代理已关闭并清除主流量路由")
		return err
	}
	if !envOff(os.Getenv("ARTEX_NEXT_EGRESS")) { // 第九轮 M2 默认开，=off 显式关
		if err := startEgress(); err != nil {
			log.Printf("[next] egress 启动失败: %v", err)
		}
	}
	// M4：自动流水线默认开（ARTEX_NEXT_AUTO_PIPELINE=off 关）：
	// 旧任务创建后自动进三大 AI 主闭环，仍受 Scope/审批门控。
	if s.m != nil {
		autoPipeline := next.AutoPipelineEnabledFromEnv(os.Getenv)
		s.m.SetOnTaskCreated(func(legacyID int64) {
			// 设好目标直接能用：任务目标自动授权（Scope+egress），
			// MCP browser 预初始化补齐工具缓存。
			s.authorizeTaskScope(legacyID)
			s.discoverEmptyMCPsOnStartup()
			if autoPipeline {
				s.maybeAutoPipeline(legacyID)
			}
		})
		if autoPipeline {
			log.Printf("[next] 自动流水线已开启（默认开，旧任务创建后自动跑三大 AI 闭环）")
		}
	}
	logger.WithCategory(next.LogDeploy).Info(context.Background(),
		"next subsystem wired", "egress", egressProxy != nil,
		"critical", criticalSwitch.Enabled(), "strict_gate", legacyGate.Strict)

	s.nextSys = &nextSystem{
		store: store, tasks: tasks, coord: coord, tools: tools,
		llmAdmin: llmAdmin, hub: hub, approvals: approvals,
		sessions: sessions, followup: followup, cluster: cluster, queue: queue,
		projects: projects, logger: logger, unified: unified,
		egress: egressProxy, strategy: strategy,
	}

	inner := http.NewServeMux()
	inner.Handle("/api/next/attack-surface", (&next.AttackSurfaceAPI{Analyzer: surface, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/attack-surface/", (&next.AttackSurfaceAPI{Analyzer: surface, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/advisor", (&next.AdvisorAPI{Advisor: advisor, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/advisor/", (&next.AdvisorAPI{Advisor: advisor, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/followup", (&next.FollowupAPI{Followup: followup, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/followup/", (&next.FollowupAPI{Followup: followup, Tasks: tasks, Coord: coord}).Handler())
	inner.Handle("/api/next/intranet", (&next.IntranetAPI{Intranet: intranet, Tasks: tasks, Coord: coord, Hub: hub}).Handler())
	inner.Handle("/api/next/intranet/", (&next.IntranetAPI{Intranet: intranet, Tasks: tasks, Coord: coord, Hub: hub}).Handler())
	inner.Handle("/api/next/execution-mode", (&next.ExecutionModeAPI{Manager: execMode}).Handler())
	inner.Handle("/api/next/tools", (&next.ToolAPI{Tools: tools, Tasks: tasks, Logger: logger}).Handler())
	inner.Handle("/api/next/tools/", (&next.ToolAPI{Tools: tools, Tasks: tasks, Logger: logger}).Handler())
	inner.Handle("/api/next/sessions", (&next.SessionAPI{Manager: sessions}).Handler())
	inner.Handle("/api/next/sessions/", (&next.SessionAPI{Manager: sessions}).Handler())
	inner.HandleFunc("POST /api/next/legacy/tasks/{id}/pipeline", s.handleLegacyPipeline)
	inner.HandleFunc("GET /api/next/legacy/pipelines", s.handleAutoPipelines)
	inner.Handle("/api/next/cluster/tasks", queue.QueueHandler())
	inner.Handle("/api/next/cluster/tasks/", queue.QueueHandler())
	inner.Handle("/api/next/cluster/", cluster.Handler())
	(&next.RepairAPI{
		Tasks: tasks, Coord: coord, Projects: projects, Store: store,
		PromptDebug: promptDebug, LLMAdmin: llmAdmin, Usage: usage,
		Tools: tools, Hub: hub, Logger: logger,
	}).Register(inner)
	(&next.QueryAPI{Store: store, Tasks: tasks, Hub: hub, Projects: projects}).Register(inner)
	llmAdmin.Register(inner)
	// 六项开关 UI（第九轮 M2 五项默认开、CRITICAL 默认关）：
	// 真实状态 + 运行时切换（admin）。
	defaultOff := next.DefaultOffSwitches()
	for i := range defaultOff {
		switch defaultOff[i].ID {
		case "tool_exec":
			defaultOff[i].Enabled = tools.ExecEnabled
			defaultOff[i].Toggle = func(on bool) error { tools.SetExecEnabled(on); return nil }
		case "session":
			defaultOff[i].Enabled = sessions.Enabled
			defaultOff[i].Toggle = func(on bool) error { sessions.SetEnabled(on); return nil }
		case "probe":
			defaultOff[i].Enabled = surface.IsProbeEnabled
			defaultOff[i].Toggle = func(on bool) error { surface.SetProbeEnabled(on); return nil }
		case "discovery":
			defaultOff[i].Enabled = func() bool { return intranet.GetDiscover() != nil }
			defaultOff[i].Toggle = func(on bool) error {
				if on {
					intranet.SetDiscover(next.IntranetDiscoverFromScope(discoveryMaxHosts))
				} else {
					intranet.SetDiscover(nil)
				}
				return nil
			}
		case "critical":
			defaultOff[i].Enabled = criticalSwitch.Enabled
			defaultOff[i].Toggle = func(on bool) error { criticalSwitch.Set(on); return nil }
		case "egress":
			defaultOff[i].Enabled = func() bool { return egressProxy != nil }
			defaultOff[i].Toggle = func(on bool) error {
				if on {
					return startEgress()
				}
				return stopEgress()
			}
		}
	}
	(&next.SystemAPI{
		Coord: coord, Tasks: tasks, Approvals: approvals, Tools: tools,
		Followup: followup, Surface: surface, Advisor: advisor, Hub: hub, Logger: logger,
		Sessions: sessions, Store: store, DefaultOff: defaultOff,
		DiscoveryMaxHostsGet: func() int { return discoveryMaxHosts },
		DiscoveryMaxHostsSet: func(n int) int {
			discoveryMaxHosts = next.ClampDiscoveryMaxHosts(n)
			if intranet.GetDiscover() != nil {
				intranet.SetDiscover(next.IntranetDiscoverFromScope(discoveryMaxHosts))
			}
			return discoveryMaxHosts
		},
	}).Register(inner)

	handler := next.APIMiddleware(inner, logger, func(r *http.Request) next.APIRole {
		switch nextRoleFromContext(r.Context()) {
		case "viewer":
			return next.RoleViewer
		case "operator":
			return next.RoleOperator
		}
		return next.RoleAdmin // 单管理员 JWT
	})
	mux.Handle("/api/next/", handler)
	mux.Handle("/api/next", handler)
}

func envOff(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off", "false", "0", "no":
		return true
	}
	return false
}

func envOn(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "1", "yes":
		return true
	}
	return false
}

// legacyContained 真实出口管控判定（第四轮 H2）：
//   - ARTEX_NEXT_LEGACY_CONTAINED=on：部署方显式声明外部管控；
//   - Docker 沙箱启用 + 透明网关配置开 + 网关实际运行（嵌入式在位
//     或外部网关 90 秒内同步过策略/事件心跳）。
//
// 仅 egress 白名单环境代理、仅沙箱存在、仅网关配置存在都不算：
// raw socket 可绕环境代理，Docker bridge 默认有外网出口，
// globalProxy 还会覆盖 next egress。
func (s *Server) legacyContained() bool {
	if envOn(os.Getenv("ARTEX_NEXT_LEGACY_CONTAINED")) {
		return true
	}
	mgr := sandbox.Default()
	if mgr == nil || !mgr.Enabled() || !mgr.Config().TransparentGateway {
		return false
	}
	rt := s.ensureRouteRuntime()
	rt.mu.RLock()
	defer rt.mu.RUnlock()
	if rt.embeddedGW != nil {
		return true
	}
	return !rt.gwLastSeen.IsZero() && time.Since(rt.gwLastSeen) < 90*time.Second
}
