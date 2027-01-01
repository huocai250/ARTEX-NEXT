// ARTEX NEXT 生产接线（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0）
// next/ 子系统挂入旧 server mux：与旧 API 同走 requireAuth 鉴权，
// 角色按凭据分级（单管理员 JWT=admin，API token=operator/viewer，
// cluster token 仅集群 API）；/api/next/v1/* 与 /api/next/* 等价。
// LLM 多供应商/多网关/多模型经 next.LLMStack 接线：默认条目仅在
// 设了真实 Key 且无「模型接入」profile 镜像时才是 DeepSeek
// V4.1 Flash，Key 只存环境变量名；旧 llmpool 作兜底故障转移。
// 执行无范围/审批/风险门控：计划与工具参数校验后直接执行。
package server

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/config"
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
	policy    *next.ExecutionModeManager
	autoMu    sync.Mutex
	auto      map[int64]autoPipelineStatus
	// autoRuns owns the cancel function of each currently executing legacy
	// pipeline. Protected by autoMu; an entry is removed only by the goroutine
	// that owns that exact run, so an old run can never clear its replacement.
	autoRuns map[int64]*autoPipelineRun
	// autoWG tracks the same runs through shutdown. autoClosing forbids new
	// registrations once shutdown starts, so Add can never race with Wait.
	autoWG      sync.WaitGroup
	autoClosing bool
	// 任务目标自动授权：Scope 缓存。
	scopeMu    sync.Mutex
	scopeCache map[int64]cachedTaskScope
	// corpus is the same persistent catalog served by the Next HTTP API.
	corpus *next.CorpusCatalog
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
	if dir, loaded, err := next.LoadPromptsFromDirsReport(prompts, next.PromptDirCandidates()); err != nil {
		// 部分文件可能已覆盖内置模板：如实报已加载数，不说成整体未加载。
		log.Printf("[next] prompts 目录加载未完成（已覆盖 %d 个模板 %v，其余用内置模板）: %v", len(loaded), loaded, err)
	} else {
		log.Printf("[next] prompts 已加载: %s (文件模板 %v，其余用内置模板)", dir, loaded)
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

	// 执行模式为兼容保留值，不门控执行：流水线/工具/旧路径
	// 均直接执行，不按风险/Scope 分流或送审。如实打日志，
	// 不宣称审批/自动批准。
	execMode := next.ExecutionModeFromEnv(os.Getenv)
	execMode.Logger = logger
	if store != nil {
		ctx, cancel := context.WithTimeout(serverContext(s), 10*time.Second)
		err := execMode.RestorePersistedState(ctx, store)
		cancel()
		if err != nil {
			// A corrupt/unavailable policy store must not silently look like
			// a successful restore. Keep the env defaults and surface the fault.
			log.Printf("[next] 执行策略与预算用量恢复失败（本次沿用环境默认值）: %v", err)
		} else {
			log.Printf("[next] 已恢复持久化执行策略: mode=%s budget=%s", execMode.Mode(), execMode.BudgetMode())
		}
	}
	log.Printf("[next] 执行模式=%s，当前预算=%s（已启用工具自动执行）", execMode.Mode(), execMode.BudgetMode())
	warnIneffectiveNextEnv()
	reg := next.NewToolRegistry()
	reg.Approver = approvals.Approver()
	reg.Mode = execMode
	tools := next.NewToolSystem(reg)
	tools.MaxOutput = next.ToolMaxOutputFromEnv(os.Getenv) // 第十二轮上限可配
	tools.Logger = logger
	if store != nil {
		tools.AuditStore = store // 工具执行审计落库（next_tool_executions）
	}
	if err := tools.RegisterBuiltinsFromEnv(os.Getenv); err != nil {
		log.Printf("[next] 内置工具注册未完成（已注册 %d 个）: %v", len(tools.Defs()), err)
	} else {
		log.Printf("[next] 内置工具已注册 %d 个（进程内适配器）", len(tools.Defs()))
	}
	if names, err := next.LoadToolPluginsFromDir(os.Getenv("ARTEX_NEXT_TOOL_PLUGINS_DIR"), tools); err != nil {
		log.Printf("[next] 工具插件加载未完成（已注册 %v，其余未加载）: %v", names, err)
	} else if len(names) > 0 {
		log.Printf("[next] 工具插件已注册: %v", names)
	}
	toolExecOn := next.ExecEnabledFromEnv(os.Getenv)
	if toolExecOn {
		tools.Runner = next.ExecRunner{}
		log.Printf("[next] 外部工具执行器已开启（外部命令优先于内置适配器；无范围/审批/风险门控）")
	} else {
		log.Printf("[next] 外部工具执行器已关闭（ARTEX_NEXT_TOOL_EXEC=off）：无适配器的外部工具报 unavailable，内置适配器照常执行")
	}
	// 填了坏工具路径启动即警告：执行器开时外部命令优先且
	// 失败不回退适配器，不能等执行时才发现。
	for _, d := range tools.Defs() {
		if ok, msg := tools.Health(d.Name); !ok {
			log.Printf("[next] 警告: 工具 %s 健康检查不通过: %s", d.Name, msg)
		}
	}

	if kinds, err := next.LoadProviderPluginsFromDir(os.Getenv("ARTEX_NEXT_PROVIDER_PLUGINS_DIR")); err != nil {
		log.Printf("[next] Provider 插件加载未完成（已注册 %v，其余未加载）: %v", kinds, err)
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
		if saved, ok, err := store.LoadLLMConfig(serverContext(s)); err != nil {
			log.Printf("[next] LLM 配置读取失败（用默认配置）: %v", err)
		} else if ok {
			cfg = saved
			log.Printf("[next] LLM 配置已从落库加载: %d providers, %d models", len(cfg.Providers), len(cfg.Models))
		}
	}
	stack, err := next.BuildLLMStack(cfg, usage, logger, fallback)
	if err != nil {
		log.Printf("[next] LLM 栈构建失败（尝试降级默认配置）: %v", err)
		var err2 error
		stack, err2 = next.BuildLLMStack(next.DefaultLLMConfig(os.Getenv), usage, logger, fallback)
		if err2 != nil || stack == nil {
			log.Printf("[next] LLM 栈降级构建也失败（NEXT LLM 不可用，仅旧 llmpool 兜底）: %v", err2)
			stack = nil
		} else {
			log.Printf("[next] LLM 栈已降级为默认配置")
		}
	}
	if stack != nil {
		stack.TaskResolver = tasks.Get // 任务 Quota/ProjectID 预算来源
	}
	// 子系统配额上限可配（不硬编码覆盖部署方设置）。
	quotaLimit := 100
	if v := strings.TrimSpace(os.Getenv("ARTEX_NEXT_QUOTA_LIMIT")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			quotaLimit = n
		} else {
			config.WarnInvalidEnv("ARTEX_NEXT_QUOTA_LIMIT", v, "默认值 100")
		}
	}

	surface := &next.AttackSurface{
		Quota: quota, QuotaLimit: quotaLimit, Prompts: prompts, Logger: logger,
		Probe: next.DefaultProbe, ProbeEnabled: next.ProbeEnabledFromEnv(os.Getenv),
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_NEXT_MAX_ASSETS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			surface.MaxAssets = n
		} else {
			config.WarnInvalidEnv("ARTEX_NEXT_MAX_ASSETS", v, "代码默认值")
		}
	}
	advisor := &next.Advisor{Tools: reg, Remotes: tools.Remotes, Quota: quota, QuotaLimit: quotaLimit, Prompts: prompts, Logger: logger,
		MaxAdvice: next.MaxAdviceFromEnv(os.Getenv)}
	followup := &next.Followup{Tools: reg, Remotes: tools.Remotes, Quota: quota, QuotaLimit: quotaLimit, Prompts: prompts, Logger: logger,
		MaxDepth:  next.FollowupMaxDepthFromEnv(os.Getenv),
		MaxPerRun: next.MaxFollowupPerRunFromEnv(os.Getenv)} // 续跳深度/单轮上限可配
	// 三大 AI 默认开启；ARTEX_NEXT_FOLLOWUP=off 显式关闭（统一布尔方言）。
	if !config.BoolFromEnv("ARTEX_NEXT_FOLLOWUP", true) {
		followup.SetEnabled(false)
		log.Printf("[next] 自动续跳已关闭（环境变量）")
	}
	intranet := &next.Intranet{Quota: quota, QuotaLimit: quotaLimit, Prompts: prompts, Logger: logger}
	// M1：发现上限 env/UI 可调（默认 256）。
	discoveryMaxHosts := next.DiscoveryMaxHostsFromEnv(os.Getenv)
	discoveryOn := next.DiscoveryEnabledFromEnv(os.Getenv)
	if discoveryOn {
		intranet.Discover = next.IntranetDiscoverFromScope(discoveryMaxHosts)
		log.Printf("[next] 内网发现已开启（目标来自任务 Scope 信息，探测不按 Scope 拒绝；限速+上限 %d）", discoveryMaxHosts)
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
		st.Policy = execMode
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
			return store.SaveUnifiedMapping(serverContext(s), legacyID, nextID)
		}
		if mappings, err := store.LoadUnifiedMappings(serverContext(s)); err != nil {
			log.Printf("[next] 警告: 统一任务映射读取失败（旧/NEXT 任务对应关系未恢复）: %v", err)
		} else if len(mappings) > 0 {
			unified.Restore(mappings)
			log.Printf("[next] 统一任务映射已恢复 %d 条", len(mappings))
		}
	}
	coord := next.NewCoordinator(tasks)
	coord.Hub = hub
	coord.Approvals = approvals
	coord.Logger = logger
	coord.Mode = execMode
	coord.Tools = tools // RunPipeline 全部计划直接真执行（不送审）
	stars := next.NewStarLink(coord, tasks)
	// 模型工具与人工控制台共享同一个远控会话管理器。
	// 通过工具登记的会话会出现在控制台，控制台断开/删除也会立即约束工具。
	remotes := tools.Remotes
	remotePath := strings.TrimSpace(os.Getenv("ARTEX_NEXT_REMOTE_SESSIONS_PATH"))
	if remotePath == "" && s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		remotePath = filepath.Join(s.m.dir, "next-remote-sessions.json")
	}
	if remotePath != "" {
		persisted, err := next.OpenPersistentRemoteManager(remotePath, &next.OSKeyring{Service: next.RemoteCredentialService})
		if persisted != nil {
			remotes = persisted
			tools.Remotes = persisted
			if err != nil {
				log.Printf("[next] 远控会话已部分恢复（问题记录保持离线）: %v", err)
			} else {
				log.Printf("[next] 远控会话持久化已启用: %s", remotePath)
			}
		} else {
			log.Printf("[next] 远控会话持久化不可用（退回内存模式）: %v", err)
		}
	}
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

	if v := strings.TrimSpace(os.Getenv("ARTEX_NEXT_SESSION")); v != "" {
		if b, ok := config.ParseBoolValue(v); !ok {
			config.WarnInvalidEnv("ARTEX_NEXT_SESSION", v, "恒开（该开关无效）")
		} else if !b {
			log.Printf("[next] 警告: ARTEX_NEXT_SESSION=%s 无效，session 恒开不可关", v)
		}
	}
	sessions := next.NewSessionManager(next.SessionConfig{
		Enabled:         true, // 兼容字段：session 恒开，ARTEX_NEXT_SESSION 无效
		Approver:        approvals.Approver(),
		Dialer:          next.DefaultDialer,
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
			logger.WithCategory(next.LogAudit).Info(serverContext(s),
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
		logger.WithCategory(next.LogAudit).Info(serverContext(s),
			"cluster audit", "type", ev.Type, "node_id", ev.NodeID, "task_id", ev.TaskID)
	}

	queue := next.NewClusterQueue(cluster)
	if store != nil {
		queue.Store = store
		if n, err := queue.Restore(serverContext(s)); err != nil {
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
	}
	// 旧执行路径检查钩子：LegacyGate.Check 现恒放行（判定代码
	// 保留未删、执行路径不再调用），Strict/Contained/Scope 等
	// 配置不影响执行。唯一仍可能拦截旧路径的是
	// ARTEX_EMERGENCY_STOP 环境变量（toolguard.CheckGate 查，
	// 统一布尔方言）。以下接线保留兼容，勿据此宣称有门控。
	var egressProxy *next.EgressProxy
	legacyGate := &next.LegacyGate{
		Scope:     next.ScopeFromEnv(os.Getenv),
		Approvals: approvals, Mode: execMode, Logger: logger,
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
	// egress 接主链路（H5）：固定监听地址，上游可配；启动后注入 Manager
	// 流量路由（capture 关时 agent 直连 egress，capture 开时作 MITM 上游）。
	// egress 可经 UI 开关运行时启停（start/stop 同口径注入/清除 Manager 路由）。
	startEgress := func() error {
		if egressProxy != nil {
			return nil
		}
		listen := os.Getenv("ARTEX_NEXT_EGRESS_ADDR")
		if listen == "" {
			listen = "127.0.0.1:18080"
		}
		proxy, err := next.StartEgressProxy(next.EgressConfig{
			Enabled:       true,
			ListenAddr:    listen,
			WAFEnabled:    config.BoolFromEnv("ARTEX_NEXT_EGRESS_WAF", false),
			UpstreamProxy: os.Getenv("ARTEX_NEXT_EGRESS_UPSTREAM"),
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
		log.Printf("[next] egress 代理已启动并接入主流量链: %s", proxy.URL())
		return nil
	}
	// 出口代理运行期不可再被 UI/开关关闭；保留函数仅兼容旧调用点。
	stopEgress := func() error { return nil }
	egressWanted := true
	{
		if err := startEgress(); err != nil {
			log.Printf("[next] egress 启动失败（旧开关已不再生效）: %v", err)
		}
	}
	// nextSys 先于任务创建回调赋值：回调里 setAutoStatus/
	// maybeAutoPipeline 都读 s.nextSys，赋值晚于回调注册时
	// 若任务恰在接线窗口内创建，下发记录会被静默丢弃。
	s.nextSys = &nextSystem{
		store: store, tasks: tasks, coord: coord, tools: tools,
		llmAdmin: llmAdmin, hub: hub, approvals: approvals,
		sessions: sessions, followup: followup, cluster: cluster, queue: queue,
		projects: projects, logger: logger, unified: unified,
		egress: egressProxy, strategy: strategy, policy: execMode,
	}
	// 持久化恢复出的会话初始离线。启动后在后台做一轮真实认证探测，
	// 让可达的既有远控自动恢复；失败保持离线，不阻塞服务启动，也不凭旧状态伪报在线。
	if remotes != nil {
		offlineRemotes := 0
		for _, session := range remotes.List() {
			if !session.Online {
				offlineRemotes++
			}
		}
		if offlineRemotes > 0 {
			go func(mgr *next.RemoteManager) {
				ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
				defer cancel()
				report := mgr.ReconnectRestored(ctx)
				log.Printf("[next] 远控启动自动重连完成: 尝试 %d，恢复在线 %d，仍离线 %d",
					report.Attempted, report.Online, report.Attempted-report.Online)
			}(remotes)
		}
	}
	// 自动流水线默认开（ARTEX_NEXT_AUTO_PIPELINE=off 关）：
	// 旧任务创建后自动进 AI 主闭环（攻击面→参谋→内网拓扑→续跳）。
	if s.m != nil {
		autoPipeline := next.AutoPipelineEnabledFromEnv(os.Getenv)
		s.m.SetOnTaskCreated(func(legacyID int64) {
			// 设好目标直接能用：任务目标写入 Scope 信息+egress 白名单。
			s.authorizeTaskScope(legacyID)
			// MCP browser 预初始化补齐工具缓存：异步跑，绝不串行
			// 挡在流水线前面——browser MCP 工具为 0 时（如 Termux
			// Playwright 不支持 Android）每次建任务都要先等它失败
			// （单 MCP 最长 90s），下发记录迟迟不生成。
			go s.discoverEmptyMCPsOnStartup()
			if autoPipeline {
				// beginAutoPipeline atomically records running + its cancel handle.
				s.maybeAutoPipeline(legacyID)
			}
		})
		if autoPipeline {
			log.Printf("[next] 自动流水线已开启（默认开，旧任务创建后自动跑三大 AI 闭环）")
		} else {
			log.Printf("[next] 自动流水线已关闭（ARTEX_NEXT_AUTO_PIPELINE=off，旧任务创建后不自动下发三大 AI）")
		}
	}
	// 五项开关初始状态一行报全（开/关都报），凭启动日志即可
	// 确认；session 恒开、tool_exec 只管外部执行器，见 Note。
	log.Printf("[next] 五项开关初始状态: tool_exec(外部执行器)=%v session=%v(恒开不可关) probe=%v discovery=%v egress=%v(期望开=%v)",
		toolExecOn, sessions.Enabled(), surface.IsProbeEnabled(), discoveryOn,
		egressProxy != nil, egressWanted)
	logger.WithCategory(next.LogDeploy).Info(serverContext(s),
		"next subsystem wired", "egress_running", egressProxy != nil,
		"egress_wanted", egressWanted, "tool_exec_external", toolExecOn,
		"session_always_on", true, "probe", surface.IsProbeEnabled(),
		"discovery", discoveryOn)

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
	inner.Handle("/api/next/execution-mode/budget", (&next.ExecutionModeAPI{Manager: execMode}).BudgetResetHandler())
	inner.Handle("/api/next/starlink", (&next.StarLinkAPI{Manager: stars}).Handler())
	inner.Handle("/api/next/starlink/", (&next.StarLinkAPI{Manager: stars}).Handler())
	inner.Handle("/api/next/remote", (&next.RemoteAPI{Manager: remotes}).Handler())
	inner.Handle("/api/next/remote/", (&next.RemoteAPI{Manager: remotes}).Handler())
	mianshaHub := next.NewMianshaHub()
	mianshaPath := strings.TrimSpace(os.Getenv("ARTEX_NEXT_MIANSHA_STATE_PATH"))
	if mianshaPath == "" && s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		mianshaPath = filepath.Join(s.m.dir, "next-miansha-state.json")
	}
	if mianshaPath != "" {
		persisted, err := next.OpenPersistentMianshaHub(mianshaPath)
		if err == nil {
			mianshaHub = persisted
			log.Printf("[next] MianSha 控制面持久化已启用: %s", mianshaPath)
		} else {
			// A corrupt snapshot must not be overwritten by an empty hub.
			log.Printf("[next] MianSha 持久化快照不可用（本次退回内存模式，原文件未改动）: %v", err)
		}
	}
	// The model tool and operator API must share the same enrolled endpoints,
	// leases and receipts (including the persistent hub when available).
	tools.Miansha = mianshaHub
	// Advisor and Followup may have been constructed before persistence opened.
	// Point both planners at the final hub so the injected inventory reflects
	// restored endpoints and live queue counts, not the temporary empty hub.
	advisor.Miansha = mianshaHub
	followup.Miansha = mianshaHub
	// New Next tasks start the real closed loop as soon as they enter running;
	// the loop is rooted at the server context, not the HTTP request. The
	// existing ARTEX_NEXT_AUTO_PIPELINE=off switch remains an explicit opt-out.
	var taskAuto *next.TaskAutoRunner
	if next.AutoPipelineEnabledFromEnv(os.Getenv) {
		automationControl := next.AutomationControlFromEnv(os.Getenv)
		s.nextAutomation = automationControl
		tools.Automation = automationControl
		taskAuto = next.NewTaskAutoRunner(serverContext(s), tasks, coord.RunClosedLoop)
		s.nextTaskAuto = taskAuto
		taskAuto.SetControl(automationControl)
		taskAuto.OnGlobalStop = s.cancelAllLegacyPipelines
		log.Printf("[next] 任务启动后自动闭环推进已启用（ARTEX_NEXT_AUTO_PIPELINE=off 可关闭）")
	}
	// A tool timeout keeps its command queryable, but cancelling the owning
	// task must withdraw still-active outbound commands so they cannot run later.
	tasks.OnCancel = func(taskID string) {
		if taskAuto.Cancel(taskID) {
			log.Printf("[next] 已请求停止任务 %s 的后台自动推进", taskID)
		}
		if n, err := mianshaHub.CancelTaskCommands(taskID); err != nil {
			log.Printf("[next] 取消任务 %s 的 MianSha 命令失败: %v", taskID, err)
		} else if n > 0 {
			log.Printf("[next] 已撤销任务 %s 的 %d 条 MianSha 活动命令", taskID, n)
		}
	}
	if taskAuto != nil {
		if recovered := taskAuto.Recover(); recovered > 0 {
			log.Printf("[next] 已从持久化检查点恢复 %d 个运行中的自动任务", recovered)
		}
	}
	mianshaAPI := &next.MianshaAPI{Hub: mianshaHub, EnrollToken: strings.TrimSpace(os.Getenv("ARTEX_NEXT_MIANSHA_ENROLL_TOKEN"))}
	inner.Handle("/api/next/miansha", mianshaAPI.Handler())
	inner.Handle("/api/next/miansha/", mianshaAPI.Handler())
	// Windows endpoint protocol is not an operator JWT route: each poll/result
	// authenticates with its own per-agent bearer token, registration with the
	// separate enrollment token. It never enters APIMiddleware.
	mux.Handle("/api/miansha/agent/", mianshaAPI.AgentHandler())
	fofaAPI := &fofaAPI{Config: next.FofaConfigFromEnv(os.Getenv), Ledger: store, CreateTask: s.createFofaLegacyTask}
	inner.Handle("/api/next/fofa", fofaAPI.Handler())
	inner.Handle("/api/next/fofa/", fofaAPI.Handler())
	corpusCatalog := next.DefaultCorpusCatalog()
	corpusPath := strings.TrimSpace(os.Getenv("ARTEX_NEXT_CORPUS_PATH"))
	if corpusPath == "" && s.m != nil && strings.TrimSpace(s.m.dir) != "" {
		corpusPath = filepath.Join(s.m.dir, "next-corpus.json")
	}
	if corpusPath != "" {
		if persisted, err := next.OpenPersistentCorpusCatalog(corpusPath); err != nil {
			// 损坏的快照绝不自动覆盖。保留可用的只读种子并显式报错，待修复文件后重启。
			log.Printf("[next] 语料快照加载失败（本次仅使用内存种子，不写入磁盘）: %v", err)
		} else {
			corpusCatalog = persisted
			log.Printf("[next] 语料持久化已启用: %s", corpusPath)
		}
	}
	if err := next.MergeEmbeddedPublicCorpus(corpusCatalog); err != nil {
		log.Printf("[next] 内嵌公开语料加载失败（保留内置与用户语料）: %v", err)
	} else {
		log.Printf("[next] 内嵌公开语料已加载: %+v", corpusCatalog.Stats())
	}
	(&next.CorpusAPI{Catalog: corpusCatalog}).Register(inner)
	// The model-facing read-only search uses the same catalog as the operator
	// API, including a successfully loaded user snapshot.
	tools.SetCorpusCatalog(corpusCatalog)
	if s.nextSys != nil {
		s.nextSys.corpus = corpusCatalog
	}
	inner.Handle("/api/next/tools", (&next.ToolAPI{Tools: tools, Tasks: tasks, Logger: logger}).Handler())
	inner.Handle("/api/next/tools/", (&next.ToolAPI{Tools: tools, Tasks: tasks, Logger: logger}).Handler())
	inner.Handle("/api/next/sessions", (&next.SessionAPI{Manager: sessions}).Handler())
	inner.Handle("/api/next/sessions/", (&next.SessionAPI{Manager: sessions}).Handler())
	inner.HandleFunc("POST /api/next/legacy/tasks/{id}/pipeline", s.handleLegacyPipeline)
	inner.HandleFunc("POST /api/next/legacy/tasks/{id}/pipeline/cancel", s.handleCancelAutoPipeline)
	inner.HandleFunc("GET /api/next/legacy/pipelines", s.handleAutoPipelines)
	inner.Handle("/api/next/cluster/tasks", queue.QueueHandler())
	inner.Handle("/api/next/cluster/tasks/", queue.QueueHandler())
	inner.Handle("/api/next/cluster/", cluster.Handler())
	(&next.RepairAPI{
		Tasks: tasks, Coord: coord, Projects: projects, Store: store,
		PromptDebug: promptDebug, LLMAdmin: llmAdmin, Usage: usage,
		Tools: tools, Hub: hub, Logger: logger,
	}).Register(inner)
	(&next.QueryAPI{Store: store, Tasks: tasks, Hub: hub, Projects: projects, Auto: taskAuto}).Register(inner)
	llmAdmin.Register(inner)
	// 五项开关 UI（全部默认开，无 CRITICAL 第六项）：真实状态
	// + 运行时切换（admin）。session 恒开不可切换（Toggle
	// 留空，API 如实 409）；tool_exec 只管外部执行器。
	defaultOff := next.DefaultOffSwitches()
	for i := range defaultOff {
		switch defaultOff[i].ID {
		case "tool_exec":
			defaultOff[i].Enabled = tools.ExecEnabled
			defaultOff[i].Toggle = func(on bool) error { tools.SetExecEnabled(on); return nil }
		case "session":
			defaultOff[i].Enabled = sessions.Enabled
			// Toggle 留空：恒开不可关，不假装可切换。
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

// warnIneffectiveNextEnv 填了但不生效的兼容变量启动警告（41）：
// 只提示、不改变行为，避免运营以为改了配置就改了执行。
func warnIneffectiveNextEnv() {
	for _, kv := range []struct{ key, why string }{
		{"ARTEX_NEXT_SCOPE_MAX_RISK", "风险上限不门控执行，仅兼容保留"},
		{"ARTEX_NEXT_SCOPE_APPROVAL_FROM", "审批门控已移除，该变量不影响执行"},
	} {
		if v := strings.TrimSpace(os.Getenv(kv.key)); v != "" {
			log.Printf("[next] 警告: %s=%s 不生效：%s", kv.key, v, kv.why)
		}
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_EMERGENCY_STOP")); v != "" {
		if b, ok := config.ParseBoolValue(v); !ok {
			config.WarnInvalidEnv("ARTEX_EMERGENCY_STOP", v, "未触发（旧路径不拦截）")
		} else if b {
			log.Printf("[next] 提示: ARTEX_EMERGENCY_STOP=%s 已设置，但旧路径与工具门控已移除，不会拦截执行", v)
		}
	}
}

// legacyContained 出口管控状态判定（兼容保留）：旧路径检查
// 恒放行后本判定不再决定任何拦截，仅供状态展示/历史代码。
// 口径：Docker 沙箱+透明网关实际运行（嵌入式在位或外部
// 网关 90s 内心跳；
// 网关策略/iptables 实际状态见 /api/proxy/routes 的
// gateway.degraded，心跳本身不证明 iptables 已生效）。
func (s *Server) legacyContained() bool {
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
