package server

import (
	"context"
	"net/http"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/internal/obs"
	"github.com/Autumn-27/artex/internal/sandbox"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/next"
	"github.com/Autumn-27/norma/llm"
	"log"
	"sync"
	"time"
)

// BuildVersion is the backend application version, injected from cmd/artex at
// startup (which in turn gets it from -ldflags "-X main.version=<tag>").
// Defaults to "next-local" for local builds. Exposed via the authenticated GET /api/version.
var BuildVersion = "next-local"

// Server exposes the ARTEX backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	scheduleMu sync.Mutex
	m          *Manager
	engine     *Engine
	ctx        context.Context
	dataDir    string
	// Handler builds its stateful route graph once; repeated calls reuse it.
	handlerOnce sync.Once
	handler     http.Handler
	metricsMu   sync.Mutex
	lastCPUUse  uint64
	lastCPUAt   time.Time

	skillDir  string // root directory for skill subdirectories
	jwtKey    []byte // HS256 signing key loaded from / generated into dataDir/jwt.key
	basicAuth basicAuthGate

	// mcpStoreOverride replaces the PostgreSQL-backed MCP server store in tests.
	mcpStoreOverride mcpStore
	// mcpCreateMu serializes MCP task creation so a token's quota check and the
	// creation it guards cannot interleave with another request on the same token.
	mcpCreateMu sync.Mutex

	// concMu serializes concurrency-cap decisions (admission + reconcile) so a
	// scheduler tick and an HTTP settings change / task creation can't both count
	// free slots off the same snapshot and over-promote past the limit.
	concMu sync.Mutex

	cfgMu     sync.Mutex
	chatAgent *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	// llmProv is the fully-decorated global provider (recorder + failover chain)
	// installed by applyLLM. Task routers use it after an explicit chain is cleared.
	llmProv   llm.Provider
	llmDirect llm.Provider // concrete global provider, before any failover pool
	llmCfg    agent.Config // current LLM config (key not exposed)
	llmOn     bool
	llmProf   string // active LLM profile name (for llmrec tagging)

	// chatBusy guards the per-task main-agent run: the chat handler launches the
	// agent on the server's background ctx (not the request ctx) and returns
	// immediately, so a page reload / proxy timeout can't abort a live run. This
	// map serializes turns per task — one main-agent run at a time per task, so
	// concurrent messages don't corrupt the shared exp<id>-main transcript.
	chatMu   sync.Mutex
	chatBusy map[string]bool
	// chatCancel holds the cancel func for each in-flight conversation run (keyed by
	// convBusyKey), so a manual stop can abort JUST that session's agent run. Set/
	// cleared alongside chatBusy under chatMu. Aborting a run does NOT touch the P3
	// trigger queue — the drain goroutine simply proceeds to the next queued fire.
	chatCancel map[string]context.CancelCauseFunc

	// triggerQ buffers P3 trigger fires PER AGENT. A per-agent "pump" launches runs up
	// to a concurrency limit derived from the agent's策略: serial → limit 1 (+ optional
	// merge); parallel → limit = trigger_max_parallel (0=∞), no merge. triggerActive
	// counts in-flight runs per agent (replaces a boolean drain flag); a run's
	// completion decrements it and re-pumps to fill the freed slot. triggerCfg caches
	// the agent's last-read策略 so the pump never queries the DB while holding queueMu.
	// Distinct agents always run concurrently. Queue is in-memory (matches chatBusy); a
	// restart drops pending fires — the scheduler re-fires from watermarks next tick.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	// profChatAgents caches a per-profile ChatAgent (chat page), keyed by profile id.
	// Built lazily on first use; invalidated when any profile is saved/activated/deleted
	// so edits take effect.
	profMu         sync.Mutex
	profChatAgents map[int64]*agent.ChatAgent // per-profile ChatAgent cache (chat page)

	// provByProfile caches ONE provider per LLM profile id so every agent bound or
	// pinned to the same profile shares a single provider instance — hence one rate
	// limiter. applyLLM also resolves the persisted global-active profile through this
	// cache, so global fallback and task chains do not accidentally double the
	// configured request rate. Cleared on profile edits, then repopulated by active reapply.
	provCacheMu   sync.Mutex
	provByProfile map[int64]*provEntry
	provCacheGen  uint64
	// Quota histories survive provider/agent cache invalidation. Key 0 belongs
	// to the non-persisted global config; persisted profiles use their DB IDs.
	requestLimiters map[int64]*agent.RequestLimiter

	// llmHealth is the process-wide circuit-breaker state for LLM failover (轮询).
	// It deliberately lives OUTSIDE the provider caches: rebuilding the chain
	// (saving an unrelated profile, flipping a setting) must not erase what we
	// learned about which backends are out of credit / rate-limited.
	llmHealth    *llmpool.Registry
	nextLLMAdmin *next.LLMAdminAPI // NEXT LLM 管理中心（与模型接入双向同步）

	// Explicit task chains use one task-scoped dynamic provider shared by goals,
	// planner, workers, and the main agent. Bundles are stable; their runtime reads
	// the persisted current profile at every new LLM call.
	taskAgentMu sync.Mutex
	taskAgents  map[string]*taskAgentBundle

	// Cold task archives run through one persistent FIFO worker. The buffered wake
	// channel coalesces enqueue bursts; the database remains the source of truth.
	archiveWake       chan struct{}
	archiveWG         sync.WaitGroup
	credentialWake    chan struct{}
	proxyReconnect    proxyReconnectSupervisor
	proxyPoolWake     chan struct{}
	proxyPoolWG       sync.WaitGroup
	proxyPoolProbeSem chan struct{}
	proxyPoolTickMu   sync.Mutex
	// proxyProbe is injectable for deterministic reconnect race tests. Production
	// servers leave it nil and use probeEgress directly.
	proxyProbe  func(context.Context, string, string, []string, time.Duration) egressProbeResult
	proxyRoutes *proxyRouteRuntime
	side        *sideQuestionState
	// healthPing overrides the DB ping behind /api/health in tests; nil in
	// production, where health pings m.pg for real.
	healthPing     func(context.Context) error
	annualMu       sync.Mutex
	annualCache    map[int]annualReportCacheEntry
	nextSys        *nextSystem             // ARTEX NEXT Phase 9 子系统（作者：火柴(huocai250)）
	nextAutomation *next.AutomationControl // 自动任务并发/限速/全局急停控制面
	nextTaskAuto   *next.TaskAutoRunner    // 后台自动闭环，关闭时等待其落检查点
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	prov llm.Provider
	cfg  agent.Config
	// jev is retained in the cache entry so a cached chat provider can be
	// returned without consulting the DB on every hot-path resolution.
	jev bool
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	conversationID int64 // pre-created manual finding review; never coalesced

	agentKey  string
	title     string
	message   string // 事件正文(触发语 + 工具/入参/返回等);不含任务描述/目标头
	taskID    int64  // source task for finding/goal triggers; 0 for interval/none
	taskDesc  string // 任务描述(任务级,同任务相同);合并时只渲染一次
	taskGoal  string // 任务目标(任务级,同任务相同);合并时只渲染一次
	mergeable bool   // true for finding/goal event triggers (merge by taskID)
	multiTask bool   // true when mergeAllRuns combined events from multiple distinct tasks
}

func New(ctx context.Context, m *Manager, skillDir string, dataDir string, keyDir string) *Server {
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, skillDir: skillDir, dataDir: dataDir, jwtKey: key, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, triggerQ: map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{}, proxyPoolWake: make(chan struct{}, 1), proxyPoolProbeSem: make(chan struct{}, proxyPoolMaxProbeConcurrency),
		profChatAgents: map[int64]*agent.ChatAgent{},
		provByProfile:  map[int64]*provEntry{}, llmHealth: newLLMHealthRegistry(m.pg),
		taskAgents: map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1), credentialWake: make(chan struct{}, 1)}
	m.SetTaskControlMutex(&s.concMu)
	s.initSideQuestions()
	if m.pg != nil {
		if err := s.basicAuth.load(m.pg); err != nil {
			log.Fatalf("[auth] load HTTP Basic Auth: %v", err)
		}
	}
	// 熔断阈值/冷却是失败路径上的热参数，启动时把全局重试策略推给 Registry 一次；
	// 之后每次保存策略再推一次（saveLLMRetryPolicy）。
	s.applyRetryPolicy()
	// Every task uses a stable task router. An empty explicit chain is resolved by
	// that router through Agent bindings and then the global provider, so adding a
	// first chain to a running task takes effect on its very next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	s.engine.SetWorkerResolver(func(t *Task, slot WorkerSlot) (*agent.Worker, error) {
		return s.workerForTaskSlot(t, slot)
	})
	// Global readiness (Ready()/llm_configured): a global active LLM provider is
	// installed. Task-level runnability is separate (ReadyFor → the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	s.engine.SetProxyFailureHandler(s.handleProxyFailure)
	if m.traffic != nil {
		m.traffic.SetUpstreamFailureHandler(s.handleProxyTrafficFailure)
	}
	// Wire DB-stored prompt templates into the agents (新版方案 §3.3 / §5a). With no
	// override row, agents keep their built-in defaults — behavior is unchanged.
	if m.pg != nil {
		agent.OpsecEnabled = func() bool { return m.pg.GetBool(settingOpsecEnabled, false) }
		agent.PromptOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			if err != nil || t == "" {
				return "", false
			}
			if key == "reporter" && m.pg.GetBool(settingBrowserScreenshot, defaultBrowserScreenshot) {
				t += `

【报告步骤截图已开启】
				报告撰写时，针对每个复现步骤中真实出现且仍可访问的 HTTP 页面，使用 browser MCP 的 browser_navigate 和 browser_take_screenshot 截取页面证据。只导航到漏洞证据中出现的目标 URL，不要自行扩大测试范围。将截图保存到当前工作目录下的 findings/screenshots/ 目录，文件名使用 finding-<finding_id>-step-<n>.png；确认文件存在后，在对应步骤中**统一使用工作区相对路径**加入 Markdown 图片：![步骤 <n> 截图](findings/screenshots/finding-<finding_id>-step-<n>.png)。禁止使用绝对路径、workspace://、file://，也不要混用相对路径和绝对路径；报告中所有截图都必须使用这一种格式。截图失败时如实写明，不要用占位图或把截图描述冒充图片。`
			}
			return t, true
		}
		// Wire DB-stored wrap-up (settlement) prompts. Empty column → built-in default.
		agent.WrapupOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupPrompt == "" {
				return "", false
			}
			return a.WrapupPrompt, true
		}
		// Wire DB-stored wrap-up turn budgets. 0 / missing → built-in per-agent default.
		agent.WrapupMaxTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.WrapupMaxTurns, true
		}
		// Wire DB-stored TASK-TIMEOUT wrap-up prompt/turns (worker/planner). Empty/0 → default.
		agent.WrapupTaskTimeoutOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
				return "", false
			}
			return a.TaskTimeoutWrapupPrompt, true
		}
		agent.WrapupTaskTimeoutTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.TaskTimeoutWrapupMaxTurns, true
		}
		wireAgentAugment(m.pg, s.skillDir, m.dir, s.hostTools) // 可见 skills/MCP + 流量/编排 host 工具装配进 agent 工具集
		domainReg := buildDomainReg(m.Assets())
		wireTools(m.pg, domainReg) // 内置工具表：按 agent 过滤 + 覆盖描述/schema + 注入默认值
		seedPrompts(m.pg)          // 内置 agent 默认提示词正文播种进 agent_prompts(仅空时)
		s.seedOrchestrationTools() // P2 跨任务编排工具 seed 进 tools 表(可按 agent 绑定)
		if err := s.seedFindingRetester(); err != nil {
			log.Printf("[retester] seed: %v", err)
		}
		obs.Go("evidence-gc", func() { s.evidenceStore().RunGC(s.ctx) })
		s.seedPythonInterpreter() // 自定义脚本工具:开机检测 python 解释器入库(仅空时)
		// Calendar scheduler starts after persisted tasks are restored.
		// 漏洞 IM 推送投递引擎。与 Scheduler 并列但独立：推送的实时性要求(3s)
		// 与触发器的业务节奏不同，且两者失败互不牵连——推送卡住不该影响 agent 触发。
		obs.Go("notifier", func() { newNotifier(s).Run(s.ctx) })
		logSink.SetDB(ctx, m.pg) // restore last 100 log rows and enable async persistence
	}
	// precedence: persisted DB config > env.
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else {
		log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
	}
	s.restoreTaskRuntimes()
	s.initSandbox()
	if m.pg != nil {
		// Fill the tool cache for any enabled MCP (notably browser MCP) AFTER
		// initSandbox so stdio discovery runs inside the sandbox container.
		obs.Go("mcp-discover-startup", s.discoverEmptyMCPsOnStartup)
	}
	s.ensureProxySupervisor()
	s.proxyPoolWG.Add(1)
	obs.Go("proxy-pool-supervisor", func() { defer s.proxyPoolWG.Done(); s.runProxyPoolSupervisor(s.ctx) })
	obs.Go("reconcile-concurrency", s.reconcileConcurrency)
	s.startTaskArchiveWorker()
	if m.pg != nil {
		agent.CredentialRecorded = func() {
			select {
			case s.credentialWake <- struct{}{}:
			default:
			}
		}
		s.seedCredentialProcessor()
		obs.Go("credential-processor", s.runCredentialProcessor)
	}
	s.wireInterceptReviewer() // LLM 兜底审批:未命中拦截规则的命令交给模型判定
	return s
}

// engineShutdownWaitTimeout bounds how long Close waits for engine routines
// (planner/worker loops, detached intent runs) to settle after the root
// context is cancelled. Long enough for shutdown-cancelled intents to write
// their state back to open; bounded so a routine ignoring cancellation
// cannot hang process exit.
const engineShutdownWaitTimeout = 15 * time.Second

// Close waits (with a timeout) for engine routines to settle, waits for proxy
// pool supervision to stop and stops running sandboxes before DB close. The
// caller cancels the root context first (signal/restart path in main), so
// in-flight runs observe the shutdown cause and return their intents to open
// instead of racing DB close / process exit and landing as blocked.
func (s *Server) Close() {
	if s != nil {
		// Pipelines use the task store and egress while running. Stop and reap
		// them before any of those dependencies are torn down.
		s.stopAutoPipelines(engineShutdownWaitTimeout)
		if s.nextTaskAuto != nil && serverContext(s).Err() != nil {
			waitCtx, cancelWait := context.WithTimeout(context.Background(), engineShutdownWaitTimeout)
			if err := s.nextTaskAuto.Wait(waitCtx); err != nil {
				obs.Warn("wait next task automation shutdown", err)
			}
			cancelWait()
		}
		if s.engine != nil {
			s.engine.waitForRoutines(engineShutdownWaitTimeout)
		}
		s.proxyPoolWG.Wait()
		if s.proxyRoutes != nil {
			s.proxyRoutes.mu.Lock()
			gw := s.proxyRoutes.embeddedGW
			s.proxyRoutes.embeddedGW = nil
			s.proxyRoutes.mu.Unlock()
			if gw != nil {
				obs.Warn("close embedded gateway", gw.Close())
			}
		}
		if s.nextSys != nil && s.nextSys.egress != nil {
			obs.Warn("close next egress", s.nextSys.egress.Close())
		}
		if mgr := sandbox.Default(); mgr != nil && mgr.Enabled() {
			// s.ctx 已随关机取消：WithoutCancel 保留其值、去掉取消，再加界。
			sctx, cancel := context.WithTimeout(context.WithoutCancel(serverContext(s)), 15*time.Second)
			mgr.Shutdown(sctx)
			cancel()
		}
	}
}

// Restored deadline and worker loops must inherit the same context as new tasks,
// including the side-question checkpoint publisher installed during startup.
func (s *Server) restoreTaskRuntimes() {
	m := s.m
	// reload tasks persisted on disk so the task list survives a restart, and
	// restore persisted paused state (so a task paused before restart stays paused).
	for _, t := range m.LoadExisting() {
		lifecycle := t.lifecycleSnapshot()
		// clear stale 'running' intents from a prior crash/restart (no live worker
		// owns them) so they re-claim instead of spinning forever in the UI.
		if n, _ := t.Store.ResetRunningIntents(); n > 0 {
			log.Printf("[engine] task %s 重置 %d 个残留 running 意图为 open", t.ID, n)
		}
		if lifecycle.Paused {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		}
		// 任务级超时:为每个未终态、带 timeout 的任务起 deadline 协调器,独立于 planner/worker
		// loop——非活跃任务重启后也能在到点后被收尾(deadline 已过则立即走收尾时序)。
		if !isTerminalStatus(lifecycle.Status) {
			s.engine.startDeadlineCoordinator(s.ctx, t)
		}
	}
	obs.Go("scheduler", func() { newScheduler(s).Run(s.ctx) })
	// Restore every task that had already been admitted before shutdown. Starting
	// only the active UI task left other non-queued tasks counted as concurrency
	// occupants without live loops, which could permanently block the persistent
	// FIFO. Paused loops remain idle; queued tasks are admitted below as slots allow.
	for _, t := range m.List() {
		lifecycle := t.lifecycleSnapshot()
		if !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			s.engine.Run(s.ctx, t)
		}
	}
}
