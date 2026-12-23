// ARTEX NEXT Phase 9 接线（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0）
// next/ 子系统挂入旧 server mux：与旧 API 同走 requireAuth JWT 鉴权，不新增免鉴权入口。
// LLM 经 next_llm.go 适配器接旧 llmpool（Phase 10），无激活 profile 时三大 AI 规则降级。
package server

import (
	"log"
	"net/http"
	"os"

	"github.com/Autumn-27/artex/next"
)

type nextSystem struct {
	store *next.PGStore
	tasks *next.TaskManager
	coord *next.Coordinator
	tools *next.ToolSystem
}

// registerNextRoutes 构建 next 子系统并注册 /api/next/* 到主 mux。
// m.pg 为 nil 时查询接口明确 503，分析接口仍可内存运行（配额/落库为空实现）。
func (s *Server) registerNextRoutes(mux *http.ServeMux) {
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
	reg := next.NewToolRegistry()
	tools := next.NewToolSystem(reg)
	if store != nil {
		tools.Audit = store
	}
	if err := tools.RegisterBuiltins(); err != nil {
		log.Printf("[next] register builtin tools: %v", err)
	}
	// 真实工具执行器默认不启用：部署配置 ARTEX_NEXT_TOOL_EXEC=on 才接 ExecRunner，
	// 且仍受范围/审批/CRITICAL 门控；工具 Path 未配置时 Health 报 unavailable。
	if os.Getenv("ARTEX_NEXT_TOOL_EXEC") == "on" {
		tools.Runner = next.ExecRunner{}
	}
	adapter := nextLLMAdapter{s: s} // Phase 10：接旧 llmpool，无配置时三大 AI 规则降级
	surface := &next.AttackSurface{LLM: adapter, Quota: quota, QuotaLimit: 100}
	advisor := &next.Advisor{LLM: adapter, Tools: reg, Quota: quota, QuotaLimit: 100}
	followup := &next.Followup{LLM: adapter, Tools: reg, Quota: quota, QuotaLimit: 100} // Enabled 默认 false
	intranet := &next.Intranet{Quota: quota, QuotaLimit: 100}
	if store != nil {
		surface.Store = store
		advisor.Store = store
		followup.Store = store
		intranet.Store = store
	}
	coord := next.NewCoordinator(tasks)
	if store != nil {
		coord.Sink = store.SaveEvent
	}
	_ = coord.Register(next.AgentAttackSurface, surface.Handler())
	_ = coord.Register(next.AgentAdvisor, advisor.Handler())
	_ = coord.Register(next.AgentFollowup, followup.Handler())
	_ = coord.Register(next.AgentIntranet, intranet.Handler())
	s.nextSys = &nextSystem{store: store, tasks: tasks, coord: coord, tools: tools}

	// 既有独立 handler 以子树挂载（路径不变，向后兼容）。
	mux.Handle("/api/next/attack-surface", (&next.AttackSurfaceAPI{Analyzer: surface, Tasks: tasks}).Handler())
	mux.Handle("/api/next/attack-surface/", (&next.AttackSurfaceAPI{Analyzer: surface, Tasks: tasks}).Handler())
	mux.Handle("/api/next/advisor", (&next.AdvisorAPI{Advisor: advisor, Tasks: tasks}).Handler())
	mux.Handle("/api/next/advisor/", (&next.AdvisorAPI{Advisor: advisor, Tasks: tasks}).Handler())
	mux.Handle("/api/next/followup", (&next.FollowupAPI{Followup: followup, Tasks: tasks}).Handler())
	mux.Handle("/api/next/followup/", (&next.FollowupAPI{Followup: followup, Tasks: tasks}).Handler())
	mux.Handle("/api/next/intranet", (&next.IntranetAPI{Intranet: intranet, Tasks: tasks}).Handler())
	mux.Handle("/api/next/intranet/", (&next.IntranetAPI{Intranet: intranet, Tasks: tasks}).Handler())
	mux.Handle("/api/next/tools", (&next.ToolAPI{Tools: tools, Tasks: tasks}).Handler())
	mux.Handle("/api/next/tools/", (&next.ToolAPI{Tools: tools, Tasks: tasks}).Handler())
	// Phase 9 查询/任务接口（更具体路径优先于子树，ServeMux 按最长匹配）。
	(&next.QueryAPI{Store: store, Tasks: tasks}).Register(mux)
}
