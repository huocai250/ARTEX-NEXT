# 三大AI调用链追踪

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见同目录 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（2026-12-24 已补齐收录至本目录）。


三者主项目均不存在，Pro新增，核心 agent/autoassist.go(380行)，挂 agent/planner.go:Planner.Plan() 非终局轮规划前，server/task_llm.go:agentsForTask() 注入开关与interceptor预检。开关经 GET/PUT /api/settings 存settings表，前端设置页三Switch，无独立API。

1. 自动攻击面(默认开,真实现极薄)：确定性代码对资产表前5 URL真发GET(5s超时/不跟随/截2KB)→拼Planner上下文+activity记录；每任务≤2轮；不扩展资产、不回写assets、不走MITM。
2. 自动参谋(默认开,真实现浅)：Planner同模型无工具Complete(20s/≤1200tok)，上下文目标+25资产+20fact+图谱截断→parseAutoAdvice≤4条假设注入参考文本；每任务≤2次冷却260s；非独立模型。
3. 自动续跳(默认关,真实现最浅)：无LLM，finding触发固定模板AddIntent落库exploration_nodes(单次2条每任务≤3,worker真执行)；第二条同文加后缀，不锚定finding节点、无资产锚点。

短板：配额内存Planner.autoStates不落库重启重置；测试仅5个，续跳/参谋路径无测试；docs/2026-12-17-自动辅助.md两处与代码不符。结论：可作原型参考，NEXT须按V4.0重写为Coordinator统一调度+持久化配额+证据锚定，不得原样宣称完整迁移。

## NEXT 调用链（2026-12-24 第二轮，生产接线实查）
- 三大 AI 不再是死代码：UnifiedTasks/FeedLegacy/WritebackSink/ExecutePlan 均有生产调用（next_pipeline.go、coordinator.go、system_api.go executeApproval）。
- 续跳审批分级：HIGH/CRITICAL 待审批，LOW/MEDIUM 自动执行（followup.go 按工具注册表风险）。
- 横向/隧道：DefaultLateralExecutor 真实 TCP 可达+横幅验证；隧道转发端点 POST /api/next/sessions/{id}/tunnel/forward（hijack 双向转发）+列表/关闭端点。
- 故障转移严格选路：AgentClient 恒 Strict，候选=首选+Assignment 备用+全局 Fallback（开启时）+llmpool 兜底（仅 chat）；能力过滤生效，UNVERIFIED 不算支持。

## 第五轮追踪（2026-12-24）
- 旧路径执行链：Bash/自定义工具/WebFetch 统一经 LegacyGate，第五轮补未知命令/版本 stem/间接目标/tar·sed exec 四类绕过面，HIGH 审批放宽路径在 Scope+DNS 校验后才消费批准。
- 集群执行链：Worker 注册（失败重试）→心跳→claim→本地 ToolSystem 门控（HIGH 经控制面 verify 校验+消费，限 Worker/admin）→complete 回报失败留痕。
- LLM 链：插件 kind 经真协议注册进入 NewProviderClient，能力声明门控 audio/vision/tool-use/json，不静默丢失。
