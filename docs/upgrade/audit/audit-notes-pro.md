# ARTEX-Pro 只读审计笔记（三大 AI 自动辅助）

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


- 对象：`~/workspace/artex-next/repos/ARTEX-Pro`，`VERSION=0.3.21`，Go module 名仍为 `github.com/wpsec/ARTEX-local`。
- 方法：仅文件阅读 / grep / find / 文本统计；未运行、构建、测试、安装其任何代码，未在仓库内执行 git。结论均为静态代码证据，未做运行验证。
- 对照：`~/workspace/artex-next/repos/ARTEX`（下称主项目）顶层与依赖文件。

## 1. 规模与技术栈

| 项 | ARTEX-Pro | 主项目 ARTEX（对照） |
|---|---|---|
| 文件总数（不含 .git） | 845 | 946 |
| Go 文件 / 其中 `_test.go` | 417 / 189 | 559 / 276 |
| TS/TSX/JS/Vue 文件 | 207 | 未单独统计 |
| Go+TS+TSX 总行数 | 约 180,332 | 约 250,585 |
| 磁盘占用（不含 .git） | 16M | 19M |
| `agent/`+`server/`+`db/` 顶层 Go 文件 | 317 | 397 |
| skills 目录条目 | 16（`skills/` 下文件 35） | 3（文件 22） |

- 后端：Go 1.26.12（`go.mod`），入口 `cmd/artex/main.go:main()` → `server.NewManager`（`server/manager.go`，连接 PostgreSQL、启动流量代理）→ HTTP 服务。无 Web 框架依赖，用标准库 `net/http` mux（路由集中在 `server/server.go`）。
- 前端：Next.js 16.4.5 + React 19.2.7 + TypeScript + Tailwind 4 + shadcn/Radix + zustand（`web/package.json`）；静态导出后经 `server/webui_embed.go` 的 `//go:embed all:webui/dist` 内嵌进 Go 二进制。
- 数据：PostgreSQL 为唯一数据源（`db/schema.sql` 内嵌、启动迁移，约 50 张表）；另有 `modernc.org/sqlite` 依赖。LLM 抽象来自外部模块 `github.com/Autumn-27/norma v0.4.3`（`llm.Provider`、`agentcore`、`tool`、`transcript`、`permission`），本仓库内没有 LLM 协议实现本体，只有配置/路由层（`agent/provider.go`、`server/task_llm.go`、`llmpool/`、`llmrec/`）。
- 其它：MITM 流量代理 `lqqyt2423/go-mitmproxy`、DNS `miekg/dns`+`projectdiscovery/dnsx`、JWT `golang-jwt/jwt/v5`、WebSocket `gorilla/websocket`；部署形态多（`Dockerfile`/`Dockerfile.kali`/`Dockerfile.lite`、一键安装器 `get.sh`/`get.ps1`/`get.cmd`，完整版捆绑 ZAP/sqlmap/ffuf/nuclei，见 `THIRD_PARTY_NOTICES.md`）。

## 2. LICENSE / NOTICE

- 根 `LICENSE`：GNU AGPL v3 全文（与主项目同为 34,523 字节）。
- `NOTICE.md`（2026-12-18）：声明本仓库是 ARTEX 的独立修改版，基于 `wpsec/ARTEX-Pro` 及其继承的原始 ARTEX（原作者 Autumn-27），由 huocai250 独立维护、非官方渠道；主要修改自述为「移除底层执行限制、增加自动辅助与跨平台一键安装器、Kali 包补充 ZAP/sqlmap/ffuf/nuclei」。
- `web/LICENSE`：MIT，`Copyright (c) 2024 Mohammed Arham Khan`，无文件级覆盖清单；`NOTICE.md` 明确不把该 MIT 扩张解释为覆盖整个 `web/` 或全仓库，也不判断其与根 AGPL 的法律关系——即前端许可范围在仓库内未澄清，复用时需单独核。
- `THIRD_PARTY_NOTICES.md`：OpenJDK 17（GPLv2+Classpath）、ZAP 2.17.0+MCP 插件（Apache-2.0）、sqlmap（GPLv2+）、ffuf/nuclei/templates（MIT）、Puppeteer Core（Apache-2.0）等，并声明不含模型 API Key / 用户 `.env` / 生产库密码。
- 另有 `SECURITY.md`、`CONTRIBUTING.md`、`CLAUDE.md`（`AGENTS.md` 为其符号链接）。

## 3. 三大 AI 系统总览：共同骨架

三者不是三个独立子系统，而是同一个文件 `agent/autoassist.go`（380 行）里的三个函数，挂在 Planner 每轮规划之前：

```
server/engine.go: runRound（任务事件/心跳唤醒，drainTriggers）
  → agent/planner.go: Planner.Plan()（非终局轮，约 448-450 行）
      ctx = intercept.WithTaskContext(ctx, taskID, "planner", emit)
      situational += p.autoAdvance(ctx, taskID, as, ts, goal, triggers, tsx, emit)
  → agent/autoassist.go: autoAdvance()
      assets = db.AssetStore.QueryByTask(taskID, "", 200, 0)   // db/assets.go，assets 表 WHERE task_id = ANY(task_ids)
      ├─ runAutoSurface()   自动攻击面（默认开）
      ├─ runAutoAdvisor()   自动参谋（默认开）
      └─ runAutoChain()     自动续跳（默认关）
      返回文本以「【自动辅助结果（仅作参考…须自行验证）】」拼进本轮 situational，
      随 user input 一起喂给主 Planner 的 agentcore 会话（captureRun）
```

装配点：`server/task_llm.go:agentsForTask()` 为每个任务构建 `taskAgentBundle`，其中
`pl.SetAutoSurfaceEnabled(s.m.AutoSurfaceEnabled)` / `SetAutoAdvisorEnabled` / `SetAutoChainEnabled`（传函数指针、每轮实时读设置）+ `pl.SetAutoPrecheck(...)`（转发到 `s.m.interceptor.Precheck(ctx, 0, source, tool, args)`）。Planner 的 LLM provider 是 `taskLLMRuntime{agentKey:"planner"}`，即与主规划者同一条模型路由（agent 绑定 → 任务 LLM 配置链 → 全局，`server/task_llm.go:current()`）。

共同机制：

- **预检门**：`agent/autoassist.go:autoAllowed()` → `AutoPrecheck` 回调 → `intercept/intercept.go:Interceptor.Precheck()`：先 `Match()` 匹配 `intercept_rules` 表规则（allow/deny/ask），未命中再走可选 LLM 判官 `Judge()`（设置 `llm_judge_enabled`，默认关），仍无结论则 allow。allow/deny 经 `Interceptor.Log()` → `db.CreateDecidedIntercept` 落 `intercept_pending` 表（已决行，`audit` JSONB 内含 `auto_source`，见 `intercept/trace.go:auditFor`、`db/intercept_detail.go`）；ask 经 `HandleAsk()` 建 pending 行并阻塞等人工/超时。来源标记分别为 `auto-surface` / `auto-advisor` / `auto-chain`（常量在 `autoassist.go` 头部）。
  - 注意文档与代码不一致：`docs/2026-12-17-自动辅助.md` 称「生产默认不装配阻止自动动作的审批/限制层」，但代码在 `agentsForTask` 中确实装配了 interceptor 预检；只是默认无规则、判官默认关时实际放行。设置页文案（「需要审批的动作仍会进入审批队列」）与代码一致、与 docs 不一致。
- **状态管理**：配额计数在内存 `Planner.autoStates map[int64]*autoState`（`agent/planner.go` 字段 + `autoMu` 锁），**不落库**。Planner 实例按任务缓存在 `server.taskAgents`；进程重启或 `invalidateTaskAgents()`（LLM 配置变更等触发，`server/server.go`、`server/server_mgmt.go` 多处调用）后三项配额全部重置——「每任务最多 N 次」实际是「每 Planner 实例生命周期最多 N 次」。
- **活动记录**：三者都经 `emitAuto` 发 `db.Activity{Worker:"planner", Kind:"auto_surface"|"auto_advisor"|"auto_chain"}` → `server/engine.go:emitActivity()` → `db.ExplorationStore.AppendActivity()` 落 `activity` 表并 SSE 广播。前端无针对这三个 kind 的专门渲染（grep `web/src` 仅设置页与 `types.ts` 命中），按通用活动条目展示。
- **开关 API/前端**：`GET /api/settings`（`server/server.go:getSettings/settingsPayload`）与 `PUT /api/settings`（`putSettings`）读写 `auto_surface_enabled` / `auto_advisor_enabled` / `auto_chain_enabled`；默认值在 `server/manager.go:AutoSurfaceEnabled/AutoAdvisorEnabled`（true）/`AutoChainEnabled`（false），经 `db/settings.go:GetBool/SetBool` 存 `settings` KV 表。前端 `web/src/app/(main)/system/settings/page.tsx` 的「AI 自动辅助」卡片三个 Switch，经 `web/src/lib/api.ts:api.settings/setSettings` 调用，类型定义在 `web/src/lib/types.ts:Settings`。无独立的自动辅助 API 路由（不能手动触发、不能查配额/历史，除活动流外）。

## 4. 自动攻击面（auto_surface，默认开）

调用链：

1. 入口/触发：`autoAdvance` 中 `autoOn(p.autoSurfaceFn)`（nil 也算开）且资产仓非空；配额 `surfaceAttempts < 2`，且第二次仅当资产数比上次记录增加时才跑（计数在真正探测前就递增，失败也耗次）。
2. 上下文构建：从 `QueryByTask` 的至多 200 个资产里按返回顺序取前 5 个去重后的 `http://`/`https://` URL（`runAutoSurface`）。不做域名去重、不按价值排序、不复核 task_scope/授权范围——信任资产表本身。
3. 工具执行：无 LLM 调用。逐 URL 先 `autoAllowed(..., "auto-surface", "WebFetch", {url,method:GET})` 预检，通过后用裸 `net/http.Client` 发单个 GET：5 秒超时、`CheckRedirect` 返回 `ErrUseLastResponse` 不跟随跳转、UA `ARTEX-auto-surface/1.0`、响应体 `io.LimitReader(...,2049)` 截断到 2048 字节并压缩空白。**不走**任务的 MITM 记录代理、不带代理 CA、不进 traffic 录制（与 Planner 工具 WebFetch 的路径不同）。
4. 状态/持久化：结果文本（状态码、Content-Type、正文片段）只拼进本轮 Planner 上下文 + 一条 `activity(kind=auto_surface)` 记录；**不回写 assets 表**（不更新 status_code/page_title/technologies 等）、不建 fact/finding 节点。预检审计落 `intercept_pending`（见共同骨架）。
5. API/前端：仅设置开关（见上）。

判定：**真实实现，但极薄**。是确定性代码真发 HTTP 请求，不是界面/Prompt 冒充；但能力等同「对前 5 个资产 URL 各 curl 一次取 2KB 片段喂给 Planner」，没有端口/子域/指纹/目录等攻击面扩展逻辑（那部分在本仓库是另一条线：`skills/redteam-cyberspace-attack-surface` + `server/cyberspace_discovery.go` 的 `search_cyberspace_attack_surface` 工具，与自动攻击面无关、且需 Worker 主动调用）。每任务最多 2 轮 × 5 URL，覆盖面很小；URL 来源仅限已有资产，不产生新资产。

## 5. 自动参谋（auto_advisor，默认开）

调用链：

1. 入口/触发：`autoAdvance` 中开关开、`p.prov != nil`、资产非空；配额 `advisorAttempts < 2` 且距上次 ≥260 秒。注意资格检查与计数递增不在同一临界区（检查在 `autoAdvance`、递增在 `runAutoAdvisor` 预检通过后），并发规划轮理论上可双跑；计数在调用前递增，失败/超时也耗次。
2. 上下文构建（`runAutoAdvisor` 拼 brief）：任务目标截断 1200 runes；资产摘要至多 25 条（type/URL/IP/端口/服务名/标题截断 80）；`db.ExplorationStore.ListByKind(db.KindFact, 20)` 最近 20 条 fact 的 payload 各截断 400；`agent/tools.go:ToolSet.graphOverviewData()` 图谱概览 JSON 截断 3000。无 finding 专门列表（靠 fact 与图谱概览间接带入）、无流量/证据原文。
3. LLM 调用：`p.prov.Complete(callCtx, llm.CompletionRequest{System:[autoAdvisorPrompt], Messages:[UserText(brief)], MaxTokens:≤1200, Thinking:"disabled"})`，20 秒超时。`p.prov` 即 Planner 同一 `taskLLMRuntime`（`server/task_llm.go:Complete()` → `completeTaskLLM()` → 选中 profile 的 `provider.Complete`，含同 provider 重试与额度耗尽时任务链故障转移；`llmrec.WithTaskID` 标记使调用可被 LLM 记录/用量统计捕获，落 `llm_records`/`llm_usage` 视开关）。所以「独立参谋」只是**同模型的一次独立无工具调用**，不是独立模型/独立 profile/多模型互审。System prompt 为 `autoAdvisorPrompt` 常量：要求只给可验证假设、输出 JSON 字符串数组至多 4 条。
4. 工具：无。不给工具、不执行任何动作，输出经 `parseAutoAdvice()` 解析（优先抽 JSON 数组，失败按行切分），至多 4 条、每条截断 300 runes。
5. 状态/持久化：建议文本拼进本轮 Planner 上下文（标注待验证）+ `activity(kind=auto_advisor)`；不建节点、不写 fact/finding、不单独存表。失败/无建议只发活动记录并回退常规规划，不影响主流程。预检在调用前以 tool 名 `auto_advisor` 过 `autoAllowed`（该工具名不在 `intercept` 默认启用工具集内，但 `Precheck` 不查启用集、直接匹配规则+判官）。
6. API/前端：仅设置开关。

判定：**真实实现（Prompt + 一次真实 LLM 调用 + 解析/限流）**，不是纯界面。但深度就是「单次同模型自问自答式假设生成」：无工具验证、无多轮辩论、无与主规划的结论对照/投票，每任务至多 2 次。价值取决于主 Planner 是否采纳，代码层无采纳追踪。

## 6. 自动续跳（auto_chain，默认关）

调用链：

1. 入口/触发：`autoAdvance` 中 `p.autoChainFn != nil && p.autoChainFn()`（nil=关，与前两者相反）；`runAutoChain` 要求本轮 `triggers` 中含 `Kind=="finding"` 的事件（由 `server/manager.go` 在 worker 报告 finding 时 `pendingTriggers` 追加 `TriggerEvent{Kind:"finding", IntentID, Detail:summary}`，经 engine `drainTriggers` 传入 `Plan`）。只取**第一个** finding 触发，多条 finding 同轮只处理一条。任务暂停/终局轮不跑（`Plan` 非终局分支才调 `autoAdvance`，且 goalless 任务不进 Planner）。
2. 上下文构建：无 LLM 调用。意图文案是固定模板：`围绕已确认漏洞继续验证利用链与实际影响：<finding.Detail 截断300>。先复核证据，再探索…`。不读 finding 节点详情、不读证据/资产关联。
3. 工具/执行：预检 `autoAllowed(..., "auto-chain", "auto_chain", args)` 通过后，单次触发建至多 2 条意图（`remaining = 3 - chainIntents` 与 2 取小）：`db.ExplorationStore.AddIntent(payload, priority=5, anchors=nil, origin="auto-chain")` → `AddNode("intent", ..., state="open", ...)` 落 `exploration_nodes` 表，payload 含 `summary`（截断 500）与 `auto_source:"auto-chain"`。第二条与第一条文案完全相同、仅后缀「（续跳分叉 2）」——不是两个不同方向。随后 `OriginFactID()` 取任务根 fact，`Link(origin, db.RelDerivedFrom, id)` 在 `exploration_edges` 建 `derived_from` 边；**不关联到触发它的 finding 节点**（`finding.IntentID` 未被使用），意图也**无资产锚点**（anchors=nil，不写 `exploration_anchors`）。docs 称「尽量关联来源事实」，实际关联的是任务根节点，与具体漏洞无关。
4. 状态/持久化：意图是真实落库的 open intent，后续由 engine 的 worker 领取执行（与 Planner 派的意图同路）；配额计数 `chainIntents` 仅内存（重启重置，见共同骨架）。活动记录 `activity(kind=auto_chain)` + 预检审计同前。返回文本告知 Planner 已建意图 id，避免重复派活靠 Planner 自觉。
5. API/前端：仅设置开关；意图本身在任务图/意图列表中以普通意图呈现（origin/payload 带 auto-chain 标记，前端无专门标识渲染）。

判定：**真实实现（确定性派生意图并落库、真会被 worker 执行）**，不是界面/Prompt。但智能含量最低：模板文案 + 同文复制一条「分叉」，无 LLM 参与、无方向分化、无 finding/资产锚定，每任务至多 3 条（实际两次触发即耗尽：2+1）。更像「finding 后自动补一条跟进待办」的防停摆兜底，而非利用链推理。

## 7. 与主项目 ARTEX 的目录差异（顶层）

- Pro 独有：`AGENTS.md`/`CLAUDE.md`、`CONTRIBUTING.md`、`Dockerfile.kali`、`Dockerfile.lite`、`NOTICE.md`、`SECURITY.md`、`THIRD_PARTY_NOTICES.md`、`VERSION`、`dev_docs/`（72 个文件，开发/评审/历史记录）、`docker-compose.local.yml`、一键安装器 `get.sh`/`get.ps1`/`get.cmd`、`tools/`（ffuf、report-eval）。
- 主项目独有：`Dockerfile.gateway`、`Dockerfile.sandbox`、`HTTP_USER_AGENT.md`、`README_EN.md`、`internal/`（dockerproxy/httpidentity/netguard/sandbox/toolguard/webfetch）、`llmhttp/`。
- 共同顶层目录规模对比（文件数）：`agent` 67 vs 81、`server` 151 vs 196、`db` 107 vs 121、`intercept` 8 vs 22、`traffic` 12 vs 32、`web/src` 206 vs 298、`skills` 35 vs 22、`docs` 7 vs 2。整体 Pro 是更小的分支：主项目多出的沙箱/网关/网络防护与更厚的 intercept/traffic/web 代码在 Pro 中不存在或已裁剪；Pro 多出的是安装器、Kali 工具捆绑、dev_docs 与更多 skills。
- 三大自动辅助在主项目中**完全不存在**：主项目无 `agent/autoassist.go`，全仓 grep `auto_surface_enabled`/`runAutoSurface`/`autoAdvance` 无命中。即三者是 Pro 分支（huocai250 修改版）新增，移植时是净新增、非与主项目同名功能对齐。

## 8. 依赖差异

Go（`go.mod` 对比）：

- module 名不同：Pro `github.com/wpsec/ARTEX-local` vs 主项目 `github.com/Autumn-27/artex`；Go 版本 1.26.12 vs 1.26.10。
- Pro 缺主项目的直接依赖：`gvisor.dev/gvisor`（沙箱）、`mvdan.cc/sh/v3`（shell 解析）——与 Pro 无 `internal/sandbox` 等目录对应；`golang.org/x/sys` 在 Pro 降为间接依赖。
- Pro 把 `gorilla/websocket` 提为直接依赖（主项目为间接）；其余直接依赖相同（norma、jwt、uuid、pgx、compress、go-mitmproxy、dns、dnsx、x/crypto、x/net、x/text、modernc sqlite），但版本普遍更新（pgx 5.12.0 vs 5.10.0、sqlite 1.63.0 vs 1.52.0、x/crypto 0.60.0 vs 0.58.0 等），个别更旧（go-mitmproxy 1.9.2 vs 1.9.5）。

前端（`web/package.json` 对比）：

- Pro 缺主项目的 `@codemirror/*`（7 个包）与 `i18next`/`react-i18next`（Pro 无 i18n、无 CodeMirror 编辑器，对应 `web/src` 文件更少）；Pro 独有 `sharp` 与 dev 依赖 `@playwright/test`（含 `test:e2e` 脚本，主项目对应为 `test:i18n`）；`next` 版本 Pro 16.4.5 vs 主项目 16.2.9，其余依赖版本基本一致。
- Pro 前端另有 `web/e2e/`（7 个 Playwright spec）与 `web/AGENTS.md`，主项目有 `web/vercel.json` 而 Pro 无。

## 9. 测试情况（静态清点，未运行）

- 全仓 189 个 `_test.go`、约 847 个 `func Test*`；前端 7 个 Playwright e2e spec（`web/e2e/`）；CI 有 `.github/workflows/ci.yml` 与 `release.yml`。许多 Go 测试依赖真实 PostgreSQL（多包 `testmain_test.go` 取 advisory lock），非纯单元测试。
- 与三大功能直接相关的测试只有 5 个：
  - `agent/autoassist_test.go` 3 个：`TestParseAutoAdviceBoundsAndTreatsTextAsPlain`（参谋输出解析上限）、`TestAutoSurfaceBlockedByPrecheckMakesNoRequest`（预检拦截时不发请求）、`TestAutoSurfaceIsBoundedGetWithoutRedirect`（仅 GET、不跟随跳转、来源标记）。
  - `intercept/precheck_test.go` 2 个：`TestPrecheckHonorsRuleAndTagsSource`、`TestAuditForCarriesAutoSource`。
- 缺口：自动参谋的真实 LLM 调用路径、自动续跳的意图创建/配额/来源标记、`autoAdvance` 的触发与配额逻辑、设置 API 三字段读写，均无测试。`docs/2026-12-17-自动辅助.md` 声称「自动续跳配额与来源标记」有定向单元测试覆盖，与实际测试文件不符。`agent/verification_workflow_test.go` 中仅把 surface/advisor 关掉以隔离其它测试。文档亦自承完整集成（真实模型+数据库）未被单元测试覆盖，`CHANGELOG.md` 称未实机验证带真实模型的全自动任务。

## 10. 硬编码密钥扫描（只记位置，不抄值）

扫描模式：`sk-` 形 key、AWS `AKIA`、GitHub token、私钥块、Bearer 字面量、`(api_key|password|secret|token) = "..."` 赋值形。结果：

- 未发现真实形态的 API key / 云凭据 / 私钥块。`sk-` 与 Bearer 命中均为误报（注释/标识符子串、前端测试与 mock 数据：`web/src/lib/delivery-report.test.ts`、`web/src/lib/mock/data.ts` 等）。
- 赋值形命中集中在测试夹具与脚本变量：`get.sh:231-232`、`reset-password.sh:211`（脚本内变量赋值/导出，非写死凭据）、`cmd/artex/zap_test.go:16`、`notify/*_test.go` 多处、`server/*_test.go` 多处（cyberspace/mcp_secrets/report_eval 等）、`web/e2e/login.spec.ts:7,33`。均为测试用假值或运行时生成值的变量名，静态看不像真实密钥；如需确认应逐个人工复核，本审计未抄录其值。
- `.env.example` 仅键名占位（`POSTGRES_PASSWORD`、`ANTHROPIC_API_KEY`、`OPENAI_API_KEY` 等）；`config.example.json` 仅示例结构。与 `THIRD_PARTY_NOTICES.md`「不含 API Key/用户 .env/生产库密码」的声明一致。

## 11. 结论：真实实现程度

| 功能 | 性质 | 真实程度 | 主要短板 |
|---|---|---|---|
| 自动攻击面 | 确定性代码真发 GET | 真实现、极薄 | ≤2 轮×5 URL、2KB 片段；不扩展新资产、不回写资产表、不走流量代理；与「攻击面发现」名不副实 |
| 自动参谋 | Prompt + 同模型单次 Complete | 真实现、浅 | 同 Planner 模型非独立参谋；无工具/多轮/对照；≤2 次/任务；采纳与否无追踪 |
| 自动续跳 | 模板文案确定性派意图落库 | 真实现、最浅 | 无 LLM；两条意图同文复制；不锚 finding/资产；默认关；≤3 条/任务 |

三者共同点：都真实接进了 Planner 主循环（非界面摆设、非仅 Prompt 文案），有开关、配额、超时、预检审计与活动记录；但都是「规划前的一层薄辅助」，产出以参考文本为主（续跳除外），配额状态不落库、重启即重置，测试覆盖仅 5 个用例且续跳/参谋调用路径无测试。移植到 ARTEX-Next 时可整体搬 `agent/autoassist.go` + Planner 注入点 + 设置三字段，但应先决定：配额是否落库、续跳是否锚定 finding 与资产并做方向分化、攻击面是否与资产回写/流量代理打通、参谋是否用独立 profile。
