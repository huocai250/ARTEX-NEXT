# ARTEX 主项目只读审计笔记

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


> 作者：火柴 (huocai250) · 参考 ARTEX 项目（`~/workspace/artex-next/repos/ARTEX`，module `github.com/Autumn-27/artex`）
> 审计方式：仅文件阅读 / grep / find 文本查看，未运行、构建、测试、安装任何代码，未在仓库内执行 git。

## 1. 规模与目录结构

- 全仓文件 975 个（不含 .git 内部）；Go 文件 559 个、约 15.9 万行；前端 TS/TSX/JS/JSX 约 273 个（`web/src` 内 .tsx 198 + .ts 73）。
- 顶层目录：`agent/`(81 go) `server/`(196) `db/`(120) `traffic/`(32) `notify/`(26) `intercept/`(22，含 `jev/` 子包) `internal/`(35，子包 dockerproxy/httpidentity/netguard/sandbox/toolguard/webfetch) `cmd/artex`、`cmd/artex-gateway`、`config/`、`guard/`、`llmhttp/`、`llmpool/`、`llmrec/`、`mcphttp/`、`enrich/`、`evidence/`、`report/`、`selfupdate/`、`sidequestion/`、`skills/`(api-recon/playwright-cli/scopesentry)、`web/`、`docs/`、`scripts/`、`screenshots/`。
- 文档：`README.md`(53KB)、`README_EN.md`、`CHANGELOG.md`(110KB)、`HTTP_USER_AGENT.md`；`docs/` 仅 2 篇（jev-integration-review、漏洞流量证据），大量设计文档以注释形式引用（docs §x）但不在仓内。

## 2. 技术栈

### Go（go.mod，go 1.26.10）
直接依赖 15 个，关键：
- `github.com/Autumn-27/norma v0.4.3` — 同作者 Agent SDK（agentcore/llm/tool/permission/transcript/harness/hook/mcp），是全系统地基。
- `jackc/pgx/v5`（PostgreSQL 驱动）、`modernc.org/sqlite`（纯 Go SQLite，流量索引/备份用）。
- `lqqyt2423/go-mitmproxy`（流量录制代理）、`projectdiscovery/dnsx` + `miekg/dns`（DNS 资产富化）、`gvisor.dev/gvisor`（沙箱网络栈）、`mvdan.cc/sh/v3`（shell 静态分析，intercept 用）、`golang-jwt/jwt/v5`、`google/uuid`、`klauspost/compress`、golang.org/x/{crypto,net,sys,text}。
- 无 Web 框架：`server/` 用标准库 `net/http` ServeMux（Go 1.22+ 方法+路径模式路由）。

### 前端（web/package.json，name=artex-web，version 2.2.0）
- Next.js ^16.2.9 + React 19.2.7 + TypeScript；`build:static`（NEXT_EXPORT=1）静态导出后 embed 进 Go 二进制（`server/webui_embed.go` / `webui_stub.go`，build tag `embedui`）。
- UI：shadcn + radix-ui + @base-ui/react + Tailwind CSS 4（@tailwindcss/postcss）+ lucide-react + next-themes。
- 数据/状态：zustand、react-hook-form + zod、@tanstack/react-table。
- 可视化：@antv/g6 + graphin（探索图）、@xyflow/react、recharts、d3-geo/topojson（地图）、@fullcalendar/react、CodeMirror 6（repeater 编辑器）。
- i18n：i18next + react-i18next；工具链 Biome（lint/format）、husky + lint-staged。

## 3. 架构（各目录职责与关键文件）

系统定位：AI 自主渗透测试平台。核心循环：Planner 读探索图生成 intent → 多 Worker 并发领取 intent 用真实工具执行 → 事实/漏洞写回图 → 图变化再唤醒 Planner。无模拟模式，必须有 LLM（`server/engine.go` Engine 注释）。

- `cmd/artex/main.go`：入口，flag `-addr :8787`、`-proxy 127.0.0.1:8788`（流量录制代理）、`-data` 数据目录。
- `cmd/artex-gateway/`：沙箱全流量透明代理网关（iptables/TUN，Linux 实现 + other 平台 stub），独立二进制/镜像。
- `agent/`（81 文件）：三类执行 agent + 通用对话 agent：
  - `mainagent.go` MainAgent：人机接口编排者，只读观察 + 注入 hint/intent，不跑自主循环。
  - `planner.go` Planner：事件驱动规划者，图变化（debounce）时生成 0..N intent，是唯一 intent 生成者；含每任务 todos 草稿板、Compactor 冷节点压缩。
  - `worker.go` Worker：领取单个 intent，用 Bash（沙箱内 kali 类工具链、经录制代理）执行，写回事实后停止；含 WebSearchOpts（ddgs/brave-free/tavily/deepseek 四后端）。
  - `chat.go` ChatAgent：与任务无关的通用对话 runner（chat 页），任意内置/自定义 agent 可聊。
  - `goals.go` 目标分解器（抽约束 set_constraints + 拆目标 set_goals）；`retester.go` 漏洞复测 agent；`intelligence.go` 情报；`finding_*.go` 漏洞记录/工作流/案例；`compaction.go`+`coldgraph.go`+`noa.go` 上下文压缩（冷图摘要 + 实验性 noa）；`auto_title.go` 会话自动标题；`capture.go` 流量捕获审批；`credentials.go` 凭据工具；`deferred.go` 延迟工具（schema 隐藏、按需解锁）；`prompt.go`/`promptcatalog.go` 提示词目录；`provider.go` LLM 配置与工厂；`request_limiter.go` 请求限流；`assembly.go` 工具装配/ToolAugment 钩子；`sandbox_tools.go`、`confined_fs_tools.go` 受限文件工具；`gemini.go`、`deepseek_search.go` 厂商特化。
  - 内置 agent key（`db/db.go` builtinAgents seed）：mainagent/planner/worker/goals/auto/asset_mapper/pentest（另有 retester 等会话型 agent）。
- `server/`（196 文件，最大包）：HTTP API + 运行时编排。
  - `server.go` Server 结构体、路由注册（单文件 344 处 HandleFunc）、LLM 配置加载/应用（loadLLMConfig/applyLLM/providerForProfile）、chat agent 解析。
  - `manager.go` Manager/Task：任务生命周期、每任务探索 store、共享资产 store。
  - `engine.go`+`engine_workers.go`+`engine_timeout.go`：探索循环引擎（唤醒 planner、worker 池、超时/重试/配额处理）。
  - `orchestration.go`：跨任务编排 host 工具（spawn/pause/读其他任务）。
  - `assembly.go`：agent 装配接线；`scheduler.go`+`schedules.go`+`calendar_schedule.go`+`triggers.go`：定时/事件触发器与日历排程。
  - `auth.go`（bcrypt 密码哈希 + JWT HS256、7 天 TTL、jwt.key 落盘）+ `basic_auth.go`。
  - `mcp_server*.go`：把 ARTEX 自身暴露为 MCP Server（API token 鉴权、scope 分级：read/task_create/task_control，工具 list_tasks/get_task/spawn_task/pause_task/add_task_hint 等）；`mcpdiscover.go`/`mcpstdio.go`：接入外部 MCP（stdio）。
  - `customtool.go`：用户自定义工具执行器（command/script(Python)/http 三种 kind）。
  - `proxy_*.go`/`forward_proxy.go`/`repeater.go`：代理池、出口黑名单、流量重放器；`sandbox_api.go` 沙箱容器管理；`skill_zip.go` 技能包上传；`sync_scopesentry.go` ScopeSentry 同步；`system_backup.go`/`system_metrics*.go` 备份与系统指标；`update.go` 一键更新接口；`broadcast.go` 实时广播；`workspace.go` 工作区文件；`annual_report.go` 年度报告；`notify_api.go` 通知渠道 API；`side_questions.go` 旁路提问。
- `db/`（120 文件）：PostgreSQL 数据层，见 §4。
- `guard/guard.go`：安全边界层——PreToolUse 钩子、审计日志、失败归因（Observer/G5）；破坏性/外泄门控已改为 DB intercept 规则（内置规则可禁用/删除），RoE 授权范围机制已移除。
- `intercept/`：用户可配置工具调用拦截（allow/deny/ask 三动作，ask 落 intercept_pending 等用户在 `/api/intercept/pending/{id}/decide` 审批，超时可配）；含 shell 静态分析（`shell_static.go`、`static_sed.go`、`python_shell_environment.go`）、LLM 裁判（`jev/`、`judge_retry.go`、`prompt.go`）、脚本规则（`scripts.go`）。
- `llmpool/pool.go`+`health.go`：多 LLM profile 故障转移链（Rank 排序、同 Rank 轮转分摊、窗口装不下跳过、健康检查策略）。
- `llmhttp/client.go`：LLM 出站 HTTP 客户端（http/https/socks5 代理，空代理=直连且不继承环境变量）。
- `llmrec/`：LLM 请求/响应录制（capture.go，落 llm_records 表）。
- `mcphttp/client.go`：远程 MCP 客户端（Streamable HTTP 2025-06-18 + 旧 SSE 2024-11-05），工具名 `mcp__server__tool`。
- `traffic/`：流量录制子系统——嵌入 go-mitmproxy，HTTP 交换写文件树 + SQLite 索引（`traffic.go`、`netflow_store.go`）；含透明代理、DNS 嗅探、SSRF 防护、出口黑名单、gVisor netstack、CA 证书包、归档/回收。
- `internal/sandbox/`：Docker 沙箱容器管理（docker_client/manager/types/path）；`internal/toolguard/`：工具执行守卫（bash 包装、env 清洗、cgroup 限额、进程树 kill、输出封顶）；`internal/netguard/`、`internal/dockerproxy/`（Docker socket 代理）、`internal/httpidentity/`（UA 身份）、`internal/webfetch/`（网页抓取）。
- `notify/`：漏洞推送渠道适配（钉钉/飞书/企业微信/Telegram/邮件/Webhook，叶子包只依赖标准库，含签名/脱敏/SSRF 防护）。
- `enrich/enrich.go`：非 AI 资产自动补全（dnsx 解析 + HTTP 探测写回资产图）。
- `evidence/store.go`：漏洞证据独立保存（不随流量清理）；`report/report.go`+`findings.go`：Markdown 报告渲染。
- `sidequestion/`：旁路提问服务（单次 completion、无 harness/工具，带上下文预算文档 CONTEXT_BUDGET.md/VALIDATION.md）。
- `selfupdate/`：页面一键更新（GitHub Release 拉二进制、校验、暂存、启动时原子换装、回滚）。
- `config/config.go`：配置加载（config.json、PostgresDSN 解析、skill_dir、DSN 脱敏 Redact）。

## 4. 数据库

- 主库 PostgreSQL（pgx 驱动，`db/db.go` 包注释明确"取代旧 graph 单文件 SQLite"）；连接池上限 32。DSN 来源优先级：环境变量 `ARTEX_PG_DSN` > config.json，无内置默认、未配置直接报错；启动时自动建库（ensureDatabase）。
- 迁移方式：无版本化迁移工具。`db/schema.sql`（1731 行，go:embed）启动时整份执行：63 张表 `CREATE TABLE IF NOT EXISTS` + 122 条 `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` 类幂等 DDL + 106 个索引；用 `pg_advisory_lock`（key 7337741001）串行化多实例启动 DDL，死锁（40P01）退避重试；长归档事务用 advisory_xact_lock 与启动 DDL 互斥。另有代码内建表：`llm_records`（db/commands.go，含 llmRecordsMigrate 加列）、`llm_usage`（db/llm_usage.go）。
- 主要表（63 张）：companies/assets/company_scope（资产）、explorations/exploration_nodes/edges/anchors（探索图）、tasks/task_archives/task_templates/task_relations/task_asset_links/task_llm_profiles/task_scope/task_constraints/task_categories/task_intelligence/task_metadata 相关、llm_profiles/llm_profile_health、agents/agent_prompts/agent_prompt_vars/agent_visibility/agent_skill_visibility/agent_triggers、mcp_servers/mcp_tools_cache、tools/tool_usage/skill_usage、conversations/conversation_activities、findings/finding_retests/finding_cases 及成员/事件/建议/评审子表、intercept_rules/intercept_pending/asset_intercept_rules/task_intercept_rules、traffic_evidence_snapshots/finding_traffic_bindings、notification_channels/events/deliveries、schedules（task_schedules/task_schedule_tasks/task_schedule_history/scheduler_state）、side_question_sessions/requests、api_tokens/api_token_tasks/mcp_audit_log、settings、main_sessions、activity、server_logs。
- Seed：启动幂等播种内置 agent + 变量目录（seedBuiltins）、内置工具目录（tools 表）、默认 intercept 规则。
- SQLite 残留用途：流量索引（traffic/）、系统备份（server/system_backup.go）；data 目录存 jwt.key 等。

## 5. API 概览

- 标准库 ServeMux，`server/*.go` 共约 370 处 HandleFunc 注册（绝大部分在 server.go），REST 风格 `/api/...`，方法+路径模式（含 `{id}`、`{file...}` 通配）。
- 资源域（按路由量）：tasks（GET 40/POST 24/PATCH 6/DELETE 6，含 goals/constraints/scope/assets/intercept-rules 子资源）、exploration（graph/nodes/frontier/intents/findings/finding-cases/activity 含 SSE stream）、intercept（rules/pending/judge/history）、llm（profiles/pool/records/retry-policy）、agents（prompts/variables/triggers/visibility）、assets/companies、conversations/chat、traffic、proxy（routes/blacklist/pool）、sandbox、schedules、skills、tools/custom、mcp + mcp-server（tokens/audit/settings）、notify、settings、auth（status/login/setup）、basic-auth、workspace、task-archives、task-templates、task-categories、triggers、update、system（metrics/backup）、sync、audit、logs（含 stream）、health、internal/gateway/policy（网关内部接口）。
- 实时通道：SSE（activity/stream、logs/stream 等，server.go/side_questions.go/update.go 含 event-stream/websocket 引用）+ broadcast.go 广播。
- 鉴权：JWT（登录密码 bcrypt）+ Basic Auth 可选 + API Token（MCP Server / 外部调用，scope 分级、按公司/任务可见性过滤）。

## 6. LLM 接入

- 厂商格式四种（`agent/provider.go` Config/FromEnv/ConfigFrom/NewProvider）：anthropic、openai（Chat Completions）、openai-responses（Responses API）、gemini；另有 jev（intercept 裁判模型，intercept/jev）。环境变量 ANTHROPIC_API_KEY/OPENAI_API_KEY/GEMINI_API_KEY（或 GOOGLE_API_KEY）/ARTEX_LLM_PROVIDER/MODEL/BASE_URL/PROXY；也可在 UI 建 llm_profiles（DB 存，含 base_url/api_key/代理/窗口/max_tokens 字段名等），按 agent/任务绑定（task_llm_profiles、effectiveProfileForAgent）。
- 多 profile 池：llmpool 故障转移 + 负载分摊 + 健康检查（llm_profile_health）；配额耗尽识别（IsQuotaExhaustedMessage、quotaAwareTransport）、空响应重试、重试策略可配（server/llmretry.go、db/llmretry.go）。
- 录制与计量：llmrec 全量录制请求/响应（llm_records，可按 model/task 统计）、llm_usage 用量、请求限流（request_limiter.go，按 profile）。
- 上下文工程：compaction（冷图摘要）、noa 实验压缩、transcript 原始会话持久化、sidequestion 旁路提问、auto_title、web_search 四后端（ddgs 免 key/brave/tavily/deepseek）。

## 7. 工具系统

- 底座 norma SDK：通用工具 DefaultTools（Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash）每 agent 固定拥有，不入库管理。
- 领域工具（`agent/tools.go`/`tools_insert.go`/`tools_digest.go` ToolSet）：graph_overview、node_detail、list_facts、record_fact、add_intent、add_hint、list/prove_goal、goal_met（默认不绑任何 agent，需手动 opt-in）、set_goals、set_constraints、add_finding、list_findings、insert_assets、list_assets、list_companies、add_company_scope、add_task_scope、list_untested_assets、expand_digest、kill_work、steer_work、get_worker_output/trace、search/list_worker_traces 等；按 mainagent/planner/worker/goals/auto/asset_mapper/pentest 分集（`agent/toolcatalog.go` builtinToolsByAgent）。
- 工具目录 DB 化：BuiltinToolSeeds 开机播种进 tools 表，UI 可改描述/schema 说明/参数默认值/按 agent 绑定；handler 永远来自代码（ToolResolve 运行时过滤+覆盖）。
- 自定义工具（server/customtool.go）：command/script(Python)/http 三 kind，存 tools 表（system=false），经 hostTools 注入。
- Host 工具（server/orchestration.go、proxy_tools.go、platform_tools.go、schedule_tools.go）：跨任务编排、流量、平台、排程工具，按绑定可见。
- MCP：外部 MCP server（stdio `server/mcpstdio.go` + 远程 HTTP/SSE `mcphttp/`）工具以 `mcp__server__tool` 注入，支持 deferred（schema 隐藏、SearchExtraTools/ExecuteExtraTool 解锁、技能门控）；ARTEX 自身也暴露 MCP Server（§5）。
- 技能 Skills：`skills/` 内置 3 个（api-recon、playwright-cli、scopesentry，SKILL.md + 脚本/参考），支持 zip 上传（server/skill_zip.go）、按 agent 可见性、用量统计（skill_usage）。
- 执行隔离：工具在 Docker 沙箱容器内跑（internal/sandbox + Dockerfile.sandbox，含 nmap/Chromium/Playwright/Python），toolguard 做 env 清洗/cgroup 限额/超时/进程树清理；guard+intercept 做调用前审批门控；流量经 MITM 代理录制，网关容器做透明代理防绕过。

## 8. 前端页面（web/src/app，32 个 page.tsx）

- (auth)：login、setup（首次设密码）。
- (external)：落地页。
- (main)/chat：对话页（chat-mentions 提及）。
- (main)/dashboard：仪表盘。
- (main)/function：assets（资产）、commands（命令/LLM 记录相关）、findings（列表/detail/case 案例）、llm-records、repeater（流量重放，CodeMirror）、schedules、sync、tasks（列表/detail 详情多 tab）、traffic（流量）、workspace（文件工作区）。
- (main)/system：agents（列表/detail 提示词编辑）、intercept（规则/approvals 审批/assets）、llm（profile 管理）、logs、mcp、notify、proxy、sandbox、settings、skills、tools。
- 结构：components（ui/ 为 shadcn 组件、calendar、repeater）、hooks、stores（zustand）、i18n（中英）、lib（api 封装等）、navigation/sidebar、styles（主题预设 presets、flag-icons）。

## 9. 部署（只读查看，未执行）

- `Dockerfile`：运行镜像（debian:bookworm-slim），不编译——放入 CI 预编译的单二进制 `dist/<arch>/artex`（前端静态导出 embed），非 root 1000:1000，EXPOSE 8787/8788，ENTRYPOINT start.sh（守护循环：退出码 0 停、75 重启换装、其他退避重启），VOLUME /app/data。
- `Dockerfile.sandbox`：沙箱镜像（python:3.12-slim + node22 + nmap/Chromium 中文字体等），不含主服务/LLM Key/DB 凭据，非 root。
- `Dockerfile.gateway`：网关镜像（golang:1.26 构建 artex-gateway + iptables/iproute2），唯一持 CAP_NET_ADMIN + host 网络。
- `docker-compose.yml`（14.4KB）：服务 postgres（postgres:16-alpine）、docker-socket-proxy、postgres-roles（建最小权限 app 角色）、artex-perms、artex（主服务，镜像 ruoji6/artex）、artex-gateway、artex-internal、artex-sandbox；pgdata 卷。`docker-compose.bench.yml` 基准测试编排。
- 脚本：`start.sh`/`start.bat`（守护启动）、`install.sh`、`update.sh`（16KB，升级/补全 .env）、`build.sh`、`dev.sh`、`reset-password.sh`（12KB）、`scripts/artex-sandbox-firewall.sh`、`scripts/deploy-lib.sh`。
- 配置：`.env.example`（约 40 个变量：镜像/POSTGRES_*/ARTEX_PG_APP_*/LLM Key/沙箱限额/代理/网关 token 等）、`config.example.json`（database 连接/skill_dir）。
- CI：`.github/workflows/release.yml`、`demo.yml`。

## 10. 测试

- Go 测试文件 276 个（占 Go 文件约一半）：server 101、db 61、agent 43、traffic 16、internal 13、notify 11、intercept 10、selfupdate 4、llmpool 2、sidequestion 2、evidence 2、其余各 1。命名含大量回归/一致性/并发/性能测试（如 company_scope_consistency_test、task_delete_concurrency_test、task_list_performance_test），testmain_test.go 多包存在（需 PG 的集成测试基座）。
- 前端测试 17 个（*.test.*），`web/package.json` 的 test:i18n 用 node --test 跑 i18n/chat-mentions/api-errors 等 7 个文件。
- 未运行任何测试，覆盖率未知（无 coverage 文件在仓）。

## 11. LICENSE

- `LICENSE` 原文为 GNU Affero General Public License Version 3（AGPL-3.0，34.5KB 全文）。网络服务 copyleft：修改后对外提供网络服务须公开源码。ARTEX-Next 融合/分发时须保留 AGPL-3.0 并履行源码提供义务（署名按用户规则写火柴(huocai250) 并保留"参考 ARTEX 项目"标注，不改变许可证义务）。

## 12. 硬编码密钥扫描（只记路径，不抄值）

- 特征扫描（sk-/AKIA/ghp_/PRIVATE KEY 模式）：命中 4 文件，经上下文核对均为误报（CSS 类名/标识符含 "sk-" 片段，如 task-sandbox、task-template；测试夹具字符串）：
  - `server/task_files_test.go`（测试夹具）
  - `web/src/app/(main)/function/tasks/detail/_components/task-sandbox-control.tsx`
  - `web/src/app/(main)/function/tasks/detail/_tabs/sessions-tab.tsx`
  - `web/src/components/task-template-controls.tsx`
- 赋值型扫描（api_key/secret/password/token = "字面量"）：仅 `web/src/lib/mock/handler.ts`（前端 mock 数据，非真实凭据）。
- `docker-compose.yml`：POSTGRES_PASSWORD、ARTEX_PG_APP_PASSWORD、ARTEX_DOCKER_PROXY_TOKEN 用 `${VAR:?}` 强制 .env 提供（缺失报错）；ARTEX_GATEWAY_TOKEN、ARTEX_DOCKER_PROXY_TOKEN（主服务侧）用 `${VAR:-默认值}` 形式——默认值是否为空/占位未抄录，部署时应核对并改强随机值。
- `.env.example`、`config.example.json` 仅为模板占位。JWT 签名密钥运行时生成落盘（server/auth.go loadOrCreateJWTKey），非硬编码。结论：未发现真实硬编码密钥。

## 13. 已有 AI 辅助功能清单

1. 自主渗透循环：Planner 生成 intent + 多 Worker 并发执行 + MainAgent 人机 steering（agent/ 三件套 + server/engine.go）。
2. 目标分解与约束抽取（agent/goals.go）、漏洞复测（retester）、情报整理（intelligence）、finding 案例归组/评审（finding_cases、finding_case_reviews）。
3. 通用对话 ChatAgent + @提及（chat_mentions）、旁路提问 SideQuestion、会话自动标题。
4. 上下文压缩：冷图摘要 compaction + 实验性 noa；探索图 digest 展开。
5. LLM 多供应商（Anthropic/OpenAI/Responses/Gemini/JEV 裁判）+ 多 profile 故障转移池/健康检查/配额识别/限流/全量录制与用量统计。
6. 工具调用 AI 裁判拦截（intercept/jev：LLM judge 评估工具调用）+ 规则审批流。
7. Web 搜索工具四后端、WebFetch、资产自动富化（非 AI 的 enrich 与 AI 资产梳理 asset_mapper 并存）。
8. 跨任务编排 agent 工具（spawn/pause/steer 其他任务）、定时/事件触发 agent（triggers/schedules/calendar）、年度报告生成（annual_report）。
9. MCP 双向：接入外部 MCP 工具（含 deferred 解锁）+ 自身暴露 MCP Server 供外部 AI 调用。
10. 技能系统（Skills 按 agent 可见、zip 上传）、自定义工具（command/script/http）、工具目录 UI 可编辑。
11. 流量录制与证据链（MITM 全量录制、finding-traffic 绑定、repeater 重放）、通知推送（IM/邮件/Webhook）、Markdown 报告导出。
