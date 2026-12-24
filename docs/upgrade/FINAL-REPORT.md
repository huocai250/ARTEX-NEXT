# ARTEX NEXT 最终升级报告

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250)  
参考项目：ARTEX（唯一主基线）/ ARTEX-Pro（三大 AI 原型）/ artex-Intranet-Extended-Edition（内网评估参考）/ ARTEX-Pro-wpsec（代理、拦截与治理参考）  
许可证：AGPL-3.0  
日期：2026-12-24  
阶段：Phase 0–12 交付物已产出；2026-12-24 终核整合轮完成（前后端 API 路径/字段对齐、三大 AI 开关、cluster 挂载、LLM 配置往返，httptest 全链验证）  
总体结论：**PARTIAL（本地代码、单元/mock/httptest 测试完成，前后端已对齐；真实 PostgreSQL、Docker、LLM、工具二进制联调为环境阻塞，仍待用户部署环境验收）**

> 本报告严格区分实现与验证状态。Phase 完成表示该阶段交付物已产出，不等于真实部署环境已经验收通过。**终核整合轮已接线项标注“已实现并测试”（httptest/mock 级）；真实 PG/Docker/LLM/工具联调标注“环境阻塞”，不虚报。** 推送口径（2026-12-24 第十轮核对仓库记录）：完整源码已推送——`huocai250/ARTEX-Next` 含 2026-12-23T23:22Z 的 `full source batch 0–4` 五个提交（完整源码 1034 文件记录）及后续 release workflow 提交（核对时 HEAD `394bba5`）；`publish/` 116 文件增量集未推送，其后各修复轮（含第十轮）改动只在本地 `work/`、未推送。推送增量时以仓库现 HEAD 为基线合并，不再按「完整基线未进仓」处理。本轮不推送、未改 `publish/`。

## 1. 原项目架构

ARTEX 基线为 Go 标准库 `net/http` 后端、Next.js 16 / React 19 前端静态导出并嵌入单二进制、PostgreSQL 数据层。核心链路为 MainAgent → Planner（唯一 intent 生成）→ Worker（并发领取并在 Docker 沙箱执行），并包含探索图循环、任务编排、guard/intercept 审批门控、llmpool 多 profile 故障转移、MCP 双向接入、Skills、流量与网关代理等能力。

基线约 975 个文件、559 个 Go 文件约 15.9 万行、约 370 个 API、PostgreSQL 63 表。原数据库以 `db/schema.sql` 启动时幂等整份执行为主，没有 NEXT 所需的版本化迁移记录与回滚链。

## 2. 四个参考仓库的实际分析

| 仓库 | 审计结论 | 本项目采用方式 |
|---|---|---|
| ARTEX | 新线最完整，含 gateway/internal、沙箱、审批、llmpool、MCP 与三镜像部署 | 唯一主基线，保留旧系统与约 370 个旧 API |
| ARTEX-Pro | 三大 AI 位于 `agent/autoassist.go` 附近，但实现较薄：攻击面只取少量资产并真实发 GET、参谋只生成少量文本假设、续跳为固定模板；配额不落库、无独立 API/面板、证据锚定不足 | 只作原型参考，按 V4.0 重写为 Coordinator 统一调度、结构化输出、证据强制、配额与记录落库接口 |
| artex-Intranet-Extended-Edition | 旧上游深度分叉，独有 honeydetect、recon、session、stage、tunnel、凭据库与 pending_scope | 吸收拓扑、域、权限、路径、蜜罐识别与凭据暴露审计思路；session/tunnel/横向执行不直接移植，只保留分析与待审批建议 |
| ARTEX-Pro-wpsec | 本质为 ARTEX-Pro 分叉快照，独有 egress 代理与拦截 UI；与 Pro 约 160 个同名文件互有未同步改动 | 不整仓覆盖；只作治理、代理与拦截参考，避免分叉冲突 |

四仓库根目录许可证均为 AGPL-3.0。ARTEX NEXT 整体按 AGPL-3.0 交付，保留作者与参考项目标注。Pro/wpsec 的 `web/LICENSE` MIT 覆盖范围未完全澄清，本项目不扩张解释；第三方声明仍应随完整源码保留。

## 3. 功能迁移对照与状态

状态定义：**已实现并测试**＝代码完成且有本地自动化或构建验证；**已实现未测试**＝代码已接线但缺真实环境验证；**部分实现**＝主链完成但仍有明确缺口；**仅设计**＝只有接口、模板或文档；**未实现**＝没有可用实现；**环境阻塞**＝需要用户环境、账号、Key 或外部服务才能验证/完成。

| 功能 | 状态 | 证据与缺口 |
|---|---|---|
| Phase 0 环境确认 | 部分实现 | Go 1.26.12 已装并用于构建测试；Docker/PostgreSQL/LLM Key 本机缺失 |
| Phase 1 四仓库审计 | 已实现并测试 | 10 份审计文档完成；2026-12-24 四仓库分支/HEAD 只读核实补记 repository-inventory.md |
| LLM Client / Provider Adapter | 已实现并测试 | OpenAI 兼容、Anthropic、Gemini 协议适配与 HTTP mock 测试完成；真实供应商未联调 |
| Gateway Router / Model Registry | 已实现并测试 | 选路、熔断、故障转移、模型注册、成本字段有单元测试；真实多网关未联调 |
| Prompt / Context Manager | 已实现并测试 | Prompt 版本、八个模板、Context token 预算完成；模板质量未用真实模型评估 |
| Tool Registry 基础门控 | 已实现并测试 | 空 Scope 全拒、范围校验、CRITICAL 默认关、HIGH+ 审批有测试 |
| Task Manager / Coordinator | 已实现并测试 | 状态机、配额接口、证据锚定、防循环、事件 Sink 完成 |
| 日志脱敏 / Token 与成本统计 | 已实现并测试 | 结构化日志、脱敏、用量接口与表、RotatingWriter、Trace/Task/Agent ID、价格表字段（生效时间/缓存写价/货币）已实现；`next` 单元测试通过，真实 PG 用量落库未联调（环境阻塞） |
| AI 自动攻击面 | 已实现并测试 | 全资产去重、范围校验、证据强制、资产回写/历史、配额、API、规则降级、三大 AI 开关（关闭 409）已实现；discovery/probe 已接线（第九轮 M2 `ARTEX_NEXT_PROBE`/`ARTEX_NEXT_DISCOVERY` 默认开、=off 关，Scope+限速门控），httptest 全链通过；真实探测/LLM 未联调（环境阻塞） |
| AI 自动参谋 | 已实现并测试 | 五类结构化建议、证据锚定、工具风险纠正、审批标记、API 完成；只建议不执行 |
| AI 自动续跳 | 已实现并测试 | 三大 AI 默认开启（续跳可显式关闭，CRITICAL 仍默认关）、三源驱动、深度/配额/指纹去重、中断恢复、待审批任务完成；真实长任务恢复未在 PG 实测 |
| 内网资产/拓扑/域/权限分析 | 已实现并测试 | 模型、BFS 攻击路径、域识别、权限风险、蜜罐启发式、API 完成；Discover 默认零网络请求 |
| 凭据安全审计 | 已实现并测试 | 只记录位置、类型、账户引用与修复建议；明文标记输入整轮拒绝；不收集或存储明文 |
| 横向移动路径分析与受控验证 | 已实现并测试 | 路径发现/可达性/身份权限/域信任/凭据复用分析，区分推演/配置确认/受控验证/实际验证；受控验证走审批+Scope+可注入执行器，mock 测试通过；真实内网验证未做（环境阻塞） |
| session / tunnel（合规授权测试） | 已实现并测试 | 已挂主 mux（`/api/next/sessions/*`）：第九轮 M2 默认开（`ARTEX_NEXT_SESSION=off` 显式关）、Scope 校验、HIGH/CRITICAL 审批、全量审计、会话可撤销/TTL、凭据只存引用；mock 测试通过，真实隧道/横向执行未联调（环境阻塞）。合规边界：仅授权范围使用 |
| 工具注册、参数校验、输出解析 | 已实现并测试 | 10 个内置定义、argv 数组、防注入、json/lines/kv/text 解析、审计完成；测试使用 mock |
| 真实工具二进制执行 | 已实现并测试 | 第九轮 M2 默认开接 ExecRunner（`ARTEX_NEXT_TOOL_EXEC=off` 显式关）；主服务启动 `RegisterBuiltinsFromEnv` 已消费 ARTEX_NEXT_TOOL_*_PATH 解析（填路径健康检查随之变化）；工具执行 suggestion 形态 httptest 通过；真实二进制未验收（环境阻塞） |
| 前端 AI 控制中心与八个 NEXT 页面 | 已实现并测试 | 终核轮前后端路径/字段逐一对齐（以后端为准改 next-api.ts 适配层：建任务拆 Scope+自动启动、攻击面拆资产、参谋带条目证据、审批 decide、工具 suggestion、LLM 配置 camelCase↔snake_case 往返）；`tsc --noEmit` 通过，后端 httptest 以前端实际字段全链打通；真实登录态浏览器验收未做（环境阻塞） |
| LLM 管理中心 | 已实现并测试 | Provider/Gateway/Model 增删改启停、价格表/生效时间、默认/备用、Agent 分配预算、故障转移已接后端持久化（GET/PUT /api/next/llm/config，Key 只存环境变量名）；连接测试 POST /api/next/llm/test 后端真实请求 Provider（httptest 上游 mock 通过）；真实供应商未联调（环境阻塞） |
| 数据库版本化迁移 0001–0009 | 已实现未测试 | 事务、校验和、备份点、down 脚本与 fake DB 测试完成；真实 PostgreSQL 迁移/回滚未执行 |
| PG Store / Quota / Audit | 已实现未测试 | 接口实现与 fake DB 路径测试完成；真实 PG 并发、配额原子性与查询性能未验证 |
| `/api/next/*` 路由接线 | 已实现并测试 | 挂入主 mux、同走 JWT、查询与任务 API 完成；真实登录态端到端未测 |
| 旧 API 兼容 | 已实现并测试 | 旧约 370 个 API 路由未改名或删除；server 全量测试因无 PG 未跑完 |
| Docker / Docker Compose | 已实现未测试 | 复用基线 Compose、PostgreSQL 16 健康检查、`.env.example` 完成；本机无 Docker，未实机启动 |
| Windows/Linux/macOS 构建 | 已实现并测试 | linux/amd64、linux/arm64、windows/amd64、darwin/amd64、darwin/arm64 交叉编译通过；原生安装脚本未在三平台实机验收 |
| 混合/分布式部署 | 已实现并测试 | cluster 已挂主 mux（`/api/next/cluster/*`，终核实查此前未挂载、本轮补挂）；`ARTEX_CLUSTER_TOKEN` 匹配时免 JWT（Worker 注册/心跳），未设 token 走 JWT；注册/心跳/节点/分发 httptest 通过；实机多节点联调未做（环境阻塞） |
| 单元测试 | 已实现并测试 | `next` 214 条 PASS（`go test ./next/ -count=1 -v` 的 `--- PASS` 行数，含第十三轮回归，2026-12-24 本机实跑；207/201/193/189/183/169/156/142/138/128/116 为第十二轮/第十一轮/第十轮/第九轮/第八轮/第七轮/第六轮/第五轮/第三轮/第二轮/终核轮历史口径）；server cluster 鉴权测试 PASS；`go vet ./next/ ./server/ ./cmd/...` PASS；前端 `tsc --noEmit` PASS；deploy 脚本 `bash -n` 全过；compose/openapi YAML 解析通过（prod 含 `!override` 标签按 compose 语义解析）；全仓 24 包 PASS 为 Phase 11 记录、终核轮未重跑全仓；govulncheck 仅扫 `./next/` 无漏洞，npm audit 因 registry 403 未完成，见 vuln-scan-20261224.md |
| 集成测试 | 部分实现 | fake DB、API handler、前端构建完成；真实 PG/Docker/LLM/工具集成未完成 |
| 跨平台测试 | 部分实现 | 五个交叉编译目标通过；三平台运行、安装、工具 Path 未实测 |
| 使用与故障排查文档 | 已实现未测试 | 中文用户指南、故障排查、验收清单、自检脚本已备；需用户照单实跑后修订 |
| 流式输出 / Tool Calling 适配 | 已实现并测试 | 三协议流式 SSE + Router 流式选路（首 chunk 前故障转移）+ AgentClient 真流式接 SSE 主链；Tool Calling 循环接 Strategy 主链（模型调用经 ToolSystem 全门控执行回填）；真实供应商联调环境阻塞 |
| wpsec egress 代理迁移 | 已实现并测试 | 第二轮已挂主服务并接主流量链（固定监听、白名单=Scope、黑名单=排除名单、上游可配、Manager 路由）；TLS SNI/WAF 降噪/批准档案未迁移；沙箱容器可达性未实机验证 |
| 完整源码最终推送 | 已推送（增量待推） | 推送口径（2026-12-24 第十轮核对仓库记录）：完整源码已推送——`huocai250/ARTEX-Next` 含 2026-12-23T23:22Z 的 `full source batch 0–4` 五个提交（完整源码 1034 文件记录）及后续 release workflow 提交（核对时 HEAD `394bba5`）；`publish/` 116 文件增量集未推送，其后各修复轮（含第十轮）改动只在本地 `work/`、未推送。推送增量时以仓库现 HEAD 为基线合并，不再按「完整基线未进仓」处理。本轮不推送、未改 `publish/`。二进制图与 workflow 文件连接器无法推送；补完项待主对话统一推送 |

## 4. 逐 Phase 汇总

| Phase | 交付 | 结论 |
|---|---|---|
| 0 | 环境确认 | PARTIAL：Go 可用，Docker/PG/Key 缺失 |
| 1 | 四仓库审计、架构/功能/依赖/DB/API/许可证/安全/迁移决策 | PARTIAL：审计完成；四仓库分支均为 main、HEAD 已只读核实并补记 repository-inventory.md（Tag 仅 ARTEX-Pro 有 v0.3.20-huocai.1/.2、v0.3.21，其余三仓无 Tag，2026-12-24 复核） |
| 2 | LLM、Provider、Gateway、Registry、Prompt、Tool、Task、Coordinator、日志、用量、迁移骨架 | PARTIAL：当时 9 条测试（历史快照，现口径见 §11），真实 Provider 未联调 |
| 3 | AI 自动攻击面 | PARTIAL：当时 13 条测试（历史快照）；终核开关/probe/discovery 已接线，真实探测与 LLM 未联调 |
| 4 | AI 自动参谋 | PARTIAL：当时 17 条测试（历史快照），只建议不执行 |
| 5 | AI 自动续跳 | PARTIAL：当时 21 条测试（历史快照），默认关闭 |
| 6 | 内网安全评估 | PARTIAL：分析链完成；横向受控验证/session/tunnel 已接线（默认关），真实内网未联调 |
| 7 | 工具系统 | PARTIAL：注册/门控/解析完成；tool_paths 主服务已消费，真实二进制未验收 |
| 8 | 前端八页与导航 | PARTIAL：构建/tsc 通过；终核前后端路径字段对齐+httptest 全链，登录态浏览器验收待做 |
| 9 | 迁移、PG Store、API 接线与兼容 | PARTIAL：当时 31 条测试（历史快照），真实 PG 未联调 |
| 10 | Docker/Compose、构建矩阵、安装脚本、LLM 多供应商栈 | PARTIAL：五目标交叉编译通过；Dockerfile 已拷 prompts/、compose 透传 NEXT 变量，Docker 未实跑 |
| 11 | 全仓测试、安全扫描、验收清单、自检脚本 | PARTIAL：24 包 PASS（Phase 11 记录）；第十轮 next 193 条 PASS，server/traffic 受环境限制 |
| 12 | 最终报告、使用/排查文档、打包清单、待推送集 | PARTIAL：终核文档口径已更新；本轮不推送，真实部署验收未做 |

## 5. 架构变化与新增模块

- 新增独立 `next/` Go 包，避免直接改旧大包并降低分叉冲突。
- 新增 Coordinator，统一调度攻击面、参谋、续跳、内网四类 handler，并把事件写入 Sink。
- 新增证据锚定：无证据、越界目标、未注册工具的 AI 条目或建议会被拒绝并记录。
- 新增配额、任务、用量、工具执行审计与迁移记录表；旧 63 表不改。
- 新增 `/api/next/*` 独立命名空间，与旧 API 同走 JWT 鉴权。
- 新增八个前端 NEXT 页面、共享 UI、类型化 API client、侧边栏分组与中英 i18n。
- 新增 `deploy/` 构建、安装、自检与工具路径文档。
- LLM 调用经 next 多供应商栈（Provider/Gateway/Model/分配，管理中心持久化）选路，旧 llmpool 作兜底故障转移（`server/next_llm.go`）；无可用模型时规则降级，置信度强制为 insufficient，不编造漏洞。
- 三大 AI 开关 `GET /api/next/systems` + `POST /api/next/systems/{id}/toggle`（关闭后子系统拒绝运行）；cluster 注册表挂 `/api/next/cluster/*`。

## 6. 修改、新增与删除文件

与 ARTEX 基线相比，工作树无删除文件。基线文件修改 6 个：

- `.env.example`：增加 NEXT 迁移、工具执行与工具 Path 占位。
- `agent/side_questions_test.go`：修复 fixture 路径真 bug。
- `db/db.go`：旧 schema 后应用 NEXT 版本化迁移。
- `server/server.go`：注册 NEXT 路由。
- `web/src/i18n/messages.ts`：增加 NEXT 中英词条。
- `web/src/navigation/sidebar/sidebar-items.ts`：增加 ARTEX NEXT 分组。

Phase 12 另调整 `.gitignore`，只放行 `docs/upgrade/`，避免最终报告与审计文档被基线 `/docs/` 规则忽略。2026-12-24 文档修正轮另改 `README.md`（进度 PARTIAL 口径）、`LICENSE`（补版权行）、`.env.example`（补工具 Path 与开关占位）与 `docs/upgrade/` 全部口径，未改代码。

新增源码与文档主要位于 `next/`、`prompts/`、`server/next_wire.go`、`server/next_llm.go`、`web/src/app/(main)/next/`、`web/src/components/next/`、`web/src/lib/next-api.ts`、`deploy/`、`docs/upgrade/`。完整待推送清单见 `docs/upgrade/PACKAGE-MANIFEST.md`。

生成物不进入待推送集：`web/node_modules/`、`web/.next/`、`web/out/`、`web/tsconfig.tsbuildinfo`、`web/next-env.d.ts`、二进制与本地 `.env`。

## 7. API 变化

旧 API 保持原路径与方法。新增接口包括：

- 分析：`POST /api/next/attack-surface`、`POST /api/next/advisor`、`POST /api/next/followup`、`POST /api/next/intranet`
- 工具：`GET /api/next/tools`、`POST /api/next/tools/execute`、`GET /api/next/tools/health`
- 查询：`GET /api/next/health`、`stats`、`quota`、`usage`、`migrations`、`attack-surface/entries`、`advisor/records`、`intranet/topology`、`tools/executions`
- 任务：`POST /api/next/tasks`、`POST /api/next/tasks/{id}/start`、`GET /api/next/tasks/{id}`
- 续跳恢复：`GET /api/next/followup/chain?task_id=...`

- 开关/审批/系统：`GET /api/next/systems`、`POST /api/next/systems/{id}/toggle`、`POST /api/next/followup/enabled`、`GET /api/next/approvals`、`POST /api/next/approvals/{id}/decide`、`POST /api/next/approvals/{id}/execute`、`POST /api/next/tools/critical`、`POST /api/next/emergency-stop`、`POST /api/next/pipeline`
- LLM 管理：`GET/PUT /api/next/llm/config`、`POST /api/next/llm/test`、`GET /api/next/llm/usage`、`GET /api/next/llm/models`
- 会话/集群：`/api/next/sessions/*`（默认关）、`/api/next/cluster/register|heartbeat|nodes|dispatch`（X-Cluster-Token 或 JWT）
- 前端 next-api.ts 为适配层：UI 文本输入拆后端结构化字段（Scope/资产/主机），LLM 配置 camelCase↔snake_case 往返；以后端路由/字段为准。

错误语义：越界、CRITICAL 未开启、未审批为 403；参数或证据错误为 400；未注册工具/子系统为 404；配额超限为 429；未运行、续跳未开启或子系统被开关关闭为 409；工具不可用或无 Store 为 503。

## 8. 数据库变化

旧 `schema.sql` 与旧 63 表保留。启动时在同一 advisory lock 内、旧 schema 之后事务化应用 `next/migrations/0001`–`0009`，记录校验和与备份点。新增 19 张 `next_` 表，覆盖模型、Prompt、任务、事件、配额、用量、攻击面、资产历史、参谋、假设、续跳链、内网节点/边/路径、凭据暴露、工具、工具执行、迁移与备份。

`ARTEX_NEXT_MIGRATIONS=off` 可跳过 NEXT 迁移。down 脚本 0001–0009 齐全，`RollbackTo` 降序回滚并先记备份点。真实 PostgreSQL 尚未执行迁移、回滚、并发配额与查询压测。

## 9. LLM Provider 支持情况

- `next/llm.go`：OpenAI 兼容、Anthropic、Gemini 三种协议适配，BaseURL 不硬编码，Key 只经环境变量名读取。
- `next/registry.go`：模型注册、Gateway 选路、熔断、故障转移与用量统计。
- 实际运行链：三大 AI 经 next LLM 栈按 Agent 分配选模型（默认 DeepSeek V4.1 Flash 配置，`ARTEX_NEXT_LLM_*` 环境变量定首次默认，管理中心保存后以落库为准），旧 llmpool 作兜底；无可用模型或调用失败时规则降级。
- 已接线并测试：前端 LLM 管理中心与后端配置往返（含网关/备用/分配预算）、连接测试后端真实请求（httptest 上游 mock）；价格表生效时间/缓存写价/货币字段已持久化。流式/Tool Calling 已接 Agent 主链路（第十轮 H3 核实：AgentClient 实现 StreamClient 经 Router 流式选路到三协议适配器、SSE 端点真流式下发，Strategy ToolExec 在位走 Tool Calling 循环经 ToolSystem 全门控执行回填；httptest/mock 验证）。未完成：真实供应商联调（环境阻塞：无真实 Key/供应商环境）。

## 10. 部署支持情况

- Docker Compose：基线 Compose + PostgreSQL 16 + 健康检查 + `.env.example`，未实机启动。
- 原生构建：Linux、Windows、macOS 五个目标交叉编译通过。
- 安装脚本：Linux/macOS `deploy/install.sh`，Windows `deploy/install.ps1`，未三平台实机验收。
- 自检：`deploy/selfcheck.sh`、`deploy/selfcheck.ps1`，本机无 Docker 未跑全绿。
- 工具执行：第九轮 M2 默认开（`ARTEX_NEXT_TOOL_EXEC=off` 显式关），仍受 Scope、审批与 CRITICAL 门控；session/探测/发现/egress 同为默认开，CRITICAL 仍默认关。ARTEX_NEXT_TOOL_*_PATH 主服务启动已消费。
- `.env.example` 已补真实变量名（ARTEX_NEXT_FOLLOWUP/SESSION/PROBE/DISCOVERY/ENABLE_CRITICAL/LLM_*，无真实密钥）；compose 主服务透传这些变量；Dockerfile 已拷贝 `prompts/` 进镜像（/app/prompts）。

## 11. 测试结果

- `go test ./next/ -count=1 -v`：214 条 PASS、0 FAIL（`--- PASS` 行数，含终核前后端对齐 httptest 全链与第十三轮回归，2026-12-24 本机实跑；207 为第十二轮、201 为第十一轮、193 为第十轮、189 为第九轮、183 为第八轮、169 为第七轮、156 为第六轮、142 为第五轮、138 为第三轮、128 为第二轮、116 为终核轮历史口径）。server 新增 cluster 鉴权豁免测试 PASS。各 Phase 报告中的 9/13/17/21/24/28/31 为当时历史快照，不再作为当前口径。
- `go vet ./next/ ./server/ ./cmd/...`：PASS（第十轮实跑）。
- 全仓 `go test ./... -count=1`：24 包 PASS；`agent` 1 个 fixture 路径真 bug 已修并复测 PASS。
- `server` 47 个测试因 `ARTEX_PG_DSN` 未设置失败，归因为本机无 PostgreSQL。
- `traffic` 1 个 UDP DNS 测试超时，归因为本机网络受限。
- 前端 `tsc --noEmit` PASS（第十轮实跑）；Phase 8 静态构建成功，8 个 NEXT 路由预渲染。
- deploy 脚本 `bash -n` 全过；docker-compose*.yml 与 next/openapi.yaml YAML 解析通过（prod 含 compose `!override` 标签）。
- 硬编码密钥模式扫描：`next/`、`server/next_*.go`、`deploy/` 零命中；`.env.example` 只有占位值。
- 漏洞扫描范围（如实记录，详见 vuln-scan-20261224.md）：govulncheck 仅扫 `./next/`（含可达依赖）无漏洞，全仓 `./...` 未扫；npm audit 因官方 registry 403、镜像未实现 audit 接口而**未完成**，前端依赖漏洞数未知。
- 未跑（环境阻塞）：真实 PG、Docker Compose 实机、真实 LLM、真实工具二进制、三平台原生运行、真实登录态浏览器验收；全仓 `go test ./...` 终核轮未重跑（沿用 Phase 11 记录）。

## 12. 已知问题与未完成事项

1. 【环境阻塞】真实 PostgreSQL 迁移、回滚、查询与并发配额未验证（本机无 PG）。
2. 【环境阻塞】Docker Compose 未实机启动，端口、健康检查、沙箱与网关组合未验收（本机无 Docker）。
3. 【环境阻塞】真实 LLM profile、Key、三协议与 llmpool 故障转移未联调（无真实供应商环境）。
4. 【环境阻塞】tool_paths 主服务已消费；真实工具二进制、输出格式与超时未验收。
5. 【环境阻塞】前端已与后端路径/字段对齐并 httptest 全链验证；真实登录态浏览器验收未做。
6. 流式输出/Tool Calling 已接 Agent 主链路并测试（第十轮 H3 核实，httptest/mock 级）；真实供应商联调环境阻塞。日志轮转/Trace 已接线并测试。
7. 【部分实现】session/tunnel/横向受控验证已挂主 mux 且执行器/转发端点已做实（合规授权、默认开可关、审批、审计），真实内网未联调；egress 已挂主服务接主链，TLS SNI/WAF 降噪/批准档案未迁移。
8. 【环境阻塞】cluster 已挂主 mux 并 httptest 验证（注册/心跳/节点/分发/token 鉴权），未实机多节点验证。
9. 依赖漏洞扫描：第二轮 govulncheck 全仓初扫 4 可达（基线依赖）已升级修复、复扫 0 可达；npm audit 未完成（registry 403），前端漏洞数未知。
10. 推送口径（2026-12-24 第十轮核对仓库记录）：完整源码已推送——`huocai250/ARTEX-Next` 含 2026-12-23T23:22Z 的 `full source batch 0–4` 五个提交（完整源码 1034 文件记录）及后续 release workflow 提交（核对时 HEAD `394bba5`）；`publish/` 116 文件增量集未推送，其后各修复轮（含第十轮）改动只在本地 `work/`、未推送。推送增量时以仓库现 HEAD 为基线合并，不再按「完整基线未进仓」处理。本轮不推送、未改 `publish/`。

## 13. 部署方法

完整步骤见 `docs/upgrade/USER-GUIDE.md` 与 `docs/upgrade/acceptance-checklist.md`。简版：

```bash
cp .env.example .env
# 修改数据库密码、应用密码、网关/代理 token 与宿主机 data 路径
docker compose up -d
docker compose ps
bash deploy/selfcheck.sh
```

浏览器打开 `http://localhost:8787`，建管理员后在 LLM profile 中配置供应商与 Key。只对自己拥有或明确授权的目标建任务，Scope 必填。第九轮起工具执行/session/探测/发现/egress 默认开（`=off` 显式关，仍受 Scope/审批门控），CRITICAL 仍默认关；验收环境如需收紧可逐项设 `=off`。

## 14. 后续建议

1. 用户审批后以仓库现 HEAD（完整源码已进仓）为基线合并推送 publish/ 及各修复轮增量。
2. 在隔离部署环境先跑 Compose、PG 迁移/回滚、自检与验收清单。
3. 配置一个 LLM profile，验证三大 AI 真实调用、降级与用量记录。
4. 逐个启用低风险工具（填 ARTEX_NEXT_TOOL_*_PATH）并核对输出解析。
5. 前端八页做真实登录态浏览器验收（路径/字段已对齐并 httptest 验证）。
6. 全仓重跑 govulncheck（`./...`）、在可直连环境跑 npm audit，并补 server/traffic 真实环境剩余测试。
7. 上线前更换自更新签名密钥、改强随机密码/token，并备份数据库与 `.env`。

## 15. 最终结论

ARTEX NEXT 的 Phase 0–12 交付物已经产出，核心代码、门控、测试、前端、部署文件与文档均已准备；2026-12-24 终核整合轮已完成前后端对齐与 cluster/开关接线（httptest/mock 级验证）。当前不能宣称“真实部署已验收”或“全部功能已完成”：真实 PG、Docker、LLM、工具二进制、三平台运行与登录态浏览器验收仍是环境阻塞，流式/Tool Calling/egress 已接主链路（httptest/mock 级）。增量推送确认后按验收清单实跑；出现红项时保留自检输出、截图与脱敏日志进入修复轮。


终核整合记录（2026-12-24）：前后端 API 路径/字段逐一对齐（以后端为准改前端适配层，另补后端三大 AI 开关 `systems/{id}/toggle`、cluster 挂载+token 鉴权豁免、LLM 配置网关/备用/预算字段）；`.env.example` 补真实变量名、Dockerfile 拷 prompts/、compose 透传 NEXT 变量；`go vet ./next/ ./server/` PASS、`go test ./next/` 138 条 PASS（第三轮口径，116/128 为历史）、tsc/bash -n/YAML 全过。stream SSE 端点与 egress（ARTEX_NEXT_EGRESS=on）已接主链路，真实 PG/Docker/LLM/工具联调环境阻塞。本轮不推送。署名火柴(huocai250)，参考 ARTEX/ARTEX-Pro/内网扩展版/wpsec，AGPL-3.0。


## 第一轮复审修复记录（2026-12-24）

逐章对照 V4.0 完整提示词修复 25 项：三大 AI 进主任务闭环（Planner kind/统一任务映射/旧资产 findings 喂入回写接口）、旧 Bash/自定义工具/MCP 安全门、GatewayEntry 生产消费（BaseURL/AuthEnv 覆盖+配额/审计/健康）、审批绑定工具/目标/参数哈希/任务+CRITICAL 1h 到期+原子消费防重放、Key 加密落库（llm_profiles enc:v1: AES-GCM+存量迁移接口）与 Bearer 脱敏（漏洞证据完整呈现、只脱凭据）、五假适配器做实、分布式任务队列下发/领取/回报/Release+原生 Worker、Coordinator 去重 TTL/载荷指纹/Charge 真值/续跳按任务分桶、发现提取（子域名/API/目录/登录/指纹）与变化追踪、参谋回喂与续跳多轮、内网 LDAP/Kerberos/DB+domain 节点+域权限、授权必填+项目实体+紧急停止取消在途+任务取消 API、重定向/DNS rebinding 防护、LLM 插件/结构化重试/多模态/流式 SSE/路由过滤、BudgetGuard 调用前阻断+多币种价格+管理中心日志/模型启停、Prompt 调试持久化+分层记忆、工具扩展注册、Homebrew/Windows 服务/原生 Worker、迁移 0009（项目/报告/调试/集群/统一映射/紧急停止表）+备份恢复、前端字段补齐、OpenAPI 全路径、日志轮转生产接线+按 TaskID 查+健康深检、NOTICE。测试：`go vet ./next/ ./server/ ./db/ ./internal/toolguard/ ./cmd/artex-next-worker/` PASS，`go test ./next/` 138 条 PASS（第三轮口径，116/128 为历史），前端 `tsc --noEmit` PASS。真实 PG/Docker/LLM/工具二进制/三平台实机仍环境阻塞。本轮不推送。


## 第二轮修复记录（2026-12-24，自审 1 严重 + 7 高 + 中低项）

单一状态源：本节与 progress/ 同步更新，口径一致；总体仍 **PARTIAL**（真实
PG/Docker/LLM/工具二进制/三平台实机环境阻塞），本轮不推送。

- **S1 旧路径安全门**：fail-closed（Scope 空网络命令全拒、Strict 全拒）、
  目标提取补漏（整数 IP/变量/清单/监听/任意 TLD/user@host 等）、CRITICAL
  审批绑定 kind+目标+命令哈希一次性消费、任务级 Scope 注入、compose/.env
  透传 SCOPE/EGRESS 等全部 NEXT 变量（artex+worker 两服务）。
- **H2 三大 AI 主闭环**：UnifiedTasks/FeedLegacy/WritebackSink 生产接线
  （旧任务 pipeline 端点 + 自动流水线开关默认关 + 回写旧 assets/findings）、
  RunPipeline 真执行（LOW/MEDIUM 自动、HIGH/CRITICAL 审批）、ExecutePlan
  生产调用（审批执行）、续跳审批分级、Strategy 独立 Agent（依赖波次）。
- **H3 横向/隧道**：DefaultLateralExecutor 真实 TCP 可达+横幅验证（删桩）、
  隧道转发端点（hijack 双向转发）+列表/关闭。
- **H4 紧急停止**：bash/工具/Dispatch/LLM 在途注册，紧急停止取消在途+
  撤销全部会话+落库。
- **H5 egress**：固定监听、白/黑名单=Scope/排除名单、上游可配、Manager
  主流量路由（capture 关直连/开作 MITM 上游）、Server 关闭回收。
- **H6 故障转移**：严格选路（首选+备用+全局 Fallback+llmpool 仅 chat
  兜底）、能力过滤生效（UNVERIFIED 不算支持）、无满足能力明确报错。
- **H7 明文 Key**：db.Open() 启动真实调用存量迁移。
- **H8 口径**：审计薄文档扩充真实追踪、progress 与 FINAL 统一、漏洞扫描
  全仓记录。
- **中低项**：探测端口补 88/389/636/1433/3306/5432/5986；连接测试逐项
  真实请求；工具 argv 真实匹配已知二进制（nmap/dig/curl/openssl/nc/
  nuclei 等）+输出解析+平台/架构声明+模板占位符校验；插件目录加载
  （Provider/工具清单）；集群队列落库+启动恢复；Platform Adapter；
  角色分级（admin/operator/viewer）；日志九类别全部有生产使用点；
  govulncheck 全仓 4 可达已升级修复、复扫 0 可达。
- **验证（本机实跑）**：`go vet ./...` PASS、`go build ./...` PASS、
  `go test ./next/ -count=1` PASS（128 条 --- PASS，含第二轮 12 条新回归；第二轮当时口径，现 138）、
  `go test ./internal/toolguard/ ./db/` PASS、server cluster/auth 子集 PASS
  （PG 相关 SKIP，ARTEX_PG_DSN 未设）、前端 `tsc --noEmit` PASS、
  compose YAML 解析通过（prod 含 !override 标签按 compose 语义）、
  deploy 脚本 `bash -n` 全过、govulncheck 全仓 0 可达。
- **仍环境阻塞**：真实 PG（迁移/集群落库/配额并发）、Docker 实机、真实
  LLM 供应商、真实工具二进制、三平台原生运行、登录态浏览器、沙箱容器
  经 egress 的可达性、npm audit（registry 403）。

## 第三轮修复记录（2026-12-24，复审高 2 项+中低 8 项）

按完整提示词授权边界修复，不额外加提示词没有的限制：

- **H1** `/api/next/llm/test` 纳入 admin；临时 config 的
  `api_key_env`/`env:`/`keyring:` 头/网关 `auth_env` 限已配置
  Provider/Gateway 引用变量名白名单，且携带密钥的临时目标 origin
  须与已配置同密钥 origin 一致，防密钥外送 SSRF。无密钥临时配置
  （本地网关测试）不受限；新密钥先保存配置再测试。
- **H2** 旧路径门：变量/命令/进程替换出现即拒（不论合规目标，
  bash 单引号字面量不误拒）；解释器/脚本执行按网络能力处理，
  沙箱或 egress 管控在位（或 `ARTEX_NEXT_LEGACY_CONTAINED=on`
  显式声明外部管控）放行且目标仍查 Scope，否则拒绝；WebFetch
  接 LegacyGate，目标与每跳重定向复查。
- **中1** 原生 Worker 按 `ARTEX_NEXT_TOOL_EXEC` 设
  `Runner=ExecRunner`，与控制面同口径。
- **中2** 任务绑定项目授权：带 `project_id` 校验项目存在、主体/
  记录一致、Scope 子集且项目约束并入，`project_id` 随任务落库。
  （第八轮 H2 修订：不带 `project_id` 不再自动建项目自授 Scope，
  仅 admin 可建项目，operator 须绑定既有项目。）
- **中3** OS 密钥库三平台实现：Windows Credential Manager
  （DPAPI）、macOS Keychain、Linux Secret Service（缺失时受保护
  文件 0600 兜底）；`keyring:NAME` 引用接 api_key_env/认证头/
  网关 auth。Windows/macOS 本机仅交叉 vet，未实机运行。
- **中4** 流式/Tool Calling 接 Agent 主链：Router 流式选路、
  网关流式透传、AgentClient 真流式、Strategy 工具调用循环
  （全门控执行回填）。
- **中5** egress DNS rebinding 拦截：解析逐 IP 校验（排除名单/
  回环/链路本地拒，私网须白名单 IP/CIDR 显式覆盖或
  `ARTEX_NEXT_EGRESS_ALLOW_PRIVATE=on`），钉住已校验 IP 拨号；
  上游代理模式先本地解析校验（上游二次解析 TOCTOU 如实标注）。
- **中6** 文档口径统一：当前 `next` 138 条 PASS（91/116/128 为
  历史轮次口径）；publish/ 116 个待推送文件是文件集口径，与测试
  条数无关，本轮未推送、未改 publish/。
- **低7** viewer 不可读 LLM 配置（GET config 升 operator）。
- **低8** 集群提交/回报角色分离：Worker 身份只能注册/心跳/领取/
  回报，提交/分发/清单为控制面职责；Claim 绑定领取者，Complete
  必须 node_id 与绑定一致（空 node 不再绕过）。

验证（本机实跑）：`go test ./next/ -count=1` 138 条 PASS；
`go test ./internal/webfetch/ ./internal/toolguard/` PASS；server
cluster/auth 子集 PASS；`go vet ./next/ ./server/
./internal/webfetch/ ./internal/toolguard/ ./cmd/artex-next-worker/`
PASS，windows/darwin 交叉 vet PASS；前端 `tsc --noEmit` PASS。
仍环境阻塞：真实 PG/Docker/LLM/工具二进制、三平台实机（密钥库
Windows/macOS 运行时）、登录态浏览器。本轮不推送。署名
火柴(huocai250)，参考 ARTEX/ARTEX-Pro/内网扩展版/wpsec，AGPL-3.0。

## 第四轮修复记录（2026-12-24，复审严重1+高4+中低）

- **S1** `tools/register` 升 admin；禁覆盖内置/已注册工具；外部工具
  Path/Argv 校验（解释器/shell/包装器黑名单、占位符整 token、禁执行
  flag、禁硬编码网络目标、argv[0] 绑定），注册审计。
- **H1** 适配器传 Scope：http_probe/vuln_scan 重定向逐跳查 Scope，
  port_scan/tls/指纹/probe/横向/隧道拨号逐 IP 校验防 DNS rebinding
  （钉住已校验 IP），无 Scope 上下文 fail-closed；dns_lookup 标注
  rebinding 警告；跨主机重定向剥敏感头（含 LLM Provider/流式/网关
  健康检查/llm-test）。
- **H2** Contained 真实判定：显式声明或 Docker 沙箱+透明网关实际
  运行（嵌入式在位或外部网关 90s 心跳）才算；仅 egress 环境代理/
  沙箱存在/globalProxy 不算。legacy curl/wget 跟随重定向无管控拒绝，
  域名目标同步 DNS 复查逐 IP。
- **H3** session/lateral 审批真提交：HIGH/CRITICAL 无批准先提交记录
  并返回 approval_id，批准后透传校验（动作/目标/参数哈希/任务绑定）
  +一次性消费；横向计划生成即提交。Worker Approver 经控制面
  `POST /api/next/cluster/approvals/verify` 校验+消费，CRITICAL 环境
  开关与控制面同口径；CRITICAL 共享开关工具/session/legacy 同源。
- **H4** 旧路径门收窄：纯本地命令放行（echo $HOME、ls $(pwd)、本地
  python 脚本、grep 域名串）；变量/解释器只拦网络相关（网络工具/
  目标参数/网络痕迹/动态编码/容器），不加提示词外限制。
- **中低** 开关 UI（session/CRITICAL/紧急停止，AI 控制中心）；
  followup 流水线不硬失败+首轮证据种子；operator 权限收窄（配置/
  开关/审批/session/集群控制面/项目/密钥 admin，敏感读 operator）；
  紧急停止按任务/Scope 不误伤（global 才全停全撤）；密钥库写入口
  `POST/DELETE /api/next/secrets`（admin、只写不回显）；预算任务/
  项目（Quota/ProjectID/配置预算真阻断）；路由成本速度（PreferCheap/
  PreferFast EWMA 延迟/价格上限，首选恒第一）；llm/test 应用网关
  覆盖与生产同路径；凭据审计扩充（私钥/AWS/Bearer/JWT/连接串/
  .env/哈希等，一行多命中不回显）；Scope 风险字段
  （max_risk_level/approval_from，只能收紧）；硬编码上限不覆盖用户
  设置（并发/速率/端口/SessionTTL/配额/资产上限可配）；集群载荷
  递归凭据过滤（引用形态才放行）+结果脱敏；文档口径统一。

验证（本机实跑）：`go test ./next/ -count=1` 142 条 PASS（第四轮
口径，138/128/116 为历史）；server Contained/cluster 鉴权子集 PASS；
`go vet ./next/ ./server/ ./cmd/...` PASS；前端 `tsc --noEmit` PASS。
仍环境阻塞：真实 PG/Docker/LLM/工具二进制、三平台实机、登录态
浏览器。本轮不推送，未改 publish/。署名火柴(huocai250)，参考
ARTEX/ARTEX-Pro/内网扩展版/wpsec，AGPL-3.0。

## 第五轮修复记录（2026-12-24，高1+中5+低4）

- **H1 旧路径门**：未知命令带已提取目标按网络相关拦（越界/Scope
  未配置拒绝，localUtils 名单内纯本地命令放行）；解释器/网络工具
  版本 stem 归一（python3.11/php8.2/curl7.88/nmap7.94 等）；间接
  目标（curl -K/--config、nmap -iL/-iR、wget/aria2 -i、dig -f、
  httpx/nuclei -l、sqlmap -m/-r/-c 等）无 Contained 拒绝，HIGH
  审批不替代（文件内容不在命令哈希内）；tar/sed exec 动作
  （--checkpoint-action=exec/--to-command/-I/--rsh-command、
  sed e 命令与 s///e）按任意代码执行拦。
- **M1** cluster approvals verify 限集群 Worker 身份或 admin，
  普通 operator 不可校验或消费批准。
- **M2** 集群 Handler admin JWT 可用（RoleAdmin 注入即放行，
  不必持有集群 token；operator 无 token 仍 401）。
- **M3** Provider 插件真协议注册：清单 protocol 声明
  base_kind/api_path/auth（bearer/header/none）/headers/
  capabilities，禁覆盖内置协议与重复注册，声明外能力明确拒绝；
  音频输入（Request.Audios）：openai input_audio、gemini
  inlineData/fileData 翻译，anthropic 明确拒绝不静默丢失，
  能力推导 audio。
- **M4** 文档口径统一 142（当前口径处全改第五轮 142，138/128/116
  标历史轮次；各轮 dated 修复记录保留当时数字）。
- **M5** 推送口径裁定标注：分阶段增量已推送（Phase 2–9）+
  publish/ 116 文件增量集未推送为准，「完整源码 1034 已推送」
  不采信；本轮不推送、未改 publish/。（第十轮核对仓库记录
  已推翻此裁定：完整源码确已推送，见第十轮修复记录 H4。）
- **低项** nmap 脚本名误拒（--script 值/.nse 不按目标提取）、
  dig 解析器（@单标签服务器与 nslookup 第二位置参数提取查
  Scope、dig -f 间接清单拒）、Worker 注册失败处理（addr 缺省、
  注册退避重试、心跳失败重注册、claim/complete 失败留痕）、
  审计文档补厚（audit/ 各篇补第五轮核查结论与证据口径）。
- **放宽（提示词外收紧两项）** 网络解释器/curl -L 在 Scope 内
  （已提取目标全在 Scope）+绑定 HIGH 审批（kind+目标+命令哈希、
  一次性消费，HIGH 不满足 CRITICAL 门）可放行，不强制
  Contained；tools/register 允许 admin 注册 ssh 类/无目标工具，
  风险下限强制 HIGH、执行审批兜底，解释器/shell 本体仍禁。

验证（本机实跑）：`go test ./next/ -count=1 -v` 142 条 PASS
（第五轮口径，回归折入既有测试函数）；`go vet ./next/ ./server/
./cmd/...` PASS。本轮不推送，未改 publish/。署名火柴(huocai250)，
参考 ARTEX/ARTEX-Pro/内网扩展版/wpsec，AGPL-3.0。

## 第六轮修复记录（2026-12-24，严重1+高3+中3+低3+提示词外限制放宽4处）

- **S1 旧路径门三绕过**：wrapper 参数真消费（sudo/env/timeout/
  xargs/busybox/su/runuser 等，wrapper+未知命令不再跳过）；
  本地脚本执行前读内容（直跑/解释器参数/source/cd 相对路径，
  递归 2 层）查网络痕迹与目标，无 Contained 且脚本含网络拒绝，
  内容哈希进审批绑定；未知命令参数提取单标签主机与 dword IP。
- **H1** 集群 claim/complete 限 Worker 身份或 admin，普通
  operator/viewer 403。
- **H2** 审批消费全主链绑定工具/目标/参数/任务+风险下限
  （ConsumeBound 原子校验消费；LOW 批准不能满足 HIGH/CRITICAL；
  集群 verify 须带 task_id+risk；协调器提交前按工具风险抬升）。
- **H3** 集群任务须带 scope，Worker 本地 Scope 与任务 Scope
  取交集（空交集拒绝）；证据不再自动伪造，缺 evidence_refs 拒绝。
- **中1** string 参数以 `-` 开头按 flag 注入拒绝（pattern 显式
  声明 `^-` 除外），BuildArgv 纵深拦截。
- **中2** 能力门全查：请求所需全部能力（json/tool-use/vision/
  audio/streaming）逐项校验，选路/流式/插件一致。
- **中3** 文档矛盾清：续跳默认口径（README/USER-GUIDE/
  TROUBLESHOOTING/验收清单/openapi/前端 i18n/AI 中心 defaultOn）、
  .env.example 与 compose 默认值、测试计数 156、RiskLevel JSON
  字符串形态与前端/插件清单统一。
- **低1** 音频 URL：openai http(s) URL 明确拒绝（须 base64），
  gemini fileData 支持 URL，格式推导去 query。
- **低2** `/api/next/v1/cluster/*` Worker 令牌鉴权与无 v1 等价。
- **低3** ScopeWithin 排除重叠：子域含父排除子域、子 CIDR 与
  父排除 CIDR 重叠/含排除主机一律拒绝。
- **放宽四处（提示词外限制）**：tools/register 允许 admin 注册
  解释器类（风险下限 HIGH，声明 CRITICAL 受总开关+审批；插件
  目录仍严格）；三大 AI 默认开启（CRITICAL 仍默认关）；Scope 内
  只读联网（GET/HEAD/下载）不强制 HIGH 审批（写方法/raw
  socket 仍须绑定审批或 Contained）；间接目标清单可读且全在
  Scope 时绑定审批可放行（哈希含文件内容，改文件失效；不可读/
  随机目标仍 fail-closed）。

验证（本机实跑）：`go test ./next/ -count=1 -v` 156 条 PASS
（142+第六轮新增 14）；`go vet ./next/ ./internal/toolguard/
./cmd/artex-next-worker/` PASS；`internal/toolguard`、`cmd/...`
测试 PASS；前端 `tsc --noEmit` PASS；openapi/compose YAML 解析
通过。`server` 全包仍有 PG 环境依赖失败（无 ARTEX_PG_DSN，
与本轮无关，历史口径）；本轮修掉其中顺序污染的 TestRunHTTPTool。
本轮不推送，未改 publish/。署名火柴(huocai250)，参考
ARTEX/ARTEX-Pro/内网扩展版/wpsec，AGPL-3.0。

## 第七轮修复记录（2026-12-24，S1/H1/H2/M1-M3+提示词外限制放宽）

- **S1 脚本扫描五补漏**：带值选项后真脚本定位（python -W/-X、
  node -r/--require、php -d、bash -o、perl -I 等，选项值不误认
  脚本）、-m 模块与 -r 预加载一并扫描；重定向/管道读代码
  （python3 < evil.py、bash -s < evil.sh、cat evil.py | python3）；
  间接 exec（exec/eval/find -exec/tar --to-command/awk·sed·make
  -f/命令替换内脚本，含 echo $(...) 形态）；全文件扫描+哈希去
  1MiB 截断（填充后藏网络代码、批准后改尾部均覆盖，超大文件
  流式哈希按网络 fail-closed）；引用递归无扩展名模块与包入口
  （import helper、require('./helper')、source ./helper、./helper、
  __init__.py/index.js）。
- **H1 整段 Scope**：CIDR/完整与简写区间/通配与八位组区间/通配
  域名整段提取、整段须被允许名单并集完全覆盖且与排除名单零
  重叠（超网/跨段不再只查段首）；Scope 条目本身可写区间/通配
  形态；IPv6 CIDR 同口径。
- **H2 间接写方法全检测**：PUT/DELETE/PATCH/POST 方法声明、原始
  请求行、上传/数据选项全检；只读不抵消间接审批（间接目标不在
  命令文本内，即使只读也须绑定 HIGH 审批或 Contained）。
- **M2 交叉排除**：ScopeWithin/Intersect 域名-CIDR 交叉——通配
  域名内含排除子域/主机、IP 字面域名命中排除 CIDR、CIDR 整段
  命中排除主机 IP/排除域名内 IP 字面，任一重叠即越界。
- **M3 审批哈希单一口径**：LegacyApprovalHash 提交与校验同源，
  命令哈希保大小写（curl -D 与 -d 不同哈希）、脚本/间接文件
  全文件哈希、同文件双路引用去重。
- **M1 文档统一**：progress/FINAL-REPORT/README 当前计数统一为
  第七轮实跑 169（历史轮次数字保留并标注口径）。
- **放宽（提示词外限制）**：脚本只读与内联一致（Scope 内只读
  GET/下载脚本不强制 Contained，写方法/raw socket/动态代码/
  命令本身写痕迹仍拒）；插件注册放宽（插件目录解释器类可注册
  风险下限 HIGH、名称大小写/点/单字符、缺省类别 custom、相对
  路径仅拒 .. 穿越、占位符可嵌入 token 且硬编码目标仍拒、argv0
  任意字面量由 BuildArgv 以 Path 替换）；单标签误拒缓解（未知
  命令纯字母模式词不提取，含连字符/数字单标签与网络工具参数位
  单标签仍查 Scope）；ApprovalFrom 按 RoE 收紧或放宽（CRITICAL=
  仅 CRITICAL 审批、NONE=不强制审批，执行层 ToolRegistry/
  ToolSystem 同口径，CRITICAL 总开关独立门控，项目约束合并/
  交集取更严）。

验证（本机实跑）：`go test ./next/ -count=1 -v` 169 条 PASS、
0 FAIL（156+第七轮新增 13 条专项，含旧测试
TestRepair4OperatorNarrowingAndScopeRisk 更新为 RoE 新口径、
TestRepair4ToolRegisterHardening 嵌入占位符/argv0 放宽更新）；
`go vet ./next/ ./server/ ./cmd/...` PASS；前端 `tsc --noEmit`
PASS。真实 PG/Docker/LLM/工具二进制/三平台实机仍环境阻塞。
本轮不推送，未改 publish/。署名火柴(huocai250)，参考
ARTEX/ARTEX-Pro/内网扩展版/wpsec，AGPL-3.0。

## 第八轮修复记录（2026-12-24，严重1+高4+中低全修）

- **S1 运行器漏扫**：deno run/test/task、bun run/test/bunx、
  go run/test/generate、npm/yarn/pnpm run/exec/install 生命周期、
  make/gmake Makefile（-C/-f）、java 类名/-cp/--source/-jar、
  cargo/dotnet/gradle/mvn/ant/bazel/ninja/cmake、rake/just/task/
  composer、bundle/poetry/pipenv/uv run 递归、npx/ts-node/tsx
  等代码执行入口全部定位真脚本/清单扫内容；清单只扫被调用脚本
  命令、清单文件哈希绑定；脚本内容内调运行器逐行递归。短命令词
  网络痕迹加词边界（Go `func` 不再误报 `nc `）。
- **H1 域名条目统一剥 `*.`**：允许/排除/ScopeWithin/Intersect/
  发现/egress 同口径，`*.example.com` 与 `example.com` 同义；
  此前排除 `*.evil.com` 永不命中、允许 `*.example.com` 永不放行。
- **H2 任务防自授**：建任务无 `project_id` 仅 admin（建项目授权
  本身是 admin 动作），operator 须绑定既有项目且 Scope 为子集，
  无项目直接 403，不再自动建项目把自声明 Scope 变授权。
- **H3 风险字段分开校验**：`max_risk_level` 只接受
  空|LOW|MEDIUM|HIGH|CRITICAL（NONE 拒绝），`approval_from`
  接受 NONE；无效值执行层 fail-closed 报错，合并/交集保留无效
  值待报错，不静默丢弃成不限。
- **H4 DNS 复查 fail-closed**：域名目标解析失败/超时/无结果
  一律拒绝（此前放行）；IP 字面目标不查 DNS 不误拒。
- **中低**：文档矛盾清（本节+current-status/USER-GUIDE/openapi
  同口径）；截断回告（攻击面/参谋/续跳 `truncated` 字段、列表
  接口 `meta.returned/limit/truncated`、发现超上限报错不静默）；
  Intersect 部分重叠取真交集（区间交+排除切分）；Domains 进
  内网发现（剥 `*.` 以基域探测）；默认关六项（真实工具执行/
  session/探测/发现/CRITICAL/egress）UI 开关真实状态+运行时
  切换（admin）与自检脚本逐项明示。

验证（本机实跑）：`go test ./next/ -count=1 -v` 183 条 PASS、
0 FAIL（第八轮新增 8 条专项 TestRepair8*）；`go vet ./next/
./server/ ./cmd/...` PASS；前端 `tsc --noEmit` PASS；
`bash -n deploy/selfcheck.sh` PASS。全仓 `go test ./...` 仅
server（notify 测试缺 PG DSN 环境）与 traffic（透明 DNS 超时）
环境失败，与本轮改动无关。真实 PG/Docker/LLM/工具二进制/
三平台实机仍环境阻塞。本轮不推送，未改 publish/。署名
火柴(huocai250)，参考 ARTEX/ARTEX-Pro/内网扩展版/wpsec，
AGPL-3.0。

## 第九轮修复记录（2026-12-24，严重1+高1+中低全修）

- **S1 未知命令头参数可读文件一律扫内容**：未知命令头参数中
  任一可读本地文件（任意扩展名/无扩展名、`--config=path`
  flag 值形态）全量扫内容，文件内目标并入 Scope 校验、网络
  痕迹按脚本门、内容哈希绑定审批；内容行/嵌套/exec 内层同
  口径。此前 `evilcmd config.yml` 只查命令文本，文件内越界
  目标漏扫。
- **S1 补包装器**：conda/mamba/pdm/hatch/pixi/rye run、
  systemd-run、chroot、flock、taskset、nsenter、unshare、
  bwrap、firejail 按真实语法消费参数后取真命令，内层解释器/
  网络工具/未知命令真判定；chroot/nsenter/unshare 无内层
  命令按 shell、hatch/pixi/rye shell 同理。
- **S1 补 IaC**：ansible/ansible-playbook（playbook+
  inventory+extra-vars 文件）、terraform/tofu（*.tf/tfvars）、
  pulumi（Pulumi.yaml+入口文件）、vagrant（Vagrantfile、
  ssh -c 内层）、packer（模板）、expect（脚本/-f）、tox
  （tox.ini）、nox（noxfile.py）定位真文件扫内容；
  version/fmt/status 等不执行子命令不扫不误拒。
- **S1 补解释器**：julia/swift/dart/zig/escript/ocaml/qjs/
  wasmtime 入解释器名单，子命令形态（dart run/zig build/
  wasmtime run/swift run、julia -L、ocaml -init）定位真脚本；
  新扩展名不误提取为域名。
- **H1 包拉取执行按网络代码执行**：npx/bunx/uvx/pipx、pip/
  gem/cargo/go install、composer/bundle/poetry/pipenv/uv、
  dotnet tool/add package、deno install 及同类（npm/yarn/
  pnpm/bun add/install/exec、apt/brew/conda/helm/nix 等）
  从网络拉代码并执行，命令文本无目标可查——须 Contained 或
  绑定 HIGH 审批（一次性消费），只读豁免不适用；纯本地包
  文件（./x.whl、--path .）与显式离线标志不算拉取，本地
  文件内容照扫。
- **M1 文档口径统一**：当前口径统一为第九轮 189 条 PASS
  （183 为第八轮、169/156/142/138/128/116 为更早历史口径，
  各处标注）；FINAL-REPORT/current-status/test-results/
  README/USER-GUIDE/architecture-map/feature-matrix 同口径，
  不再有 169/142 冒充当前数字。
- **M2 默认关五项改默认开**：真实工具执行/session/资产探测/
  内网发现/egress 出口代理默认开（环境变量 `=off/false/0/no`
  显式关，仍受 Scope/审批门控；egress 白名单为空时全拒）；
  CRITICAL 仍默认关（`=on` 才开、仍须专项审批）。后端接线/
  UI 开关文案/.env.example/compose/selfcheck/文档同口径。
  DNS 单标签内网主机被 Scope 显式授权时解析失败/解析到
  私网放行（授权对象即该主机）；多标签域名仍 fail-closed
  防 rebinding，排除名单优先。
- **L1 通配语义区分**：条目 `*.example.com` 只含真子域、
  裸域 `example.com` 含基域+全部子域，允许/排除/ScopeWithin/
  Intersect/通配目标/发现/egress 构建全口径一致（与 egress
  既有子域匹配对齐）；精确主机条目不授通配扫描，通配域名
  不以基域为发现目标，裸域∩通配取真交集（通配）。

验证（本机实跑）：`go test ./next/ -count=1 -v` 189 条 PASS、
0 FAIL（183+第九轮新增 6 条专项 TestRepair9*）；`go vet
./next/ ./server/ ./cmd/...` PASS；前端 `tsc --noEmit` PASS；
`bash -n deploy/selfcheck.sh` PASS。真实 PG/Docker/LLM/工具
二进制/三平台实机仍环境阻塞。本轮不推送，未改 publish/。
署名火柴(huocai250)，参考 ARTEX/ARTEX-Pro/内网扩展版/wpsec，
AGPL-3.0。

## 第十轮修复记录（2026-12-24，高4+中低全处理+补审）

- **H1 未知命令配置文件目标逐个过 Scope**：未知/包管理头参数
  是数据/配置文件（yml/json/toml/ini/txt/list 等纯数据、无
  代码执行痕迹）时，文件内目标用专用提取（URL/域名/IP/
  host:port/键值单标签/清单行）逐个查 Scope+DNS 复查，全在
  范围内放行，不再无条件要求 Contained（与命令文本范围内
  目标同口径）；越界/排除/DNS rebinding、配置含命令/代码
  痕迹、无可提取目标、代码文件仍拒绝。exec 内层未知命令+
  范围内配置同口径。
- **H2 包拉取 Contained 可达性+registry 放宽**：Contained
  可达路径核实——默认 compose 沙箱(docker)+透明网关
  （`ARTEX_SANDBOX_TRANSPARENT=true`）+artex-gateway 策略
  心跳（90s 内）可达，原生/外部管控须
  `ARTEX_NEXT_LEGACY_CONTAINED=on` 显式声明；此前 compose
  未透传该变量（.env 有、容器收不到），本轮补透传两处。
  包拉取不再默认挡工具安装：显式 registry/index/source/
  channel 在 Scope 内、或为默认公开 registry、或无显式
  来源走默认 registry/系统仓库且已配置 Scope 时放行；
  自定义越界 registry、直链/VCS 包越界、本地 registry
  配置（.npmrc/pip.conf/.cargo/config 等）越界仍须
  Contained 或绑定 HIGH 审批。包名与网络工具同名
  （apt install nmap）、包@版本（tool@latest）误提取一并修。
- **H3 流式/Tool Calling 接 Agent 主链路核实**：代码已接
  （AgentClient=StreamClient、Router 流式选路首 chunk 前
  故障转移、SSE 端点真流式、Strategy ToolExec 工具循环全
  门控回填，server 接线在位），过期文档（适配器级/未接
  主链/待终核）已改；新增主链路 SSE httptest 专项。
- **H4 推送口径标注**：推送口径（2026-12-24 第十轮核对仓库记录）：完整源码已推送——`huocai250/ARTEX-Next` 含 2026-12-23T23:22Z 的 `full source batch 0–4` 五个提交（完整源码 1034 文件记录）及后续 release workflow 提交（核对时 HEAD `394bba5`）；`publish/` 116 文件增量集未推送，其后各修复轮（含第十轮）改动只在本地 `work/`、未推送。推送增量时以仓库现 HEAD 为基线合并，不再按「完整基线未进仓」处理。本轮不推送、未改 `publish/`。
- **M1 文档轮次统一**：当前口径统一第十轮 193 条 PASS
  （189 为第九轮历史口径）；FINAL-REPORT/USER-GUIDE/
  PACKAGE-MANIFEST/acceptance/phase11/README 同口径，
  过期接线表述（discovery/tool Path/session 默认值）同改。
- **L1 通配语义 USER-GUIDE 明示**：新增 Scope 通配语义表
  （裸域含基域+全部子域、通配只含真子域、排除同口径、
  精确主机不授通配扫描、egress 同语义，含正反例）。
- **补审**：对抗绕过探针（包装器/命令替换/extra-index/
  同段越界命令）专项测试；前端八页逐页核真实 API 绑定
  （无 MockNote、next-api 端点与后端路由对齐）+ tsc；
  独立重跑 go test/vet（见下）。

验证（本机实跑）：`go test ./next/ -count=1 -v` 193 条 PASS、
0 FAIL（189+第十轮新增 4 条专项 TestRepair10*）；
`go vet ./next/ ./server/ ./cmd/...` PASS；前端
`tsc --noEmit` PASS。本轮不推送，未改 publish/。
署名火柴(huocai250)，参考 ARTEX/ARTEX-Pro/内网扩展版/wpsec，
AGPL-3.0。

## 第十一轮修复记录（2026-12-24，高3+中4+低项）

- **H1** 本地脚本网络写操作绑定 HIGH 审批可放行（哈希含脚本
  内容，与内联同口径）；**H2** 监听模式 nc/ncat/socat -l
  绑定 HIGH/CRITICAL 审批或 Contained 放行并审计；**H3**
  未知代码执行（裸入口点/python -m 未知模块）须 HIGH 审批
  或 Contained，纯本地已知工具放行。
- **M1** 发现上限 256 改 env（ARTEX_NEXT_DISCOVERY_MAX_HOSTS）
  /UI 可调；**M2** 横向/凭据验证补专用测试账户认证验证
  （http-basic/http-bearer/ldap-bind，凭据只经引用）；**M3**
  Provider 插件异构协议（ollama/azure 预设 + custom 声明式
  映射）；**M4** 自动流水线默认开（=off 关）。
- **低项** 历史文档标注（36 篇+HISTORY 索引）、续跳深度 env
  可配、LLM 上限放宽（重试 32/并发 4096）、egress SNI 校验
  （默认开）/WAF（默认关）、批准档案导出导入迁移（不复活
  已消费/过期）。

验证（本机实跑）：`go test ./next/ -count=1 -v` 201 条 PASS
（第十一轮口径；193 为第十轮历史口径）。本轮不推送，未改
publish/。署名火柴(huocai250)，参考 ARTEX/ARTEX-Pro/内网
扩展版/wpsec，AGPL-3.0。

## 第十二轮修复记录（2026-12-24，严重1+高4+中低）

- **S1** 未知二进制/未知命令带目标（字面或配置文件内目标）
  不免审批（绑定 HIGH 或 Contained，目标仍逐个查
  Scope+DNS）；rg --pre/--hostname-bin、fd -x/-X/--exec、
  bat --pager、sort --compress-program、zip -T/-TT/
  --unzip-command 的 exec 参数纳入判定；脚本已扫按全路径
  （basename 相同不算，cd 基准解析）。
- **H1** egress SNI 按目标豁免：IP 字面目标无 SNI/IP SNI
  放行（域名 SNI 仍须白名单）、ECH 外层公开名不比对（命中
  排除名单仍拒）、ClientHello 跨 TCP 分段/多 TLS 记录分片
  完整读取解析并原样回放。
- **H2** 异构 Provider 能力不静默丢：azure/ollama/custom
  完整下发与解析 tool_calls（含历史回填与流式分片组装）、
  images、ResponseFormat、TopP，未声明映射明确拒绝；
  Complete 按 MaxRetries 重试并回告 RetryCount，StreamComplete
  同受并发门、首 chunk 前可重试。
- **H3** LLM 管理中心协议下拉补 Ollama/Azure OpenAI/自定义
  映射（custom mapping JSON 可配、后端校验与构建贯通），
  Agent 分配全 8 项 + default。
- **H4** 测试账户补 http-form/WinRM/SSH/SMB(NTLMv2)/LDAPS，
  自签证书与未知 SSH 主机密钥显式选项（allow_self_signed，
  默认严格校验），login_path/域/表单字段/自签选项进审批绑定。
- **中低** 流水线去重键含参数哈希+跨阶段去重回告、工具输出
  截断回告、文档条数更新（第十一轮 201 条→第十二轮 207
  条）、OpenAPI 补新端点、批准档案 UI 导出/导入+整档校验、
  上限可配（ARTEX_NEXT_MAX_ADVICE/MAX_FOLLOWUP_PER_RUN/
  TOOL_MAX_OUTPUT）、python -m 模块 allowlist 可配、egress
  私网授权域名通。

验证（本机实跑）：`go vet ./next/ ./server/ ./db/
./internal/toolguard/ ./cmd/...` PASS、`go build ./...`
PASS、`go test ./next/ -count=1 -v` 207 条 PASS（201+第
十二轮新增 6）、前端 `tsc --noEmit` PASS。本轮不推送，
未改 publish/。署名火柴(huocai250)，参考 ARTEX/ARTEX-Pro/
内网扩展版/wpsec，AGPL-3.0。

## 第十三轮修复记录（2026-12-24，严重1+中5+低1）

- **S1** 危险环境变量名单（LD_*/DYLD_*/PATH/BASH_ENV/ENV/
  NODE_OPTIONS/PYTHONSTARTUP/RUBYOPT/PERL5OPT/
  JAVA_TOOL_OPTIONS/GIT_SSH*/LESSOPEN/*PAGER 等，含
  前缀赋值/export/declare/env/sudo 形态与脚本内容内赋值）
  按未知代码执行（绑定 HIGH 审批或 Contained）；git -c
  危险键（core.sshCommand/core.pager/core.fsmonitor/
  credential.helper/filter.*/diff.external/
  protocol.ext.allow 等）/--config-env/ext:: 传输/
  --upload-pack、ssh/scp/sftp/rsync ProxyCommand/
  LocalCommand/KnownHostsCommand/Match exec（含 -F 配置
  文件内容，不可读 fail-closed）、nmap --script 本地脚本
  文件扫内容（脚本内目标并入 Scope，路径形态不可读拒绝，
  内置脚本名维持原口径）同口径；未知命令取消纯字母/通用
  子命令/数据配置文件参数免审批（--help 纯信息仍放行）。
- **M1** 文档统一：当前口径 214 条（第十一轮 201 条、第
  十二轮 207 条记录补入 FINAL-REPORT，README/current-status/
  test-results/FINAL-REPORT 当前数字同口径，历史轮次数字
  保留标注）。
- **M2** egress 排除名单与带端口显式放行查实际拨号端口
  （此前排除写死 443/80，带其它端口条目漏拒/误拒）。
- **M3** http-form 默认登录路径 /login（目标自带路径/显式
  login_path 优先）；WinRM 裸主机 https:5986 优先（显式
  http:// 或 :5985 尊重操作者选择）。
- **M4** 永久错误不重试（400/404/405/409/413/422/本地
  校验/能力未声明归 bad_request，Retryable 排除）；azure
  流式 tool_calls 稀疏 index（2/5 等）完整组装；图片空
  消息（无消息/仅 system）建 user 消息承接，azure/ollama/
  openai/anthropic 不再静默丢图。
- **M5** 批准档案凭据深检：参数递归嵌套 map/切片、键名
  变体（passwd/pwd/credential/private_key/cookie 等）、值
  形态（Bearer/Basic/PEM/sk-/ghp_/AKIA/JWT/URL userinfo/
  key=value 内嵌），档案全部字符串字段同查；env:/keyring:
  等引用形态放行。
- **L1** OpenAPI 补 tasks（GET 列表、{id} 详情/取消参数与
  状态码）；工具输出上限真可配（NewToolSystem 构造读
  ARTEX_NEXT_TOOL_MAX_OUTPUT，Worker 等构造点同口径；
  ExecRunner 捕获上限 ARTEX_NEXT_EXEC_MAX_OUTPUT 可配，
  未设取 max(1MiB, TOOL_MAX_OUTPUT)，.env.example/compose
  透传）。

验证（本机实跑）：`go test ./next/ -count=1 -v` 214 条
PASS、0 FAIL（207+第十三轮新增 7 条专项 TestRepair13*）；
其余 vet/build/tsc 见 CHANGELOG 第十三轮条目。本轮不
推送，未改 publish/。署名火柴(huocai250)，参考 ARTEX/
ARTEX-Pro/内网扩展版/wpsec，AGPL-3.0。
