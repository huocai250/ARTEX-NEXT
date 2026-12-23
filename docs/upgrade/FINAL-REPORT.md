# ARTEX NEXT 最终升级报告

作者：火柴(huocai250)  
参考项目：ARTEX（唯一主基线）/ ARTEX-Pro（三大 AI 原型）/ artex-Intranet-Extended-Edition（内网评估参考）/ ARTEX-Pro-wpsec（代理、拦截与治理参考）  
许可证：AGPL-3.0  
日期：2026-12-24  
阶段：Phase 0–12，13/13 阶段交付物完成  
总体结论：**PARTIAL（代码、文档、部署文件与本地测试完成；真实 PostgreSQL、Docker、LLM、工具二进制联调仍待用户部署环境验收）**

> 本报告严格区分实现与验证状态。Phase 完成表示该阶段交付物已产出，不等于真实部署环境已经验收通过。用户起床审批前未推送最终文件集。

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
| Phase 1 四仓库审计 | 已实现并测试 | 10 份审计文档完成；分支/HEAD 未在源仓库内用 Git 全量核实 |
| LLM Client / Provider Adapter | 已实现并测试 | OpenAI 兼容、Anthropic、Gemini 协议适配与 HTTP mock 测试完成；真实供应商未联调 |
| Gateway Router / Model Registry | 已实现并测试 | 选路、熔断、故障转移、模型注册、成本字段有单元测试；真实多网关未联调 |
| Prompt / Context Manager | 已实现并测试 | Prompt 版本、八个模板、Context token 预算完成；模板质量未用真实模型评估 |
| Tool Registry 基础门控 | 已实现并测试 | 空 Scope 全拒、范围校验、CRITICAL 默认关、HIGH+ 审批有测试 |
| Task Manager / Coordinator | 已实现并测试 | 状态机、配额接口、证据锚定、防循环、事件 Sink 完成 |
| 日志脱敏 / Token 与成本统计 | 部分实现 | 结构化日志、脱敏、用量接口与表完成；日志轮转、Trace 全链路、价格表生效时间未完成 |
| AI 自动攻击面 | 已实现并测试 | 全资产去重、范围校验、证据强制、资产回写/历史、配额、API、规则降级完成；默认不探测，真实资产发现工具未接线 |
| AI 自动参谋 | 已实现并测试 | 五类结构化建议、证据锚定、工具风险纠正、审批标记、API 完成；只建议不执行 |
| AI 自动续跳 | 已实现并测试 | 默认关闭、三源驱动、深度/配额/指纹去重、中断恢复、待审批任务完成；真实长任务恢复未在 PG 实测 |
| 内网资产/拓扑/域/权限分析 | 已实现并测试 | 模型、BFS 攻击路径、域识别、权限风险、蜜罐启发式、API 完成；Discover 默认零网络请求 |
| 凭据安全审计 | 已实现并测试 | 只记录位置、类型、账户引用与修复建议；明文标记输入整轮拒绝；不收集或存储明文 |
| 横向移动路径分析 | 已实现并测试 | 只区分 theoretical / confirmed-config 并生成待审批建议；不执行真实横向移动 |
| session / tunnel / 隐蔽持久化 | 未实现 | 按安全边界后置且未提供执行实现；不得据此宣称具备隧道或持久化能力 |
| 工具注册、参数校验、输出解析 | 已实现并测试 | 10 个内置定义、argv 数组、防注入、json/lines/kv/text 解析、审计完成；测试使用 mock |
| 真实工具二进制执行 | 部分实现 | `ARTEX_NEXT_TOOL_EXEC=on` 可接 ExecRunner；内置工具 Path 仍为空，`.env.example` 的两个 Path 变量尚未被接线代码消费，需部署期补接或注册时注入 |
| 前端 AI 控制中心与八个 NEXT 页面 | 部分实现 | 页面、导航、i18n、类型化 client 完成，`tsc` 与静态构建通过；部分页面仍保留 MockNote，查询接口虽已补齐，页面数据绑定未全量改造 |
| LLM 管理中心 | 部分实现 | Provider/Gateway/Model 页面与 Key 环境变量名约束完成；真实连接测试与配置持久化未完成端到端验证 |
| 数据库版本化迁移 0001–0007 | 已实现未测试 | 事务、校验和、备份点、down 脚本与 fake DB 测试完成；真实 PostgreSQL 迁移/回滚未执行 |
| PG Store / Quota / Audit | 已实现未测试 | 接口实现与 fake DB 路径测试完成；真实 PG 并发、配额原子性与查询性能未验证 |
| `/api/next/*` 路由接线 | 已实现并测试 | 挂入主 mux、同走 JWT、查询与任务 API 完成；真实登录态端到端未测 |
| 旧 API 兼容 | 已实现并测试 | 旧约 370 个 API 路由未改名或删除；server 全量测试因无 PG 未跑完 |
| Docker / Docker Compose | 已实现未测试 | 复用基线 Compose、PostgreSQL 16 健康检查、`.env.example` 完成；本机无 Docker，未实机启动 |
| Windows/Linux/macOS 构建 | 已实现并测试 | linux/amd64、linux/arm64、windows/amd64、darwin/amd64、darwin/arm64 交叉编译通过；原生安装脚本未在三平台实机验收 |
| 混合部署 | 仅设计 | 部署文档说明 Compose 与原生方式；分布式/混合拓扑未做实机验证 |
| 单元测试 | 已实现并测试 | `next` 31/31；全仓 24 包 PASS；修复 1 个 agent 测试 fixture 真 bug |
| 集成测试 | 部分实现 | fake DB、API handler、前端构建完成；真实 PG/Docker/LLM/工具集成未完成 |
| 跨平台测试 | 部分实现 | 五个交叉编译目标通过；三平台运行、安装、工具 Path 未实测 |
| 使用与故障排查文档 | 已实现未测试 | 中文用户指南、故障排查、验收清单、自检脚本已备；需用户照单实跑后修订 |
| 流式输出 / Tool Calling 适配 | 未实现 | 接口预留，尚未完成协议适配与测试 |
| wpsec egress 代理完整迁移 | 未实现 | 只作参考，未整仓或完整功能移植 |
| 完整源码最终推送 | 环境阻塞 | 待推送增量文件集已准备；用户睡觉中，按要求等起床审批，未推送 |

## 4. 逐 Phase 汇总

| Phase | 交付 | 结论 |
|---|---|---|
| 0 | 环境确认 | PARTIAL：Go 可用，Docker/PG/Key 缺失 |
| 1 | 四仓库审计、架构/功能/依赖/DB/API/许可证/安全/迁移决策 | PARTIAL：审计完成，Git HEAD 未全核 |
| 2 | LLM、Provider、Gateway、Registry、Prompt、Tool、Task、Coordinator、日志、用量、迁移骨架 | PARTIAL：9/9 测试，真实 Provider 未联调 |
| 3 | AI 自动攻击面 | PARTIAL：13/13 测试，真实探测与 LLM 未联调 |
| 4 | AI 自动参谋 | PARTIAL：17/17 测试，只建议不执行 |
| 5 | AI 自动续跳 | PARTIAL：21/21 测试，默认关闭 |
| 6 | 内网安全评估 | PARTIAL：24/24 测试，只分析不执行 |
| 7 | 工具系统 | PARTIAL：28/28 测试，真实二进制未接线 |
| 8 | 前端八页与导航 | PARTIAL：构建通过，部分 MockNote 未清 |
| 9 | 迁移、PG Store、API 接线与兼容 | PARTIAL：31/31 测试，真实 PG 未联调 |
| 10 | Docker/Compose、构建矩阵、安装脚本、LLM 接 llmpool | PARTIAL：五目标交叉编译通过，Docker 未实跑 |
| 11 | 全仓测试、安全扫描、验收清单、自检脚本 | PARTIAL：24 包 PASS，server/traffic 受环境限制 |
| 12 | 最终报告、使用/排查文档、打包清单、待推送集 | PARTIAL：文档与文件集完成，推送等用户审批，真实部署验收未做 |

## 5. 架构变化与新增模块

- 新增独立 `next/` Go 包，避免直接改旧大包并降低分叉冲突。
- 新增 Coordinator，统一调度攻击面、参谋、续跳、内网四类 handler，并把事件写入 Sink。
- 新增证据锚定：无证据、越界目标、未注册工具的 AI 条目或建议会被拒绝并记录。
- 新增配额、任务、用量、工具执行审计与迁移记录表；旧 63 表不改。
- 新增 `/api/next/*` 独立命名空间，与旧 API 同走 JWT 鉴权。
- 新增八个前端 NEXT 页面、共享 UI、类型化 API client、侧边栏分组与中英 i18n。
- 新增 `deploy/` 构建、安装、自检与工具路径文档。
- LLM 调用经 `server/next_llm.go` 复用旧 llmpool 的激活 profile 与故障转移；无 profile 时规则降级，置信度强制为 insufficient，不编造漏洞。

## 6. 修改、新增与删除文件

与 ARTEX 基线相比，工作树无删除文件。基线文件修改 6 个：

- `.env.example`：增加 NEXT 迁移、工具执行与工具 Path 占位。
- `agent/side_questions_test.go`：修复 fixture 路径真 bug。
- `db/db.go`：旧 schema 后应用 NEXT 版本化迁移。
- `server/server.go`：注册 NEXT 路由。
- `web/src/i18n/messages.ts`：增加 NEXT 中英词条。
- `web/src/navigation/sidebar/sidebar-items.ts`：增加 ARTEX NEXT 分组。

Phase 12 另调整 `.gitignore`，只放行 `docs/upgrade/`，避免最终报告与审计文档被基线 `/docs/` 规则忽略。

新增源码与文档主要位于 `next/`、`prompts/`、`server/next_wire.go`、`server/next_llm.go`、`web/src/app/(main)/next/`、`web/src/components/next/`、`web/src/lib/next-api.ts`、`deploy/`、`docs/upgrade/`。完整待推送清单见 `docs/upgrade/PACKAGE-MANIFEST.md`。

生成物不进入待推送集：`web/node_modules/`、`web/.next/`、`web/out/`、`web/tsconfig.tsbuildinfo`、`web/next-env.d.ts`、二进制与本地 `.env`。

## 7. API 变化

旧 API 保持原路径与方法。新增接口包括：

- 分析：`POST /api/next/attack-surface`、`POST /api/next/advisor`、`POST /api/next/followup`、`POST /api/next/intranet`
- 工具：`GET /api/next/tools`、`POST /api/next/tools/execute`、`GET /api/next/tools/health`
- 查询：`GET /api/next/health`、`stats`、`quota`、`usage`、`migrations`、`attack-surface/entries`、`advisor/records`、`intranet/topology`、`tools/executions`
- 任务：`POST /api/next/tasks`、`POST /api/next/tasks/{id}/start`、`GET /api/next/tasks/{id}`
- 续跳恢复：`GET /api/next/followup/chain?task_id=...`

错误语义：越界、CRITICAL 未开启、未审批为 403；参数或证据错误为 400；未注册工具为 404；配额超限为 429；未运行或续跳未开启为 409；工具不可用或无 Store 为 503。

## 8. 数据库变化

旧 `schema.sql` 与旧 63 表保留。启动时在同一 advisory lock 内、旧 schema 之后事务化应用 `next/migrations/0001`–`0007`，记录校验和与备份点。新增 19 张 `next_` 表，覆盖模型、Prompt、任务、事件、配额、用量、攻击面、资产历史、参谋、假设、续跳链、内网节点/边/路径、凭据暴露、工具、工具执行、迁移与备份。

`ARTEX_NEXT_MIGRATIONS=off` 可跳过 NEXT 迁移。down 脚本 0001–0007 齐全，`RollbackTo` 降序回滚并先记备份点。真实 PostgreSQL 尚未执行迁移、回滚、并发配额与查询压测。

## 9. LLM Provider 支持情况

- `next/llm.go`：OpenAI 兼容、Anthropic、Gemini 三种协议适配，BaseURL 不硬编码，Key 只经环境变量名读取。
- `next/registry.go`：模型注册、Gateway 选路、熔断、故障转移与用量统计。
- 实际运行链：三大 AI 经 `server/next_llm.go` 使用旧 llmpool 激活 profile；无 profile 或调用失败时规则降级。
- 未完成：真实供应商联调、流式输出、Tool Calling、价格表生效时间、前端连接测试端到端验证。

## 10. 部署支持情况

- Docker Compose：基线 Compose + PostgreSQL 16 + 健康检查 + `.env.example`，未实机启动。
- 原生构建：Linux、Windows、macOS 五个目标交叉编译通过。
- 安装脚本：Linux/macOS `deploy/install.sh`，Windows `deploy/install.ps1`，未三平台实机验收。
- 自检：`deploy/selfcheck.sh`、`deploy/selfcheck.ps1`，本机无 Docker 未跑全绿。
- 工具执行：默认关闭；开启 `ARTEX_NEXT_TOOL_EXEC=on` 后仍受 Scope、审批与 CRITICAL 门控。工具 Path 环境变量尚未被接线代码消费，是部署前必须处理或明确接受的缺口。

## 11. 测试结果

- `go test ./next/`：31/31 PASS。
- `go vet ./next/ ./db/ ./server/`：PASS。
- 全仓 `go test ./... -count=1`：24 包 PASS；`agent` 1 个 fixture 路径真 bug 已修并复测 PASS。
- `server` 47 个测试因 `ARTEX_PG_DSN` 未设置失败，归因为本机无 PostgreSQL。
- `traffic` 1 个 UDP DNS 测试超时，归因为本机网络受限。
- 前端 `tsc --noEmit` PASS；Phase 8 静态构建成功，8 个 NEXT 路由预渲染。Phase 11 复验构建编译成功，但 TypeScript 阶段被超时截断。
- 硬编码密钥模式扫描：`next/`、`server/next_*.go`、`deploy/` 零命中；`.env.example` 只有占位值。
- 未跑：真实 PG、Docker Compose、真实 LLM、真实工具、govulncheck、npm audit、三平台原生运行。

## 12. 已知问题与未完成事项

1. 真实 PostgreSQL 迁移、回滚、查询与并发配额未验证。
2. Docker Compose 未实机启动，端口、健康检查、沙箱与网关组合未验收。
3. 真实 LLM profile、Key、三协议与 llmpool 故障转移未联调。
4. 工具 Path 环境变量未被消费；真实工具二进制、输出格式与超时未验收。
5. 前端部分页面仍有 MockNote，数据绑定与真实登录态未全量验收。
6. 流式输出、Tool Calling、日志轮转、Trace 全链路未实现。
7. session、tunnel、横向执行、wpsec egress 完整迁移未实现。
8. 混合/分布式部署只有文档设计，未实机验证。
9. 依赖漏洞扫描需联网工具，未执行。
10. 最终文件集尚未推送，等用户起床审批。

## 13. 部署方法

完整步骤见 `docs/upgrade/USER-GUIDE.md` 与 `docs/upgrade/acceptance-checklist.md`。简版：

```bash
cp .env.example .env
# 修改数据库密码、应用密码、网关/代理 token 与宿主机 data 路径
docker compose up -d
docker compose ps
bash deploy/selfcheck.sh
```

浏览器打开 `http://localhost:8787`，建管理员后在 LLM profile 中配置供应商与 Key。只对自己拥有或明确授权的目标建任务，Scope 必填。验收完成前保持 `ARTEX_NEXT_TOOL_EXEC=off`。

## 14. 后续建议

1. 用户审批后推送待推送集，并确认仓库包含完整基线或明确以增量覆盖 ARTEX 基线。
2. 在隔离部署环境先跑 Compose、PG 迁移/回滚、自检与验收清单。
3. 配置一个 LLM profile，验证三大 AI 真实调用、降级与用量记录。
4. 补工具 Path 环境变量接线，再逐个启用低风险工具并核对输出解析。
5. 清理前端 MockNote，把八页全部绑定真实查询接口并做登录态验收。
6. 跑 govulncheck、npm audit 与 server/traffic 在真实环境下的剩余测试。
7. 上线前更换自更新签名密钥、改强随机密码/token，并备份数据库与 `.env`。

## 15. 最终结论

ARTEX NEXT 的 Phase 0–12 交付物已经齐全，核心代码、门控、测试、前端、部署文件与文档均已准备。当前不能宣称“真实部署已验收”或“全部功能已完成”：真实 PG、Docker、LLM、工具二进制与三平台运行仍是环境阻塞或部分实现。用户起床后先审批推送，再按验收清单实跑；出现红项时保留自检输出、截图与脱敏日志进入修复轮。
