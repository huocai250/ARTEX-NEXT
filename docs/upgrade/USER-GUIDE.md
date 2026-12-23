# ARTEX NEXT 使用文档

作者：火柴(huocai250)  
参考项目：ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec  
许可证：AGPL-3.0

## 1. 先说清边界

ARTEX NEXT 只用于你自己拥有、或已取得明确书面授权的安全测试与内网评估。建任务时必须填写授权范围 Scope；空 Scope 会被拒绝，范围外目标会被拒绝。HIGH 以上工具建议需要审批，CRITICAL 默认关闭。参谋只给建议，续跳只生成待审批任务，内网模块只做分析，不自动执行横向移动、隧道或凭据收集。

不要把真实密码、LLM Key、`.env` 原文件发给任何人。截图和日志先遮住密码、Token 与 Key。

## 2. 推荐安装：Docker Compose

前置条件：Docker Engine 与 Docker Compose 可用。Windows/macOS 先启动 Docker Desktop，等引擎运行；Linux 先确认：

```bash
docker --version
docker compose version
docker info
```

在完整源码目录执行：

```bash
cp .env.example .env
```

编辑 `.env`，至少处理：

- `POSTGRES_PASSWORD`：改成强随机密码。
- `ARTEX_PG_APP_PASSWORD`：改成另一个强随机密码，不能与超级用户密码相同。
- `ARTEX_GATEWAY_TOKEN`、`ARTEX_DOCKER_PROXY_TOKEN`：改成随机长字符串。
- `ARTEX_HOST_DATA_DIR`：改成宿主机上项目 `data` 目录的绝对路径。
- `ARTEX_NEXT_MIGRATIONS=on`：保持开启，启动时应用 NEXT 0001–0007 迁移。
- `ARTEX_NEXT_TOOL_EXEC=off`：验收完成前保持关闭。
- LLM Key 可填 `ANTHROPIC_API_KEY`、`OPENAI_API_KEY`、`GEMINI_API_KEY` 之一，也可留空后在页面 profile 中配置。

启动并检查：

```bash
docker compose up -d
docker compose ps
bash deploy/selfcheck.sh
```

Windows PowerShell 自检：

```powershell
powershell deploy\selfcheck.ps1
```

看到 PostgreSQL 与主服务为 healthy/running、主页面可达、NEXT 健康接口为 200/401/403，才进入页面验收。401/403 在未登录时表示接口存在且受鉴权保护，不等于故障。503 表示数据库或 Store 未就绪。

浏览器打开 `http://localhost:8787`，按页面提示创建管理员并登录。左侧栏应出现 ARTEX NEXT 分组：AI 控制中心、攻击面、参谋、续跳、内网、LLM 管理、工具等页面。

## 3. 原生构建与安装

需要 Go 1.26 或与 `go.mod` 要求兼容的版本。Linux/macOS：

```bash
bash deploy/build-matrix.sh
bash deploy/install.sh
```

Windows PowerShell：

```powershell
powershell deploy\build-matrix.ps1
powershell deploy\install.ps1
```

构建矩阵覆盖 Linux amd64/arm64、Windows amd64、macOS amd64/arm64；Windows 脚本默认构建 Windows amd64、Linux amd64、macOS arm64。原生运行仍需要可用的 PostgreSQL 与正确 `.env`，不能只复制二进制就假定数据库、沙箱和网关都已就绪。生产或首次验收优先用 Docker Compose。

## 4. 配置 LLM

推荐在旧系统 LLM profile 中配置供应商、模型与 Key。NEXT 三大 AI 经 `llmpool` 复用激活 profile 与故障转移；没有激活 profile 时不会假装调用成功，而是走规则降级，结论置信度为 `insufficient`。

`next` 层支持 OpenAI 兼容、Anthropic、Gemini 三种协议，BaseURL 可指向官方或兼容网关。Key 只应放在环境变量或系统 profile 中，不要写进代码、任务描述、截图或 Git。

配置后依次检查：

1. AI 控制中心健康徽标。
2. LLM 管理页的 Provider/Gateway/Model 信息。
3. 用自有靶场或授权目标跑一次攻击面，确认结果带证据且不是全部降级。
4. 查看用量/配额接口或页面，确认调用被记录。

注意：当前前端 LLM 管理中心与连接测试尚未完成真实端到端验收；页面显示正常不等于供应商已经联通，最终以一次真实任务结果为准。

## 5. 三大 AI 用法

### 5.1 建任务与 Scope

先建任务并填写目标与 Scope。Scope 应尽量窄，只包含本次授权的域名、IP、网段或资产。不要为了省事填全网或过宽网段。系统拒绝空 Scope 和范围外目标是正常门控。

### 5.2 AI 自动攻击面

输入授权资产与已有证据后运行。系统会去重、校验范围、消耗配额、构建上下文并生成结构化条目。每条结论必须锚定资产或证据；无证据条目会被拒绝。置信度分为 confirmed、suspected、insufficient、false-positive。没有 LLM 时规则降级，insufficient 不应被当成已确认漏洞。

攻击面默认不主动探测。真实资产发现工具尚未完成部署接线时，页面或 API 有结果只代表分析链工作，不代表已经对目标发过扫描。

### 5.3 AI 自动参谋

参谋消费攻击面条目、findings 与历史，输出五类建议：任务规划、风险判断、工具选择、动态调度、假设。每条建议必须有证据锚点；越界目标、未注册工具、无证据建议会被拒绝。工具风险以注册表为准，HIGH 以上显示待审批。参谋只建议，不直接执行。

### 5.4 AI 自动续跳

续跳默认关闭。确认任务、Scope、证据与审批流程无误后才手动开启。它根据任务结果、findings 与参谋建议生成后续任务，并用深度上限、配额、指纹去重防循环。生成任务全部进入 WAITING_APPROVAL，不会直接执行。达到深度上限会给出停止原因。

### 5.5 内网评估

内网页展示资产、拓扑、域识别、权限风险、攻击路径与凭据暴露。路径只标 theoretical 或 confirmed-config，不标“已验证”。凭据审计只记录位置、类型、账户引用与修复建议；不要把明文密码粘进输入，系统会拒绝明文标记。内网模块不自动横向移动、不建隧道、不收集凭据。

## 6. 工具页与真实执行

工具页列出 10 个内置定义：dns_lookup、http_probe、port_scan、tls_check、service_fingerprint、vuln_scan、credential_audit、lateral_validation、asset_import、report_generate。未安装显示 unavailable 是正常状态。

真实执行默认关闭。验收时先保持：

```dotenv
ARTEX_NEXT_TOOL_EXEC=off
```

当前已知缺口：`.env.example` 中的 `ARTEX_NEXT_TOOL_PORT_SCAN_PATH` 与 `ARTEX_NEXT_TOOL_VULN_SCAN_PATH` 尚未被接线代码消费，单填 Path 不会让内置工具自动变为可用。补接线前，不要为了让健康状态变绿而绕过门控。即使以后启用真实执行，也仍必须满足 Scope、证据、参数校验、HIGH+ 审批与 CRITICAL 默认关闭。

## 7. 日常操作

查看状态：

```bash
docker compose ps
bash deploy/selfcheck.sh
```

查看最近日志：

```bash
docker compose logs --tail=100
```

备份数据库：

```bash
docker compose exec postgres pg_dump -U artex artex > backup.sql
```

停止服务：

```bash
docker compose down
```

升级前先备份数据库与 `.env`，再拉新代码并执行：

```bash
docker compose up -d --build
docker compose ps
bash deploy/selfcheck.sh
```

NEXT 迁移启动时自动应用。需要临时跳过 NEXT 迁移时可设 `ARTEX_NEXT_MIGRATIONS=off`，但这会让 NEXT 查询与落库不可用，只能作故障隔离，不能当长期配置。数据库回滚应先备份，再由维护者执行 down/RollbackTo，不要手工删 `next_` 表。

## 8. 验收顺序

按 `docs/upgrade/acceptance-checklist.md` 从上往下跑：自检、Docker、`.env`、启动、页面、LLM、三大 AI、安全红线抽查、备份。每步保留结果；红项不要反复重试，先保存自检输出、脱敏截图与日志。

## 9. 当前限制

- 真实 PostgreSQL、Docker、LLM、工具二进制尚未在本机联调。
- 前端部分页面仍有 MockNote，数据绑定未全量验收。
- 流式输出与 Tool Calling 未实现。
- session、tunnel、横向执行与 wpsec egress 完整迁移未实现。
- 工具 Path 环境变量未接线。
- 三平台原生安装脚本未实机验收。

这些限制以 `docs/upgrade/FINAL-REPORT.md` 的状态表为准。
