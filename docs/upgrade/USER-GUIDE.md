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
- 六项开关（第九轮 M2：五项默认开启、`=off` 显式关；CRITICAL 仍默认关闭、`=on` 才开）：真实工具执行
  `ARTEX_NEXT_TOOL_EXEC`、session/隧道 `ARTEX_NEXT_SESSION`、
  资产探测 `ARTEX_NEXT_PROBE`、内网发现 `ARTEX_NEXT_DISCOVERY`、
  CRITICAL `ARTEX_NEXT_ENABLE_CRITICAL`、egress 出口代理
  `ARTEX_NEXT_EGRESS`。AI 控制中心有六项开关（admin 运行时切换，
  重启后以 `.env` 为准），自检脚本逐项明示当前开关。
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

自定义 Provider 插件（第五轮真协议注册）：把清单 JSON 放进 `ARTEX_NEXT_PROVIDER_PLUGINS_DIR`，声明独立 kind 与协议形态，重启后管理中心即可按该 kind 配置，无需改代码：

```json
{"kind":"myproto","protocol":{"base_kind":"openai","api_path":"/v1/chat","auth":{"type":"header","header":"X-Api-Key","prefix":""},"headers":{},"capabilities":["chat","audio","streaming"]}}
```

`auth.type` 可为 `bearer`/`header`/`none`（空=基协议默认）；`capabilities` 声明 chat/reasoning/tool-use/json/vision/audio/streaming/cache，声明外能力请求会被明确拒绝。音频输入：模型能力含 `audio` 时可带音频（openai `input_audio` 须 base64 Data/data: URI，http(s) URL 明确拒绝；gemini `inlineData`/`fileData` 支持 URL）；Anthropic 协议不支持音频输入，会明确报错而不是静默丢弃。请求需要的全部能力（json/tool-use/vision/audio/streaming）逐项全查，缺一拒绝选路。

配置后依次检查：

1. AI 控制中心健康徽标。
2. LLM 管理页的 Provider/Gateway/Model 信息。
3. 用自有靶场或授权目标跑一次攻击面，确认结果带证据且不是全部降级。
4. 查看用量/配额接口或页面，确认调用被记录。

注意：前端 LLM 管理中心与连接测试已接后端（httptest 验证），尚未完成真实供应商端到端验收；页面显示正常不等于供应商已经联通，最终以一次真实任务结果为准。

## 5. 三大 AI 用法

### 5.1 建任务与 Scope

先建任务并填写目标与 Scope。Scope 应尽量窄，只包含本次授权的域名、IP、网段或资产。不要为了省事填全网或过宽网段。系统拒绝空 Scope 和范围外目标是正常门控。

**Scope 域名通配语义（L1，明示）**：

| Scope 条目 | 含基域 `example.com` | 含子域 `api.example.com` | 含深子域 `a.b.example.com` |
|---|---|---|---|
| `example.com`（裸域） | ✅ | ✅ | ✅ |
| `*.example.com`（通配） | ❌ | ✅ | ✅ |
| `api.example.com`（精确主机） | ❌ | ✅（仅该主机） | ❌ |

- 排除名单同口径：排除 `*.example.com` 只排子域、不排基域；排除 `example.com` 排基域+全部子域。排除优先于允许。
- 精确主机条目不授通配扫描：Scope 只有 `api.example.com` 时，目标 `*.example.com` 被拒绝；通配目标须有裸域或通配条目整段覆盖且域内无排除项。
- egress 出口代理白/黑名单、资产发现与 Scope 判定同语义，不会出现「Scope 放行但 egress 误杀基域」或反之。
- 例：只授权子域服务写 `*.example.com`；基域与子域都授权写 `example.com`（不要写成 `*.example.com` 以为含基域）。

**未知命令配置文件与包安装（第十轮 H1/H2）**：未知工具带配置文件（如 `myscanner config.yml`）时，文件内目标逐个查 Scope+DNS，全在范围内放行，越界/含命令痕迹拒绝。包安装（pip/npm/cargo/apt 等）走默认公开 registry 或 Scope 内 registry 时不默认拦截；自定义越界 registry/直链包须真实出口管控（Contained：默认 compose 沙箱+透明网关实跑，或 `ARTEX_NEXT_LEGACY_CONTAINED=on` 显式声明外部管控）或绑定 HIGH 审批。

### 5.2 AI 自动攻击面

输入授权资产与已有证据后运行。系统会去重、校验范围、消耗配额、构建上下文并生成结构化条目。每条结论必须锚定资产或证据；无证据条目会被拒绝。置信度分为 confirmed、suspected、insufficient、false-positive。没有 LLM 时规则降级，insufficient 不应被当成已确认漏洞。

资产探测/发现默认开启（`ARTEX_NEXT_PROBE`/`ARTEX_NEXT_DISCOVERY=off` 显式关，Scope 校验+限速门控）；无授权目标时不发扫描，页面结果带证据锚定。

### 5.3 AI 自动参谋

参谋消费攻击面条目、findings 与历史，输出五类建议：任务规划、风险判断、工具选择、动态调度、假设。每条建议必须有证据锚点；越界目标、未注册工具、无证据建议会被拒绝。工具风险以注册表为准，HIGH 以上显示待审批。参谋只建议，不直接执行。

### 5.4 AI 自动续跳

三大 AI（攻击面/参谋/续跳）默认开启，可在 AI 控制中心或用 ARTEX_NEXT_FOLLOWUP=off 显式关闭续跳；六项开关五项（真实工具执行/session/探测/发现/egress）默认开启、CRITICAL 仍默认关闭，见第 2 节。建任务时 operator 须绑定既有 project_id（不可自授 Scope），无 project_id 仅 admin 可建项目；Scope 域名条目 `*.example.com` 只含真子域、`example.com` 含基域+全部子域（第九轮 L1）；`max_risk_level` 不接受 NONE（NONE 只用于 approval_from）；多标签域名目标 DNS 复查失败 fail-closed 拒绝，单标签内网主机被 Scope 显式授权时解析失败/私网解析放行。它根据任务结果、findings 与参谋建议生成后续任务，并用深度上限、配额、指纹去重防循环。生成任务全部进入 WAITING_APPROVAL，不会直接执行。达到深度上限会给出停止原因。

### 5.5 内网评估

内网页展示资产、拓扑、域识别、权限风险、攻击路径与凭据暴露。路径只标 theoretical 或 confirmed-config，不标“已验证”。凭据审计只记录位置、类型、账户引用与修复建议；不要把明文密码粘进输入，系统会拒绝明文标记。内网模块不自动横向移动、不建隧道、不收集凭据。

## 6. 工具页与真实执行

工具页列出 10 个内置定义：dns_lookup、http_probe、port_scan、tls_check、service_fingerprint、vuln_scan、credential_audit、lateral_validation、asset_import、report_generate。未安装显示 unavailable 是正常状态。

真实执行默认开启（第九轮 M2 起）（仍受 Scope/审批/CRITICAL 门控）。验收环境如需收紧可显式关闭：

```dotenv
ARTEX_NEXT_TOOL_EXEC=off
```

工具 Path：`.env.example` 已列全部 10 个 `ARTEX_NEXT_TOOL_<工具名>_PATH`，由 `next/tool_paths.go` 解析、主服务启动时消费（填路径后健康检查随之变化）；真实工具二进制仍须在部署环境验收。不要为了让健康状态变绿而绕过门控。即使启用真实执行，也仍必须满足 Scope、证据、参数校验、HIGH+ 审批与 CRITICAL 默认关闭。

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

- 【环境阻塞】真实 PostgreSQL、Docker、LLM、工具二进制尚未在本机联调。
- 前端 MockNote 已清除、八页绑真实 API（第十轮逐页核实），登录态全量验收未做（环境阻塞）。
- 流式输出、Tool Calling 已接 Agent 主链路（第十轮 H3 核实：AgentClient 真流式+SSE 端点、Strategy 工具循环全门控），Trace/日志轮转已接线；真实供应商联调环境阻塞。
- session、tunnel、横向受控验证、egress、cluster、discovery 已接线（五项默认开可关+审批+审计），实机验证环境阻塞；egress 的 TLS SNI/WAF 降噪/批准档案未迁移。
- 工具 Path 解析与主服务消费已接线，真实工具二进制验收环境阻塞。
- 三平台原生安装脚本未实机验收。
- Termux/android-arm64 构建前端时自动 fallback `--webpack`（web/scripts/build-static.mjs；也可 `NEXT_BUILD_WEBPACK=1` 强制），Turbopack 不支持该平台属预期行为。

这些限制以 `docs/upgrade/FINAL-REPORT.md` 的状态表为准。

## 10. 第四轮开关与审批（2026-12-24）

- AI 控制中心新增执行开关：受控会话/隧道/横向、CRITICAL 总开关、
  全局紧急停止（admin）。CRITICAL 默认关，工具/会话/横向/旧路径
  统一口径，开启后仍须专项审批。
- HIGH/CRITICAL 会话与横向执行走真审批记录：先提交审批（响应带
  `approval_id`），admin 批准后带 `approval_id` 重试，批准一次性
  消费。Worker 高风险工具经控制面校验批准记录，不自报放行。
- 密钥库写入口：`POST /api/next/secrets`（admin，只写不回显），
  引用形态 `keyring:名称`；删除 `DELETE /api/next/secrets/{name}`。
- 旧路径门：纯本地命令（含变量、纯本地脚本）放行；网络相关命令
  查授权范围。本地脚本执行前读内容查网络痕迹/目标，无真实出口
  管控且脚本含网络拒绝。Scope 内只读联网（GET/HEAD/下载，含
  curl -L/wget）不强制 HIGH 审批；写方法/raw socket 仍须绑定
  HIGH 审批或真实出口管控。间接目标清单可读时逐个查 Scope，
  绑定审批（哈希含文件内容）可放行。
- 第六轮：三大 AI 默认开启（CRITICAL 仍默认关）；admin 可经
  tools/register 注册解释器类工具（风险下限 HIGH，声明
  CRITICAL 受总开关+审批）；集群 claim/complete 限 Worker/admin，
  任务须带 scope、Worker 与本地 Scope 取交集、证据不自动补；
  审批消费绑定工具/目标/参数/任务/风险下限。

## 11. 第十二轮修复（2026-12-24）

- 旧路径门：未知二进制/未知命令带目标（字面或配置文件内）
  不免审批，须绑定 HIGH 审批或真实出口管控；rg/fd/bat/
  sort/zip 的 exec 类参数（--pre/-x/--pager/
  --compress-program/-TT 等）同口径。python -m 已知本地
  模块可用 `ARTEX_NEXT_PY_MODULE_ALLOWLIST` 扩展。
- egress SNI：IP 字面目标无 SNI 放行、ECH 外层名不比对、
  分片 ClientHello 完整解析；白名单授权域名解析到私网
  IP 放行（回环/排除名单仍拒）。
- LLM 管理中心：协议可选 Ollama/Azure OpenAI/自定义映射
  （custom 填 mapping JSON，至少 `text_path`）；Agent
  分配全 8 项。异构协议 tool_calls/图片/结构化输出/TopP
  未声明映射时明确报错，不静默丢弃。
- 测试账户协议：http-basic/http-bearer/http-form/
  ldap-bind/ldaps-bind/winrm/ssh/smb；自签证书或未知
  SSH 主机密钥须显式 `allow_self_signed`（进审批绑定，
  login_path 同样绑定）。
- 批准档案在参谋页导出/导入（整档校验，已消费/过期不
  复活）；上限可配 `ARTEX_NEXT_MAX_ADVICE`、
  `ARTEX_NEXT_MAX_FOLLOWUP_PER_RUN`、
  `ARTEX_NEXT_TOOL_MAX_OUTPUT`。

## 12. 第十三轮修复（2026-12-24）

- 旧路径门：危险环境变量赋值（LD_PRELOAD/PATH/BASH_ENV/
  NODE_OPTIONS/GIT_SSH_COMMAND/*PAGER 等，含 export/env
  形态与脚本内容）按未知代码执行，须绑定 HIGH 审批或
  Contained；git -c 危险键、ssh ProxyCommand/LocalCommand
  （含 -F 配置）、nmap --script 本地脚本文件同口径。
  未知命令带纯字母/数据配置参数不再免审批。
- egress 排除名单按实际端口判定（带端口条目只管该端口）。
- 测试账户：http-form 默认登录路径 /login；WinRM 裸主机
  默认 https:5986（显式 http:// 或 :5985 才走明文）。
- LLM：400/404/422 等永久错误不重试；azure 流式
  tool_calls 稀疏 index 完整组装；无消息带图片不丢图。
- 批准档案导入凭据深检（嵌套/全字段，引用形态放行）。
- 工具输出上限：`ARTEX_NEXT_TOOL_MAX_OUTPUT` 构造即生效
  （含 Worker）；捕获上限 `ARTEX_NEXT_EXEC_MAX_OUTPUT`
  可配，未设取 max(1MiB, TOOL_MAX_OUTPUT)。
