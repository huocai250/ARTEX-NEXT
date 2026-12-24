# ARTEX 参考仓库只读审计：内网扩展版与 ARTEX-Pro-wpsec

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


> 审计对象：
> - `repos/artex-Intranet-Extended-Edition`（下称「内网版」）
> - `repos/ARTEX-Pro-wpsec`（下称「wpsec」）
> - 对照基线：`repos/ARTEX-Pro`（下称「Pro」）、`repos/ARTEX`（下称「ARTEX」）
>
> 方法：仅文件阅读 / `grep` / `find` 式文本统计与文件哈希比对。未运行、构建、测试、安装任何仓库代码，未在仓库内执行 git 命令；因此本文不判断提交历史、分支祖先关系与实际可运行性，差异结论均以当前工作树快照为准。行数统计排除 `.git`、`node_modules`；文本行数含 Go/TS/TSX/MD/SQL/JSON/YAML/SH/CSS/HTML 等。

## 1. 规模、技术栈与 LICENSE

| 仓库 | 文件数 | 体积 | 文本行 | Go 文件（其中 `_test.go`） | Go 行 | TS/TSX 行 | `db/schema.sql` 表数 | server 路由字面量* |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 内网版 | 788 | 15.3 MiB | 210,286 | 415（202） | 108,817 | 54,567 | 49 | 259 |
| wpsec | 835 | 13.9 MiB | 212,735 | 412（193） | 121,820 | 63,857 | 56 | 276 |
| Pro（对照） | 846 | 13.7 MiB | 207,868 | 417（189） | 121,032 | 59,300 | 57 | 279 |
| ARTEX（对照） | 946 | 16.1 MiB | 281,699 | 559（276） | 159,056 | 91,529 | 63 | 356 |

\* 路由数为对 `server/**/*.go`（非测试）中 `METHOD /api/...` 等字符串字面量的去重计数，是量级指标，不是完整 OpenAPI 清单；个别动态拼接路由可能漏计。

### 1.1 内网版

- 自述定位（`README.md`、`README-FORK.md`）：ARTEX 二开分支，基于上游 v0.3.10、跟进至 v0.3.12 并选择性吸收修复；目标从「外网自动化探索」扩展为「外网突破 → 立足点 → 内网纵深」。前端 `web/package.json` 版本字段为 `2.2.0`，无根目录 `VERSION` 文件。
- Go module 仍为上游名 `github.com/Autumn-27/artex`，`go 1.26.3`。这意味着迁入 ARTEX-Next 时若改 module path，全仓内部 import 需机械替换；若保留原 module 名则与上游同名、易混淆。
- 后端：单体 Go 服务（`cmd/artex/` 入口，含独有 `doctor.go`），核心包 `agent/`（planner/worker、工具）、`server/`（HTTP API/SSE/编排装配）、`db/`（PostgreSQL，`jackc/pgx/v5`）、`intercept/`（审批拦截）、`guard/`、`traffic/`（MITM 流量，`lqqyt2423/go-mitmproxy`）、`llmpool/`、`llmrec/`、`mcphttp/`、`sidequestion/`、`evidence/`、`report/`、`selfupdate/`、`config/`。LLM/agent 底座为 `github.com/Autumn-27/norma v0.3.8`；另有 `golang-jwt/jwt/v5`、`miekg/dns`、`projectdiscovery/dnsx`、`modernc.org/sqlite`（流量归档等本地存储，见 `traffic/archive.go`、`db/db.go` 引用）。
- 前端：`web/` 为 Next.js 16.2.9 + React 19.2.7 + TypeScript 5.9 + Tailwind CSS 4 + shadcn/Radix/Base UI + zustand + zod，静态导出后内嵌进 Go 二进制（`server/webui_embed.go`）；图表用 `@antv/g6`、`@xyflow/react`、recharts。无 Playwright e2e 依赖（与 wpsec/Pro 不同）。
- 部署：`Dockerfile`（python:3.12-slim 运行时）+ `Dockerfile.source`（node:22 构建前端、golang:1.26 构建后端、python 运行时三段式，内网版独有）；`docker-compose.yml` 为 PostgreSQL 16 + 本地镜像；另有 `packaging/artex.service`（systemd）、`install.sh`/`start.sh`/`update.sh`/`reset-password.sh`。
- Skills：12 个，其中 9 个为独有 `chains-*`（ad/app/meta/pivot/priv/pwn/recon/rev/web，共 71 个文件，含 refs），其余 `api-recon`、`playwright-cli`、`scopesentry` 与基线同名但内容多已分叉。
- 含一个预编译二进制 `session/ldpreload_x86_64.so`（约 8.5 KiB，生成器在 `session/ldpreloadgen/main.go`）：迁移时应以源码重建并校验，不应盲信随仓二进制。

### 1.2 wpsec

- 自述定位（`README.md`、`NOTICE.md`）：即 ARTEX-Pro 本身——「基于原始 ARTEX 的独立修改版本」，`VERSION` 与 `web/package.json` 均为 `0.3.20`（对照 Pro 快照为 `0.3.21`）。换言之 wpsec 不是独立功能线，而是 Pro 的邻近版本/分支快照，价值主要在它与当前 Pro 快照之间未同步的那部分改动（见 §4）。
- Go module 为 `github.com/wpsec/ARTEX-local`（与 Pro 快照相同），`go 1.26.11`（Pro 为 1.26.12，内网版为 1.26.3）。
- 技术栈与 Pro 基本一致：Go 单体 + `norma v0.4.3`（内网版为 v0.3.8，跨小版本，API 兼容性需核）+ pgx v5.12 + go-mitmproxy + dnsx + sqlite；前端 Next.js 16.4.5 + React 19.2.7，带 `@playwright/test` e2e、`sharp`，`build:static` 带 `--webpack`。
- 独有/标志性子系统（与 Pro 共有、内网版缺失）：`notify/`（26 文件，多渠道通知）、`tools/report-eval/` + `tools/ffuf/`、`cmd/agent-eval-lab/`、ZAP 集成（`cmd/artex/zap*.go`、Dockerfile 内置 ZAP 与 wafw00f 运行时）、网络空间搜索/候选（`server/cyberspace_*.go`、`db/task_cyberspace_*.go`）、交付报告（`server/delivery_report*.go`）、`dev_docs/`（69 个开发文档）。
- Skills：12 个，与 Pro 同名单（api-recon、api-security-testing、application-security-testing、authorized-pentest-router、conducting-internal-network-penetration-test、find-security-vulnerabilities-in-code、interpret-cyberspace-observations、owasp-top-10-testing、playwright-cli、redteam-cyberspace-attack-surface、scopesentry、web-app-penetration-testing），其中 12 个文件与 Pro 内容不同；`skills/` 内附 Apache-2.0/MIT 第三方声明（Strix 衍生 skill 等）。
- 部署：`Dockerfile` 多阶段内置 ZAP/wafw00f；compose 镜像指向 `ghcr.io/wpsec/artex-pro`；有 `docker-compose.local.yml`、`CONTRIBUTING.md`、`SECURITY.md`、`CLAUDE.md`（`AGENTS.md` 为其符号链接）、`.github/` CI 与 issue 模板。

### 1.3 LICENSE

- 两仓根目录 `LICENSE` 均为 **GNU AGPL-3.0** 全文（文件大小相同，34,523 字节）。内网版 `README-FORK.md` 明示：上游自 v0.3.12 起 AGPL-3.0，本分支随之遵循，并提醒网络服务条款（以网络服务形式提供时须向使用者提供完整对应源码）。wpsec `NOTICE.md` 同样以 AGPL-3.0 为主许可证，并说明原作者为 Autumn-27、本仓为独立修改版、不代表原作者背书。
- 两仓 `web/LICENSE` 另有 MIT 文本（Copyright (c) 2024 Mohammed Arham Khan）；wpsec 的 `NOTICE.md` 明确该 MIT 文本未列覆盖文件清单，不扩张解释为覆盖整个 `web/` 或全仓——迁移前端代码时须保留该声明并逐文件核对来源。
- wpsec 另有 `THIRD_PARTY_NOTICES.md` 与 `skills/LICENSE-*.txt`、`skills/THIRD-PARTY-NOTICES.txt`（含 Apache-2.0 的 Strix 衍生内容）；内网版无根目录第三方声明文件，但其 `packaging/tools-manifest.json` 列 17 项外部工具（chisel/suo5/penelope/impacket 等）的钉版与 sha256，`agent/chainskel/`、`recon/`、`session/`、`tunnel/`、`stage/` 注释多处标注语义参考 PivotHub（Go 重写、非照抄）与 chains 骨架——迁入时须保留这些来源标注，并逐项核对外部工具与参考项目的许可。
- 结论：ARTEX-Next 若复用任一仓代码，整体须按 AGPL-3.0 处理（保留版权/许可声明、网络服务提供源码），不能改标为更宽松许可；第三方组件按各自声明保留。

## 2. 与 ARTEX-Pro / ARTEX 的差异总览（文件哈希比对）

| 比对 | 仅前者有 | 仅后者有 | 同名文件 | 其中内容相同 | 内容不同 | 同名文件行级增删（前者相对后者） |
|---|---:|---:|---:|---:|---:|---:|
| 内网版 vs Pro | 254 | 312 | 534 | 275 | 259 | +11,039 / −13,645 |
| 内网版 vs ARTEX | 237 | 395 | 551 | 289 | 262 | — |
| wpsec vs Pro | 24 | 35 | 811 | 651 | 160 | +8,188 / −3,200 |
| wpsec vs ARTEX | 235 | 346 | 600 | 264 | 336 | — |
| 内网版 vs wpsec | 240 | 287 | 548 | 297 | 251 | — |

解读：

- **内网版是深度分叉**：与 Pro 只有约一半同名文件内容相同，254 个独有文件（其中 skills 71、agent 39、server 35、db 24、session 14、tunnel 12、guard 11、web 16、根目录设计文档 10），同时缺失 Pro 的整块子系统（见 §2.1）。它基于较旧上游（v0.3.10–0.3.12）长出内网纵深线，未吸收 Pro 后续的通知/网络空间/交付报告/ZAP/自动攻击面等线。合并不是 cherry-pick 级别，而是「以谁为基线、把另一条线整块移植」的工程。
- **wpsec 与 Pro 高度同源**：811 个同名文件、651 个逐字节相同；独有文件仅 24 个，缺失 35 个（多为 Pro 0.3.21 新增，见 §4）。但 160 个同名文件内容不同、行级净增约 5k 行，说明 wpsec 快照并非 Pro 的严格祖先——它带有一批 Pro 快照里没有的改动（任务级 egress 代理、service profile 工具、拦截 UI 等，见 §4），与 Pro 是「同线分叉、互有未同步改动」的关系。合并时需逐文件三方比对，不能整仓覆盖。
- **与 ARTEX（上游新快照）比**，两仓都缺 ARTEX 后续新增的整块能力：`internal/`（35 文件）、`cmd/artex-gateway/`（网关/TUN/iptables）、`llmhttp/`、finding cases、schedules、api_tokens、intelligence、sandbox/confined-fs 工具、Jev 拦截等（ARTEX 独有 395/346 个文件）。若 ARTEX-Next 以 ARTEX 为基线，两仓的增量都要跨这层差距移植；若以 Pro/wpsec 为基线，则放弃 ARTEX 新线。基线选择是先决决策，本文只陈列事实。

### 2.1 内网版缺失的 Pro/wpsec 子系统（移植内网版时需注意的「没有」）

- `notify/` 全包及 `db/notification*.go`、`server/notify_api.go`、`server/notifier.go`（钉钉/飞书/企微/Telegram/邮件/Webhook 通知）。
- 网络空间搜索全线：`server/cyberspace_*.go`（约 20 文件）、`db/task_cyberspace_*.go`、候选/证据/复核、红队授权 scope 表。
- 交付报告线：`server/delivery_report*.go`、`agent/delivery_report_template.go`、`db/finding_delivery_reports.go`、`tools/report-eval/`。
- ZAP/wafw00f 集成：`cmd/artex/zap*.go`、`agent/tools_wafw00f.go`、Dockerfile 内置运行时；Pro 另有 `Dockerfile.kali`、`Dockerfile.lite`、bundled tools、`get.sh/get.ps1/get.cmd`（wpsec 亦缺这几项）。
- 资产拦截规则线：`db/asset_intercept*.go`、`db/task_intercept.go` 及对应 API（但内网版有另一套拦截 UI 与 auto-allow，见 §3.7）。
- 任务运行窗口 `db/task_run_window*.go`/`server/task_run_window.go`、自动攻击面/自动参谋（Pro 独有 `agent/asset_discovery.go`、`agent/autoassist.go`、`server/asset_candidates.go`、`server/coverage_gate.go`、`traffic/waf.go`；wpsec 亦缺）、`dev_docs/` 开发文档体系、CI/issue 模板（内网版 `.github/` 仅 release workflow）。

## 3. 内网版独有模块（职责与关键文件）

设计总纲见根目录 `INTRANET-PIVOT-DESIGN.md`（21.9 KB）、`HONEYPOT-DETECTION-DESIGN.md`（20.6 KB）、`CHAINS-INTEGRATION-DESIGN.md`、`FUTURE.md`、`ROADMAP.md`，实战复盘 `AB-REPORT-RED-SUN-3.md`、`POSTMORTEM-RED-SUN-3.md`（红日靶场 3 全流程，含诚实声明：域管口令为人工投喂一次）。

### 3.1 `honeydetect/` — 蜜罐静态签名识别（3 文件，约 400 行）

- 职责：对 service 资产已知静态特征（banner/HTTP 标题/正文/TLS 证书 subject/issuer/端口）做子串签名匹配，产出 0–1 蜜罐置信度与命中证据。签名库 `signatures.json`（82 行）以 `go:embed` 内嵌，运行时可被 `dataDir/signatures/honeypot.json` 按 mtime 热更新覆盖；每条签名强制带 `source` 出处，空条件签名永不命中（防误报优先）。
- 关键文件：`honeydetect/honeydetect.go`（193 行，`ServiceView`/`MatchRule`/`Signature` 与评估器）、`signatures.json`、`honeydetect_test.go`。
- 挂点：`agent/honeypot.go`（资产落库后评估、回写 `assets.honeypot_score/evidence`、写 fact 锚定探索图、planner 固定处置纪律）、`db/honeypot.go`。L2 行为探针、L3 登录后检查仅在设计文档中，未实现。

### 3.2 `recon/` — 立足点被动侦察解析（3 文件，约 1,000 行）

- 职责：纯函数解析层，不碰 DB/网络。解析 `ip addr/ifconfig/ipconfig`、`ip route/route`、`arp/ip neigh`、hosts、`netstat/ss` 输出（Linux 为主、Windows 各一变体），产出网卡/路由/邻居/监听/已建立连接结构，并按「被动六表」推断高价值网段（非默认静态路由、established 对端、多网卡跳板）。
- 关键文件：`recon/recon.go`（594 行）、`recon/service.go`（端口→服务名表）、`recon_test.go`（382 行，真实命令输出样例单测）。
- 挂点：`server/session_recon.go`（经会话执行只读命令包、解析落资产图）。

### 3.3 `session/` — 立足点会话子系统（14 文件，约 4,300 行 + 模板 + .so）

- 职责：统一 `Session` 抽象（`Test/Exec/ReadFile/WriteFile/Close`，并发安全、断线诚实报错），agent 只见会话工具，目标侧命令唯一出口为该接口。实现以 HTTP webshell 为主：PHP/JSP 加密一句话会话的注册、心跳、执行、分块文件读写；哨兵 marker 同步、复杂命令 base64 落盘执行、临时文件随机前缀用后清理。
- 关键文件：`session/session.go`（155 行，接口与错误语义）、`session/http_shell.go`（924 行）、`session/http_shell_enc.go`（404 行，加密通道）、`session/shellgen.go`（187 行，shell 生成）、`session/bypass.go`（134 行，disable_functions 等绕过）、`session/shelltpl/php_enc.php.tpl`、`jsp_enc.jsp.tpl`（目标侧模板）、`session/ldpreloadgen/main.go` + 预编译 `ldpreload_x86_64.so`。
- 挂点：`server/session.go`（会话台账 API：list/probe/exec/read/write/handoff/delete）、`server/reverse.go`（penelope 反弹 shell 受管子进程）、`db/sessions.go`（台账落库，secret 加密存储）、前端 `web/src/app/(main)/intranet/` 会话台账/工作台。ssh/reverse 驱动在接口层预留、未完整实现（reverse 走 server 侧 penelope）。

### 3.4 `stage/` — 受管文件投递暂存（2 文件，约 700 行）

- 职责：worker 生成的工具/payload 交平台暂存，以 24 字节随机 token 路径 `/s/<token>/<name>` 提供无 JWT 下载（目标机无凭据），硬 TTL（默认 15 分钟、上限 2 小时）、可选一次性下载即焚、每 token/IP 限速防枚举、错误响应逐字节一致、全程记账。边界：只向外投递工具，战利品/凭据回流走会话/evidence。
- 关键文件：`stage/stage.go`（425 行）、`stage_test.go`；挂点 `server/stage.go`（`POST/GET/DELETE /api/stage`、`GET /s/{token}/{name}`）。

### 3.5 `tunnel/` — 多层代理隧道（12 文件，约 2,600 行）

- 职责：probe/plan/deploy/health 四件套。suo5（目标无出网，经 webshell 同目录 payload）/ chisel（能出网回连）自动选型；部署参数完整持久化进 `tunnels.deploy_params` JSONB 以便断链重拉；只有经 socks5/portfwd 真实拨测通过才标 alive；销毁时经会话核查远端进程；隧道状态变化热切换任务级 MITM 上游（`server/taskproxy.go`），后续 worker 流量自动走隧道并留痕。
- 关键文件：`tunnel/tunnel.go`（64 行，端口池与原则）、`tunnel/plan.go`（222 行，计划即持久化单元，auth 随机生成、只存 deploy_params 与 0600 authfile、不进命令行）、`tunnel/deploy.go`（522 行）、`tunnel/probe.go`（305 行）、`tunnel/health.go`（300 行）、`tunnel/suo5.go`（355 行）、`tunnel/socks5.go`（175 行）。
- 挂点：`server/tunnel.go`（`GET /api/tunnels`、`POST /api/tunnels/{id}/teardown` 及 agent 工具 `tunnel_deploy/probe/list/teardown`）、`db/tunnels.go`、前端 tunnels 台账。依赖外部二进制 chisel/suo5 与回连地址配置（`ARTEX_CALLBACK_ADDR`、`ARTEX_CHISEL_PATH`、`ARTEX_SUO5_PATH`、`ARTEX_TUNNEL_PORT_RANGE` 等环境变量）。

### 3.6 其他内网版独有块

- **阶段编排**：`db/pending_scope.go` + `server/pendingscope.go`（scope 外新网段按 /24 聚合待批、人工批准扩 scope）、`server/handoff.go`（`POST /api/sessions/{id}/handoff` 外网→内网子任务移交）、内网 worker 提示词变体（活隧道/存活会话时自动切换，纪律为代码固定尾）。
- **凭据库**：`db/credentials.go`（230 行，凭据一等实体、AES-GCM 加密、来源血缘）、`db/credential_score.go`、`server/credentials.go`（`GET /api/credentials`）、前端 creds 台账。注意 ARTEX 上游另有同名 `db/credentials.go`/`agent/credentials.go`，与此实现不同源，合并时勿混。
- **guard 扩展**（Pro 的 `guard/` 仅 2 文件，内网版 13 文件）：`guard/scope.go`+`guard/roe.go`（RoE 授权范围三态 off/warn/strict，strict 复用 ask 审批）、`guard/egress.go`（出口敏感指纹拦截，只存哈希前缀）、`guard/tarpit.go`（抓取迷宫熔断）、`guard/extract.go`；`intercept/autoallow.go`（一键放行 2/4/8 小时时限，deny 不豁免）。
- **伪装门控**：`server/gate.go`（375 行，未过门控请求一律返回固定假 nginx 欢迎页，随机入口路径 + HMAC cookie + 每 IP 限速；`ARTEX_GATE*` 环境变量）。隐匿层而非认证层，JWT 仍在。
- **agent 增量**：`agent/chainskel/`（九类反问思维链骨架按 `chain_tags` 注入、VerifierChecklist 反证判据、PivotHints 转向提示）、`agent/verifier.go` + `db/finding_checks.go` + `server/finding_checks.go`（漏洞反证验证闭环）、`agent/stuck.go`（同质响应停滞检测）、`agent/antitrap.go`/`agent/untrusted.go`（反 AI 蜜罐红线、不可信数据规则）、`agent/uapool.go`（按任务稳定 UA）、`agent/calltimeout.go`（LLM 调用硬墙钟）、`agent/finding_anchor.go`、`agent/tools_dispatch.go`；`db/finding_merge.go`、`db/intent_dispatch.go`、`server/intent_watchdog.go`、`server/portaudit.go`（端口审计/收割裸起隧道进程）。
- **运维/部署**：`cmd/artex/doctor.go`（7 项只读部署预检）、`tools/manifest.go` + `packaging/tools-manifest.json`（17 项外部工具钉版/sha256 自检，只警告不阻断）、`packaging/artex.service`、`selfupdate/minisign.go`（release 签名校验，内嵌公钥）、`Dockerfile.source`、`scripts/chains_etl.py`。
- **前端独有页**：`web/src/app/(main)/intranet/`（拓扑力导向图 + 会话/隧道/凭据三台账，7 文件）、拦截审批页与任务详情 intercept tab（与 wpsec 同名文件，内容需比对）、`web/src/lib/auth-refresh.ts`、`safe-href.ts`（含 .mjs 测试）。
- **认证差异**：路由含 `POST /api/auth/refresh`、`POST /api/auth/logout`、`POST /api/sse-ticket`、`GET /api/audit`（wpsec 亦有 audit），与 Pro 的认证/SSE 形态不同，`server/auth.go` 与 Pro 相差约 550 行 churn——合并时认证层需整块决策，不能拼。

## 4. wpsec 独有 / 差异（相对 Pro 快照）

wpsec 独有文件仅 24 个，但含两个实质功能块：

- **任务级 egress 代理**：`agent/task_egress_proxy.go`（1,060 行）+ `agent/task_egress_tls.go`（192 行，TLS ClientHello/SNI 解析）+ 测试。任务级出站 HTTP/CONNECT 代理，含拒绝记录、WAF 噪声节流等逻辑；Pro 快照无此文件（Pro 另有 `traffic/waf.go` 与 `ARTEX_WAF_EGRESS_POOL`，形态不同），内网版有功能相近但实现不同的 `server/taskproxy.go`（任务 MITM 上游热切换）。三套 egress 方案并存，ARTEX-Next 须三选一或明确分工。
- **service profile 工具**：`agent/tools_service_profile.go`（295 行）+ 测试，已批准服务档案的受限请求工具（请求/响应体上限、超时约束）。
- **拦截 UI**：`web/src/app/(main)/system/intercept/`（page 985 行 + approvals/assets 子页）、任务详情 `intercept-tab.tsx`、`web/src/components/approval-*.tsx`、`asset-intercept-rules-editor.tsx`（共 7 文件）。内网版亦有其中数个同名文件，Pro 快照则无——说明该 UI 在 Pro 线被移除或未合入，wpsec/内网版保留。
- **测试增量**：`agent/capture_approval_test.go`、`agent/review_context_test.go`、`db/intercept_{detail,execution,filter,seed}_test.go`、`db/asset_intercept_match_test.go`、`server/intercept_{detail,filter,live,review}_test.go`、`server/engine_waf_test.go`（内网版亦有同名拦截测试）。这些测试对应拦截细节/执行/过滤/评审行为，Pro 快照缺失，迁入可补覆盖。
- **同名文件差异（160 个）**：集中在 `server/`（40）、`agent/`（27）、`db/`（27）、`web/`（24）、`skills/`（12）。行级 churn 最大者（除 package-lock）：`cyberspace-candidates.tsx`、`overview-tab.tsx`、`skills/api-recon/SKILL.md`、`server/cyberspace_candidate_view.go`、`db/db.go`、`server/server.go`、`db/task_cyberspace_candidates.go`、`server/engine.go`、`agent/tools_insert.go`、`agent/tools_wafw00f.go`。即 wpsec 在网络空间候选视图、任务概览、工具注入、WAF 工具上与 Pro 互有未同步改动，不能简单判定谁新谁旧（版本号 wpsec 0.3.20 < Pro 0.3.21，但功能块互有缺失）。
- **wpsec 缺失的 Pro 0.3.21 增量（35 文件）**：自动攻击面/自动参谋（`agent/asset_discovery.go`、`agent/autoassist.go`、`agent/browser_xss.go`、`agent/finding_followup.go`、`agent/waf_payload_variants.go`、`server/asset_candidates.go`、`server/coverage_gate.go`、`traffic/waf.go`、`evidence/automatch.go`、`db/auto_extract.go`、`db/asset_candidates` 表及 4 条 asset-candidates API）、Kali/lite 镜像与 bundled tools、Windows ZAP 进程文件、安装脚本 `get.*`、相关 dev_docs。
- **API 差异极小**：wpsec 相对 Pro 仅多 `GET /api/audit`，少 4 条 asset-candidates 相关路由；其余路由字面量一致。DB 仅少 `asset_candidates` 一表（见 §6）。

## 5. 可复用点与迁移难度

难度分级：低 = 近乎独立包/纯函数，改 import 即可；中 = 需接装配点/DB/API/UI；高 = 与基线核心（engine/orchestration/auth/traffic）深度交织或与另一仓同功能冲突需取舍。

### 5.1 内网版

| 复用块 | 价值 | 难度 | 说明 |
|---|---|---|---|
| `honeydetect/` + 签名库 | 蜜罐识别数据线起点 | 低 | 独立包、go:embed、热更新；接资产落库一处挂点 + 两列 DB 字段 |
| `recon/` | 被动侦察解析 | 低 | 纯函数 + 样例单测；语义参考 PivotHub，保留标注 |
| `stage/` | 受管投递暂存 | 低–中 | 独立包；需挂路由 `/s/`、记账 activity、与 gate/auth 中间件顺序协调 |
| `agent/chainskel/` + chains skills（71 文件） | 场景化思维链/知识 | 低–中 | 内容资产为主；注入逻辑接 worker 上下文，skills 目录直接搬（核许可/来源） |
| `guard/` 扩展（roe/scope/egress/tarpit）+ `intercept/autoallow.go` | 授权范围强制、出口审查、一键放行 | 中 | 接 PreToolUse 链与 settings；与 Pro 的资产拦截规则线需统一审批语义 |
| `server/gate.go` 伪装门控 | 反测绘 | 中 | 包 Handler 最外层；与 ARTEX 的 gateway/认证形态冲突时需取舍 |
| `cmd/artex/doctor.go`、`tools/manifest.go`、systemd unit、minisign 校验 | 部署运维 | 低–中 | doctor 依赖 config/db/tools 接口；minisign 需自有发布密钥体系（公钥随仓、只记路径见 §7） |
| `agent/stuck.go`、`antitrap.go`、`untrusted.go`、`uapool.go`、`calltimeout.go` | 稳定性/反陷阱 | 低–中 | 多为固定尾提示词或纯函数；calltimeout 接 llmpool/provider |
| finding 反证验证（`agent/verifier.go`+`db/server finding_checks`） | 误报控制 | 中 | 新表 `finding_checks` + API + 会话型 agent 装配 |
| `session/` + `server/session.go`/`reverse.go`/`session_recon.go` | 立足点会话 | 高 | 依赖 sessions 表、凭据加密、agent 工具注入、前端台账、penelope 外部进程；含 .so 需重建；高风险能力须配审批/scope 校验 |
| `tunnel/` + `server/tunnel.go`/`taskproxy.go` | 多层隧道 | 高 | 依赖 session、stage、外部 chisel/suo5 二进制、端口池、MITM 上游热切换（与 traffic 深度耦合）、回连配置；与 wpsec egress 代理、ARTEX gateway 三方冲突需先定架构 |
| 阶段编排（pending_scope/handoff/内网提示词） | 外网→内网移交 | 中–高 | 依赖 task_scope、guard、任务模板、前端审批 UI |
| 凭据库（`db/credentials.go` 等） | 凭据一等实体 | 中 | 加密派生自 jwt.key 的方式与 ARTEX 同名实现不同，需统一密钥管理 |
| 内网前端页（拓扑/三台账） | 可视化 | 中 | 依赖对应 API 与 types/api.ts 分叉版本，须随 API 一起迁 |
| 认证 refresh/SSE ticket | 会话续期 | 高 | 与 Pro/ARTEX auth 形态不同，整块决策、不可拼凑 |

总体：内网版适合「整块子系统移植」而非逐文件合并；其自述交汇面集中在 `server/assembly.go`、`server/engine.go`、`agent/worker.go` 工具注入，但与 Pro 快照同名文件已有 259 个分叉（含 orchestration/server/manager/auth/traffic 等核心文件大幅 churn），实际冲突面大于自述。建议顺序（与 README-FORK 建议一致）：honeydetect/recon/stage/guard → session → tunnel → 拓扑/编排，每步带测试与 DB 幂等迁移。

### 5.2 wpsec

| 复用块 | 价值 | 难度 | 说明 |
|---|---|---|---|
| `agent/task_egress_proxy.go` + TLS 解析 | 任务级出站控制 | 中–高 | 与内网版 taskproxy、Pro traffic/waf、ARTEX gateway 功能重叠，先定 egress 架构再迁 |
| `agent/tools_service_profile.go` | 受限服务请求工具 | 低–中 | 接 agent 工具注册与审批 |
| 拦截 UI（7 文件）+ 拦截测试增量 | 审批/资产拦截可视化与覆盖 | 中 | 依赖 asset/task intercept API（Pro/wpsec 有、内网版无此形态）；与内网版同名文件需三方比对 |
| 网络空间/概览等同名文件差异（160 文件） | 可能含未同步修复 | 中 | 逐文件三方比对（wpsec vs Pro vs 基线），不可整仓覆盖；package-lock/README 等噪音先排除 |
| `GET /api/audit` | 审计端点 | 低 | 内网版亦有，核实现是否同源 |

总体：若 ARTEX-Next 以 Pro 为基线，wpsec 的增量是「小而集中」的补丁集（24 独有文件 + 160 差异文件逐个裁决）；若以 ARTEX 为基线，则 wpsec 与 Pro 等价地代表「Pro 线」整体（notify/网络空间/交付报告/ZAP 等），移植量为整线级别。

## 6. 数据库与 API 差异

### 6.1 数据库（`db/schema.sql`，均为 `CREATE TABLE IF NOT EXISTS` + `ADD COLUMN IF NOT EXISTS` 幂等追加、重启即迁移）

- 内网版 49 表（1,356 行）、wpsec 56 表（1,554 行）、Pro 57 表、ARTEX 63 表。共同核心约 44 表（companies/assets/explorations/tasks/agents/mcp/conversations/intercept/findings/traffic/side_questions 等）。
- **内网版独有表**：`pending_scope`、`finding_checks`、`sessions`、`credentials`、`tunnels`；独有列：`assets.honeypot_score`、`assets.honeypot_evidence`。`sessions`/`credentials` 的 secret 为加密存储（派生自 jwt.key、域分离，见 `db/sessions.go`、`db/credentials.go` 注释）；`tunnels.deploy_params` 为 JSONB 完整部署计划（含隧道 auth，见 §7）。
- **wpsec/Pro 独有表（内网版缺）**：`task_run_window_audit`、`task_cyberspace_evidence/candidates/discovery_runs/reviews`、`task_redteam_authorization_scopes`、`finding_delivery_reports`、`asset_intercept_rules`、`task_intercept_rules`、`notification_channels/events/deliveries`（Pro 另有 `asset_candidates`）。独有列含 `tasks.cyberspace_provider_ids/run_window*`、`task_templates.category_id/intercept_rules`、`task_cyberspace_candidates` 的十余个证据/复核列等。
- **ARTEX 独有表（两仓均缺）**：`task_schedules/task_schedule_tasks/task_schedule_history`、`finding_cases` 系列 7 表、`task_intelligence`、`api_tokens/api_token_tasks`、`mcp_audit_log` 等。
- 迁移含义：三条线的 schema 是「同核 + 各自追加」，幂等追加方式使并集迁移可行（新表/新列不破坏旧库），但同名表列定义与 CHECK 约束需逐表核对（如 credentials 类型 CHECK、intercept 规则 JSONB 形态 `db/intercept_jsonb.go` 仅 wpsec/Pro 有）；`db/db.go` 在三仓间 churn 很大（内网版相对 Pro +519/−83 行），连接/迁移/种子逻辑不可直接覆盖。SQLite（modernc）仅作流量归档等本地存储，主库均为 PostgreSQL（`ARTEX_PG_DSN` > `config.json` database 字段，`config.example.json` 两仓相同）。

### 6.2 API（路由字面量比对，见 §1 注）

- 内网版独有（相对 Pro，约 30 条）：会话全套 `GET/POST/DELETE /api/sessions...`（exec/read/write/list/probe/handoff）、`GET /api/tunnels`、`POST /api/tunnels/{id}/teardown`、`GET /api/intranet/topology`、`GET /api/credentials`、pending-scope 三条、`GET/PUT /api/guard/auto-allow`、finding checks 两条、stage 三条 + `GET /s/{token}/{name}`、auth refresh/logout、`POST /api/sse-ticket`、`GET /api/audit`。
- wpsec/Pro 独有（相对内网版，约 46–50 条）：notify 全套、cyberspace 全套（providers/candidates/evidence/discovery/review/preview/observation）、asset/task intercept-rules 全套、delivery-report/burp-package、report-eval、run-window、traffic 清空、intercept judge usage 等；Pro 另多 asset-candidates 4 条。
- wpsec 相对 Pro：仅多 `GET /api/audit`、少 asset-candidates 4 条，其余一致。
- 配置/环境变量：内网版独有 `ARTEX_CALLBACK_ADDR`、`ARTEX_CHISEL_PATH`、`ARTEX_SUO5_*`、`ARTEX_PENELOPE_*`、`ARTEX_TUNNEL_PORT_RANGE`、`ARTEX_TASK_PROXY*`、`ARTEX_GATE*`、`ARTEX_LLM_CALL_TIMEOUT`、`ARTEX_TOOLS_MANIFEST`、`ARTEX_UPDATE_SKIP_SIGN`、`ARTEX_PROXY_AUTH` 等；wpsec/Pro 独有 `ARTEX_ZAP_ENABLED`、`ARTEX_BUNDLED_MCP_DEFAULTS`、`ARTEX_NOTIFY_ALLOW_LOCAL`、`ARTEX_REPORT_EVAL_ENABLED`、`ARTEX_MCP_SECRET_*`（Pro 另有 browser/chrome/coverage-gate/WAF egress 相关）。`config.example.json` 两仓逐字节相同（仅 database + skill_dir）；`.env.example` 内网版含内网回连/隧道项，wpsec 含 ZAP/MCP 项。

## 7. 硬编码密钥扫描（只记路径，不抄值）

扫描方式：正则匹配 `api_key/secret/password/token/private_key` 赋值、`sk-` 前缀、GitHub token 前缀、AWS AKIA、PEM 私钥头、带密码的 postgres DSN、硬编码 Bearer 等模式，逐文件记录命中路径；未输出、未抄录任何命中值。结论先行：**两仓均未发现疑似真实生产密钥硬编码**；命中绝大多数为测试夹具、示例占位、mock 数据与文档示例。仍须注意的路径如下。

### 7.1 需人工复核的非测试路径

- 内网版：`selfupdate/minisign.go`（内嵌 minisign **公钥**，非私钥；私钥自述存于 CI Secrets，迁移时须换自有发布密钥对并同步 CI）；`tunnel/plan.go`、`db/credentials.go`（命中为运行时随机生成/加密存储的字段名，非硬编码值；但 `tunnels.deploy_params` 与 `sessions`/`credentials` 表内含运行时生成的真实凭据，DB 备份即敏感数据）；`server/egress.go`（命中为 DSN 形态的指纹注册逻辑）；`web/src/lib/mock/data.ts`、`web/src/lib/mock/handler.ts`（mock 数据，发布构建应确认未打包进生产或不含真实值）；`skills/chains-app/refs/app-local-secrets.md`、`skills/chains-recon/refs/recon-leak-hunting.md`（命中为 PEM 私钥头的**教学文本**）；`skills/playwright-cli/references/request-mocking.md`（文档示例）。
- wpsec：`web/src/lib/mock/data.ts`、`web/src/lib/mock/handler.ts`、`web/src/lib/delivery-report.test.ts`（mock/测试）；`README.md`（文档示例 DSN/赋值）；`skills/playwright-cli/references/request-mocking.md`（同上）。
- 两仓共同：`.env.example`、`config.example.json`、`docker-compose.yml`（占位/变量引用形态，部署时须改默认口令——具体值不在此记录）；`reset-password.sh`（含 DSN 拼装逻辑，属运维脚本，须限权）；内网版另有 `.github/workflows/release.yml`（CI 内测试 DSN 形态）。

### 7.2 测试夹具命中（两仓共有为主，迁移时保留测试即可，勿当真实密钥轮换）

- 内网版：`agent/provider_capture_e2e_test.go`、`config/config_test.go`、`db/config_test.go`、`db/credstore_test.go`、`db/task_context_lock_test.go`、`db/task_list_performance_test.go`、`db/tasks_test.go`、`guard/egress_test.go`、`server/auth_test.go`、`server/egress_test.go`、`server/intranet_test.go`、`server/side_questions_test.go`、`server/task_admission_test.go`、`server/task_llm_test.go`。
- wpsec：`agent/provider_capture_e2e_test.go`、`cmd/artex/zap_test.go`、`config/config_test.go`、`db/config_test.go`、`db/task_context_lock_test.go`、`db/task_list_performance_test.go`、`db/tasks_test.go`、`notify/channels_test.go`、`notify/mask_test.go`、`notify/redact_test.go`、`notify/sign_test.go`、`notify/ssrf_test.go`、`server/cyberspace_discovery_test.go`、`server/cyberspace_preview_test.go`、`server/cyberspace_search_test.go`、`server/cyberspace_selection_test.go`、`server/mcp_secrets_test.go`、`server/report_eval_test.go`、`server/side_questions_test.go`、`server/task_admission_test.go`、`server/task_llm_test.go`。
- 未命中：`sk-` 真实形态（仅内网版 `guard/egress_test.go` 测试夹具）、GitHub token、AWS AKIA、PEM 私钥实体（仅上述教学文本提及私钥头字样）。

### 7.3 运行时敏感面（非硬编码，但迁移/部署须管）

- 平台 JWT 密钥文件（jwt.key，`server/auth.go`/`db/credentials.go` 注释提及）同时派生 sessions/credentials 加密——密钥文件与 DB 必须同等级保护，轮换需考虑存量密文。
- gate 入口路径/token（`ARTEX_GATE*`）、callback 地址、隧道 auth（deploy_params + authfile）、MCP secret（`ARTEX_MCP_SECRET_*`，wpsec/Pro）、LLM API key（环境变量或 UI 设置落库）均为运行时配置，仓库内只有变量名与示例占位。

## 8. 结论与建议顺序

1. **先定基线**：内网版（旧上游 + 内网纵深）与 Pro/wpsec 线（通知/网络空间/交付/ZAP）及 ARTEX 新线（gateway/cases/schedules）三者互有整块缺失，ARTEX-Next 必须先选基线，再把另两条线当「子系统移植」排期；不存在低冲突全量合并路径。
2. **wpsec 的定位**：不是独立功能线，而是 Pro 的分叉快照；其增量价值集中在任务级 egress 代理、service profile 工具、拦截 UI 与拦截测试，以及 160 个同名文件的未同步改动。逐文件三方裁决，勿整仓覆盖 Pro。
3. **内网版的定位**：内网纵深整线（session/tunnel/stage/recon/honeydetect/guard 扩展/chains/编排/凭据/拓扑）是两仓中唯一的大块独有能力，且自带设计文档与靶场复盘；移植按「低耦合包 → session → tunnel → 编排/UI」分期，每期带 DB 幂等迁移与原有测试（内网版 202 个 Go 测试文件，覆盖面为三仓最厚）。
4. **三方冲突先决策**：egress/隧道（内网 taskproxy vs wpsec task_egress vs ARTEX gateway）、认证（内网 refresh/SSE ticket vs Pro/ARTEX 形态）、凭据库（内网版 vs ARTEX 同名不同源）、拦截语义（内网 auto-allow/RoE vs Pro 资产拦截规则）。这四处不定，后续移植会反复返工。
5. **许可与来源**：整体 AGPL-3.0，保留 `web/LICENSE` MIT 声明、wpsec 第三方声明、内网版 PivotHub/chains/外部工具来源标注；预编译 `.so` 以源码重建；minisign 换自有密钥；部署默认口令与运行时敏感面按 §7.3 管。
