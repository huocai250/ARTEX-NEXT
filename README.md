<div align="center">

# ARTEX-NEXT

**AI 驱动的授权安全测试与内网安全评估平台**

多供应商 · 多网关 · 多模型 · 跨平台

<p>
  <img src="https://img.shields.io/badge/Release-v1.1.0-brightgreen?style=flat-square" alt="Release" />
  <img src="https://github.com/huocai250/ARTEX-NEXT/actions/workflows/ci.yml/badge.svg" alt="CI" />
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go" />
  <img src="https://img.shields.io/badge/Next.js-16-000000?style=flat-square&logo=next.js&logoColor=white" alt="Next.js" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL" />
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square" alt="License" />
</p>

作者：**火柴 (huocai250)**

</div>

---

## 目录

- [这是什么](#这是什么)
- [功能总览](#功能总览)
- [快速开始](#快速开始)
  - [Windows 一键安装](#windows-一键安装)
  - [Docker 部署](#docker-部署)
  - [Linux / Kali 本地安装](#linux--kali-本地安装)
  - [macOS 安装](#macos-安装)
  - [Termux（Android）](#termuxandroid)
- [第一次使用](#第一次使用)
- [LLM 配置与双向同步](#llm-配置与双向同步)
- [创建任务与三大 AI 自动下发](#创建任务与三大-ai-自动下发)
- [执行方式（无审批门控）](#执行方式无审批门控)
- [工具系统与工具路径](#工具系统与工具路径)
- [网络搜索来源](#网络搜索来源)
- [年度总结](#年度总结)
- [数据与数据库](#数据与数据库)
- [配置参考（.env 常用项）](#配置参考env-常用项)
- [常见问题 FAQ](#常见问题-faq)
- [安全边界](#安全边界)
- [技术栈与架构](#技术栈与架构)
- [参考项目](#参考项目)
- [许可证](#许可证)

---

## 这是什么

ARTEX-NEXT 把四个项目的长处融成一个平台：以 ARTEX 为基线，吸收 ARTEX-Pro 的三大 AI 系统、内网扩展版的内网评估能力、wpsec 的代理与拦截，升级为多模型、全程可审计的自主安全评估系统。

一句话：**AI 负责想和做，系统负责记，人负责定目标与授权。**

你只需要在「任务」里建一个任务、填好目标，系统会自动把任务下发给三大 AI（自动攻击面 → 自动参谋 → 自动续跳）和内网拓扑分析，不需要再去 AI 控制中心手动填写任何东西。

> **使用前提**：只对你拥有或已获得明确授权的目标使用。系统不设审批/范围门控，任务与工具直接执行；Scope 仅作为任务范围信息保存、供发现与报表读取，目标是否在授权内由操作者负责确认。

## 功能总览

| 模块 | 说明 |
|---|---|
| 任务 | 建任务的主入口：填标题、目标即可，范围信息（Scope）自动从目标推导 |
| AI 自动攻击面 | 全资产分析、风险排序、资产回写；每条结论强制证据锚定，无据拒绝 |
| AI 自动参谋 | 任务规划、风险判断、工具与调度建议；只建议不直接执行，计划由流水线执行 |
| AI 自动续跳 | 基于发现生成后续验证任务；锚定 finding，防循环、限深度 |
| 内网拓扑 | 资产发现建模、拓扑图、域识别、权限风险、攻击路径分析、凭据暴露审计 |
| AI 控制中心 | 自动下发状态、三大 AI 健康与配额、子系统开关 |
| LLM 管理中心 | Provider / Gateway / Model / Agent 分配，与系统「模型接入」双向同步 |
| 模型接入 | 填 API Key、选激活模型的地方（Key 的唯一存放处） |
| 工具系统 | 10 个内置工具的健康、风险等级、执行审计 |
| 任务详情（NEXT 增强） | NEXT 任务详情、迁移状态、自动下发状态 |
| 网络搜索 | 12 个搜索来源，免 Key 与需 Key 都有 |
| 年度总结 | 仪表盘一键打开，年份自动取当前年，含三大 AI 下发统计 |
| 发现 / 资产 / 报告 | 漏洞发现、资产节点、报告生成与导出 |

侧栏分两组：「ARTEX-NEXT」组是 NEXT 八页（AI 控制中心、攻击面、参谋、续跳、内网拓扑、LLM 管理中心、工具系统、任务详情增强），系统组是原有功能（仪表盘、任务、发现、资产、模型接入、工具配置、系统配置等）。

## 快速开始

共同前提：需要一个 PostgreSQL 数据库（Docker 部署会自动带；本地部署需自备或用 Docker 起一个 PG）。默认访问地址 `http://127.0.0.1:8787`（端口可用 `ARTEX_PORT` 改）。

### Windows 一键安装

前提：装好 Go、Node.js、PostgreSQL（本地编译方式）或 Docker Desktop（Docker 方式）。

```powershell
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
powershell -ExecutionPolicy Bypass -File deploy\install.ps1
```

脚本会先让你选方式、填完信息再安装：

1. **Docker 部署**：检查 Docker，填 PostgreSQL 密码（回车随机生成）、LLM Key（可留空，装完在页面里填）、端口，然后自动构建镜像、启动、等健康检查通过，报告访问地址。
2. **本地编译**：选已有 PostgreSQL（填主机/端口/用户/密码/库名）或 Docker 起 PG，自动写 `config.json` 和 `.env`、构建前端、编译出仓库根目录的 `artex-next.exe` 并启动。

装完之后，日常使用**直接双击根目录的 `artex-next.exe`** 即可：它会自动读同目录的 `.env` / `config.json`、连数据库、打开浏览器到 `http://localhost:8787`。数据库没配好或端口被占用时，窗口会停住并打印中文原因和修法，不会一闪而过。加 `-no-open` 参数可禁止自动开浏览器。

想开机自启：以管理员身份运行 `deploy\windows\install-service.ps1 install` 注册 Windows 服务。

更新：`git pull` 后重新跑一遍安装脚本重新编译 exe。

> GOPROXY 不用手动设：安装/构建脚本会自动检测，先试官方 `proxy.golang.org`，不通依次换 `goproxy.cn`、`goproxy.io`，选第一个通的。你自己设过 `GOPROXY` 则不覆盖。

### Docker 部署

前提：Docker + Docker Compose。

```bash
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
bash install.sh          # 选 1) Docker 部署
```

或手动：

```bash
cp .env.example .env     # 改数据库密码等
docker compose up -d --build
docker compose ps        # 等服务 healthy
```

镜像全部由本地代码构建（主服务内嵌前端），不拉上游镜像；只拉第三方基础镜像 `postgres`。浏览器打开 `http://127.0.0.1:8787`（宿主机端口在 `.env` 用 `ARTEX_PORT` 改，默认 8787）。

部署入口只有一个口径（详见 [`deploy/DEPLOY.md`](deploy/DEPLOY.md)）：安装用根目录 `install.sh`（Windows 用 `deploy\install.ps1`），手动 Docker 与它选 Docker 等价；`docker-compose.yml` 是唯一基础编排，`docker-compose.dev.yml` / `docker-compose.prod.yml` 只是开发/生产覆盖层（须与基础一起 `-f`，不能单独 up；prod 默认只绑回环 `ARTEX_BIND=127.0.0.1` 且尊重 `ARTEX_PORT`）；四个 Dockerfile 是主服务/Worker/网关/沙箱分工、不是四选一。`deploy/install.sh` 是旧兼容入口（等价原生 `deploy/artex-next.sh install`），`build.sh` 只构建、`update.sh` 只升级，别与安装入口混用。

```bash
# 生产覆盖（回环绑定 + 日志轮转，需 Compose ≥2.24）
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
# 开发覆盖（暴露 PG 端口、前端热更新 profile）
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

### Linux / Kali 本地安装

前提：Go、Node.js、PostgreSQL（Kali 上 `apt install postgresql` 后启动服务并建库，见[数据与数据库](#数据与数据库)）。

```bash
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
bash install.sh          # 选 2) 本地编译，或选 1) Docker
```

非交互用法：`./install.sh --docker --yes`、`./install.sh --local`。

装完启动：`./start.sh` 或直接运行编译出的二进制。开机自启可用 `deploy/systemd/` 下的 unit。

自检：`bash deploy/selfcheck.sh`（Windows：`deploy\selfcheck.ps1`），红/绿逐项报告。

### macOS 安装

Apple Silicon（M 系列，`uname -m` 显示 `arm64`）和 Intel（`x86_64`）都支持，安装步骤一样，脚本会自动按本机架构编译。两种方式：本地编译（推荐，不用 Docker）或 Docker Desktop 跑 [Docker 部署](#docker-部署)。

**1. 用 Homebrew 装依赖**

还没装 Homebrew 的先去 [brew.sh](https://brew.sh) 按官网命令装。Apple Silicon 的 Homebrew 在 `/opt/homebrew`，Intel 在 `/usr/local`，装完按终端提示把 `brew` 加进 PATH。

```bash
brew install git go node postgresql@16
brew services start postgresql@16   # 启动 PG 并设为开机自启
```

**2. 建数据库用户和库**

Homebrew 的 PostgreSQL 超级用户是你自己的 macOS 用户名（没有 `postgres` 角色），本机连接默认免密码：

```bash
psql -h 127.0.0.1 -d postgres
```

```sql
CREATE USER artex WITH PASSWORD '你的密码';
CREATE DATABASE artex OWNER artex;
```

（两条分开执行，`CREATE DATABASE` 不能放在事务块里。）

**3. 克隆并安装**

```bash
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
bash install.sh          # 选 2) 本地编译，数据库选已有 PostgreSQL，填上一步的账号
```

脚本自动写 `config.json` 和 `.env`、构建前端、编译出仓库根目录的 `artex` 二进制（前端已嵌入，单文件）。GOPROXY 同样自动检测换镜像，不用手动设。

**4. 启动**

```bash
./artex
```

启动成功自动打开浏览器到 `http://localhost:8787`（加 `-no-open` 可禁止）。也可以在访达里双击根目录的 `artex`，会打开终端窗口运行，关窗口即停止。数据库没配好或端口被占用时窗口会停住打印中文原因，不会一闪而过。

**Gatekeeper 拦截怎么办**

自己编译的二进制没有隔离标记，一般不会被拦。从网上下载的二进制（Release 资产、别人传的文件）双击时可能提示「无法验证开发者」或「已损坏」，二选一处理：

- 右键（Control+点击）文件 →「打开」→ 再点「打开」确认；或到「系统设置 → 隐私与安全性」底部点「仍要打开」。
- 终端去掉隔离标记：`xattr -dr com.apple.quarantine ./artex`

不要为了跑一个程序去全局关闭 Gatekeeper。

**开机自启（launchd）**

仓库带了现成的 plist：`deploy/macos/com.artex.next.plist`。先把里面所有 `/opt/artex-next` 改成你的实际目录（如 `/Users/你的用户名/ARTEX-NEXT`，ProgramArguments 指向该目录下的 `artex`，WorkingDirectory 和日志路径一并改），然后：

```bash
cp deploy/macos/com.artex.next.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.artex.next.plist
```

登录后自动启动，崩溃自动拉起，日志在 plist 里配的 `artex-next.log`。卸载：

```bash
launchctl unload ~/Library/LaunchAgents/com.artex.next.plist
rm ~/Library/LaunchAgents/com.artex.next.plist
```

注意 launchd 方式下程序在后台跑，不会自动开浏览器，自己访问 `http://127.0.0.1:8787`；也要确保 PostgreSQL 已用 `brew services` 设为自启，否则程序连不上库。

**更新与自检**

`git pull` 后重新跑 `bash install.sh` 选本地编译重新构建；自检 `bash deploy/selfcheck.sh`。工具路径在 macOS 上填 Homebrew 的位置，如 `ARTEX_NEXT_TOOL_PORT_SCAN_PATH=/opt/homebrew/bin/nmap`（Intel 是 `/usr/local/bin/nmap`）。

### Termux（Android）

```bash
pkg install git golang nodejs postgresql
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
bash install.sh          # 选 2) 本地编译，数据库选已有 PostgreSQL
```

注意：

- Termux 的 PostgreSQL 默认端口 **5432**，超级用户是当前用户名（`$(whoami)`，如 `u0_a460`），没有 `postgres` 角色。先建用户和库：

  ```bash
  psql -h 127.0.0.1 -p 5432 -U $(whoami) -d postgres
  ```
  ```sql
  CREATE USER artex WITH PASSWORD '你的密码';
  CREATE DATABASE artex OWNER artex;
  ```
  （两条分开执行，`CREATE DATABASE` 不能放在事务块里。）

- 前端构建在 Termux 上自动改用 `--webpack`（Turbopack 不支持 android/arm64），看到 webpack 日志是正常现象，不用手动改 `package.json`。手机上构建约几分钟。
- 本地改过文件导致 `git pull` 被拒时，先 `git stash` 再 `git pull`。

## 第一次使用

1. 打开 `http://127.0.0.1:8787`，按页面提示创建管理员账号并登录。
2. 进系统组「模型接入」，添加你的 LLM 配置（Base URL、API Key、模型名），点「激活」。
3. 进「任务」，新建任务，填标题和目标（URL / IP / CIDR / 域名），开始。
4. 去「AI 控制中心」看自动下发状态；攻击面、参谋、续跳、内网拓扑页看各 AI 的结果。

## LLM 配置与双向同步

系统里有两个 LLM 相关页面，**数据是同一份、双向同步**，不用两边都填：

| 页面 | 位置 | 管什么 |
|---|---|---|
| 模型接入 | 系统组 | 填 API Key、Base URL、模型名，选激活配置。**Key 只存这里** |
| LLM 管理中心 | ARTEX-NEXT 组 | Provider / Gateway / Model / Agent 分配、默认模型、连接测试 |

同步规则：

- 模型接入里新增/修改/删除/激活配置，管理中心自动镜像，名称用你的真实配置名（如 `deepseek-llm`、`magpie`），Key 显示为「Key 来自模型接入」，管理中心不复制、不回显 Key 明文。
- 在管理中心改镜像的 Base URL / 模型 / 设默认模型，会回写模型接入并激活对应配置。
- 管理中心页面每 15 秒自动刷新，模型接入切了激活，默认模型自动跟随，不用手动刷新。
- 出厂默认的 deepseek 配置只在你真设了 `DEEPSEEK_API_KEY` 环境变量时才出现；`.env` 里留着占位符（如 `sk-your-api-key`）视为未配置，不会冒出一个用不了的默认项。
- 连接测试走真 Key，结果显示在按钮旁边（含延迟毫秒）。

推荐做法：只在「模型接入」填 Key 并激活，其余不用管。

## 创建任务与三大 AI 自动下发

**不用在 AI 控制中心填任何东西。** 流程是全自动的：

1. 你在「任务」里建任务、填目标并开始。
2. 系统自动从任务目标（URL / IP / CIDR / 域名）推导范围信息（Scope），精确到主机、不扩大后缀，LLM 网关地址自动排除；Scope 供任务、发现与报表读取，不作执行拦截。
3. 自动创建 NEXT 任务并下发流水线：**攻击面 → 参谋 → 续跳**，内网拓扑一并分析。没有资产数据时，先用推导出的目标合成资产喂给攻击面。
4. 「AI 控制中心」的「自动下发」列表实时显示每条下发的状态（下发中 / 已下发 / 失败）、目标、当前阶段；15 秒自动刷新。
5. MCP 浏览器等组件在程序启动时预初始化，任务目标一设自动启用，不用在 `.env` 里手填 Scope，启动日志也不会因为没设目标报红。

三大 AI 各自的约束：

- **攻击面**：结论必须锚定证据（资产/发现），无据条目拒绝并记录；LLM 不可用时规则降级，置信度强制标为不足，不编造。
- **参谋**：只产出建议（计划/风险/工具/调度/假设五类），工具风险等级以注册表为准如实标注（仅作风险提示，不拦截执行）。
- **续跳**：基于发现生成后续任务，三重防循环（配额、指纹去重、深度上限默认 3），生成的任务由流水线直接执行，不等待人工确认。

「任务」和「任务详情（NEXT 增强）」的区别：前者是建任务跑评估的主入口；后者是 NEXT 任务的详情/迁移/下发状态页，只看状态，不用在那里建。

## 执行方式（无审批门控）

当前设计不设审批、风险等级或 Scope 范围门控：三大 AI、内网、工具执行器与旧路径（Bash / 自定义工具 / MCP）提交后直接执行，不逐项等待人工确认，也不会因风险等级高或目标不在 Scope 内被拒绝。

- 风险等级（LOW / MEDIUM / HIGH / CRITICAL）只作标注与排序提示，以工具注册表为准，不拦截执行。
- Scope 是任务范围信息：随任务保存，供资产发现、上下文与报表读取；填得准有助于发现与报告质量，但不作执行校验。目标是否在授权内，由操作者在建任务时负责。
- 仍可整体开关子系统：「AI 控制中心」的五项开关（真实工具执行、session/隧道、资产探测、内网发现、egress 出口代理）默认开，可运行时切换、`=off` 显式关，重启后以 `.env` 为准。
- 旧的执行模式 / 最高危开关等兼容变量与接口已不再门控执行，配置里留着也不会拦截（见 `.env.example` 注释）。

## 工具系统与工具路径

「工具系统」页列出 10 个内置工具的健康状态、风险等级和执行审计。显示「内置适配器 · 健康」的工具开箱可用，不用装任何东西（dns_lookup、http_probe、tls_check 等）。

需要外部二进制的工具，在 `.env` 里填路径后重启生效，变量名规则 `ARTEX_NEXT_TOOL_<工具名大写>_PATH`：

```ini
# Windows 示例
ARTEX_NEXT_TOOL_PORT_SCAN_PATH=C:\Program Files (x86)\Nmap\nmap.exe
ARTEX_NEXT_TOOL_VULN_SCAN_PATH=C:\tools\nuclei.exe
```

```ini
# Linux / Kali 示例
ARTEX_NEXT_TOOL_PORT_SCAN_PATH=/usr/bin/nmap
ARTEX_NEXT_TOOL_VULN_SCAN_PATH=/usr/local/bin/nuclei
```

全部 10 个变量见 `.env.example`。真实执行总开关 `ARTEX_NEXT_TOOL_EXEC=on`（默认开，`=off` 显式关）；执行不设审批/范围门控，参数校验拒绝 shell 注入与目标参数注入，命令以 argv 数组执行、不拼 shell。

## 网络搜索来源

系统设置 →「搜索与交互」里选来源，共 12 个，统一以 `web_search` 工具下发给各 Agent：

| 类型 | 来源 |
|---|---|
| 免 Key | DuckDuckGo、Bing、百度、搜狗、360 搜索 |
| 需 Key | Brave、Tavily、DeepSeek、Google Custom Search（Key + 搜索引擎 ID cx）、SerpApi、Serper、Exa |

- 选需 Key 的来源时页面出现对应 Key 输入框；Key 存服务端，只回「已设置」标志、不回显；没填 Key 不启用。
- Google 没有免 Key 官方接口（网页抓取会被验证码拦），所以走 Custom Search。
- 百度/搜狗/360 在数据中心 IP 上可能被验证码拦截，页面会明确报错；换出口代理或换来源即可，住宅网络一般可用。
- 出口代理对所有来源生效。「测试搜索」按钮走真搜索验证。

## 年度总结

仪表盘右上角「年度总结」按钮打开。年份自动取当前年（到 2027 年自动变 2027 年度总结），数据实时统计：任务、发现、资产、Token 用量，以及「三大 AI 下发」专屏（NEXT 任务、攻击面条目与高危、参谋建议、续跳链与深度、内网节点与路径、工具执行、用量成本、Agent 分布）。表不存在时自动降级显示，不报错。

## 数据与数据库

- 所有数据（任务、发现、LLM 配置、账号）都存在 PostgreSQL 里。**删代码、重新 clone 不会清数据**，LLM 配置还在是正常的。
- 本地构建版本号显示 `next-local` 是正常的：正式版本号只在打 `v*` 标签发布 Release 时产生，推送代码不会变版本号。检查更新指向本仓库 `huocai250/ARTEX-NEXT`；还没发布正式 Release 时提示「尚未发布正式版本」属预期。
- 署名行在「系统配置」页底部。

### 清除数据库（全部数据清零）

先停掉程序（exe / 服务 / 容器），然后用超级用户连接：

```bash
psql -h 127.0.0.1 -U postgres -d postgres
```

```sql
DROP DATABASE artex;
CREATE DATABASE artex OWNER artex;
```

重启程序会自动建表，回到全新状态。用 `artex` 用户连会提示权限不足（没有建库权限），必须用 `postgres` 超级用户；Termux 上超级用户是 `$(whoami)`。

## 配置参考（.env 常用项）

完整模板见 `.env.example`。常用项：

| 变量 | 说明 |
|---|---|
| `ARTEX_PORT` | 访问端口，默认 8787（Docker 基础编排与 prod 覆盖都尊重） |
| `ARTEX_BIND` | 仅 prod 覆盖：管理口绑定地址，默认 `127.0.0.1`（走反代），直曝改 `0.0.0.0` |
| `ARTEX_MEMORY_LIMIT` | 主服务容器内存上限，默认 `4g`（小内存机调小） |
| `POSTGRES_HOST/PORT/USER/PASSWORD/DB/SSLMODE` | 数据库连接（安装脚本自动写，改密码时这里和 `config.json` 要一致） |
| `DEEPSEEK_API_KEY` 等 | 可选。页面里填的 Key 优先；环境变量只作默认配置来源，占位符视为未配置 |
| `ARTEX_NEXT_TOOL_EXEC` | 真实工具执行 `on`（默认）/ `off` |
| `ARTEX_NEXT_TOOL_<工具名>_PATH` | 外部工具二进制路径，见工具系统一节 |
| `ARTEX_NEXT_SCOPE_HOSTS/DOMAINS/CIDRS` | 可选的全局范围信息。任务目标会自动推导，一般不用填；不作执行拦截 |

> `.env` 里有真实密码和 Key，**不要提交到仓库、不要截图外发**。截图里露出过数据库密码的，装完请改掉。

## 常见问题 FAQ

**双击 exe 闪退 / 打不开？**
新版不会闪退：数据库没配好或端口被占时窗口停住打印原因。先确认 PostgreSQL 在跑、`config.json` / `.env` 里的密码一致、8787 没被占用。

**启动日志有红字 / 橙字？**
橙字一般是 Docker 没开（本地模式不用管）。MCP 浏览器相关提示在新版已降级：启动预初始化、设任务目标后自动启用，不再报红。

**连接测试 401 Authentication Fails？**
Key 不对或没填。去「模型接入」检查激活配置的 Key；管理中心和模型接入是同步的，只改一处即可。

**LLM 管理中心和模型接入对不上？**
已做双向同步：名称、默认模型、激活状态自动跟随，页面 15 秒自动刷新。若还看到旧的 `profile-N` 命名或多余的默认 deepseek，`git pull` 重建到最新版。

**任务建了，三大 AI 没动静？**
看 AI 控制中心「自动下发」列表的状态和错误；确认任务填了目标（URL/IP/域名）、模型接入有激活配置。攻击面降级（degraded）多半是 LLM 没配好。

**工具页显示「未安装」？**
内置适配器不用装；需要外部二进制的工具按[工具路径](#工具系统与工具路径)填 `.env` 后重启。

**`git pull` 提示本地修改会被覆盖？**
`git stash` 后再 `git pull`。

**PowerShell 脚本中文乱码 / 解析错误？**
脚本已带 UTF-8 BOM 修复；拉最新代码。自己改 `.ps1` 时保持 UTF-8 BOM。

**Go 下载依赖失败（proxy.golang.org 连不上）？**
脚本自动检测换镜像；仍失败手动设 `go env -w GOPROXY=https://goproxy.cn,direct` 后重试。

**版本显示 `next-local`、检查更新说没有正式版本？**
本地构建的正常状态。打 `v*` 标签（如 `v1.0.0`）推送后，Release 工作流自动发布正式版。

**数据删了代码还在 / 删了代码数据还在？**
数据在 PostgreSQL。清数据见[清除数据库](#清除数据库全部数据清零)。

## 安全边界

- 只测你拥有或已获明确授权的目标；系统不设审批/范围门控，执行前由操作者确认目标授权
- 风险等级只作标注，不拦截执行；Scope 只作任务范围信息，不作执行校验
- 真实凭据最小化处理：Key 只存模型接入一处、不回显、不外传、不硬编码，日志自动脱敏
- 不做隐蔽持久化，不做未授权接管
- 所有结论区分 confirmed / suspected / insufficient，证据锚定，不编造漏洞
- 全量审计：工具执行、调度与开关切换都有记录

## 技术栈与架构

- **后端**：Go 1.26 标准库，无框架，单二进制（前端静态导出嵌入）
- **前端**：Next.js 16 / React 19 / TypeScript
- **数据**：PostgreSQL，版本化迁移（版本 + 校验和，可回滚）
- **部署**：Windows / Linux / macOS / Docker / Docker Compose / Termux

```
MainAgent ──► Planner ──► Worker（沙箱并发执行）
    │             │
    │        Coordinator（攻击面 / 参谋 / 续跳 / 内网统一调度）
    │
    ├── LLM Gateway：多供应商 · 多网关 · 选路 / 熔断 / 故障转移 / 成本统计
    ├── Tool Registry：工具注册 · 风险等级标注 · 执行审计
    ├── 审计：工具执行与调度全量记录
    └── PostgreSQL：版本化迁移 · 配额落库 · 全量审计
```

开发与验收文档在 [`docs/upgrade/`](docs/upgrade/)：最终报告、用户指南、故障排查、验收清单、自检脚本（`deploy/selfcheck.sh` / `deploy/selfcheck.ps1`）。

## 参考项目

本项目参考并融合以下项目，保留来源标注：

- [RuoJi6/ARTEX](https://github.com/RuoJi6/ARTEX) — 主基线
- [huocai250/ARTEX-Pro](https://github.com/huocai250/ARTEX-Pro) — 三大 AI 系统原型
- [panda0x123/artex-ymh](https://github.com/panda0x123/artex-ymh) — 内网评估
- [wpsec/ARTEX-Pro](https://github.com/wpsec/ARTEX-Pro) — 代理与拦截

## 许可证

[AGPL-3.0](LICENSE)，与参考项目一致。修改版分发或以网络服务形式提供时，必须公开完整源码。

---

<div align="center">

**ARTEX-NEXT · 作者 火柴 (huocai250) · 参考 RuoJi6/ARTEX / huocai250/ARTEX-Pro / panda0x123/artex-ymh / wpsec/ARTEX-Pro · AGPL-3.0**

仅限授权目标使用，违者自负

</div>
