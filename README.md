<div align="center">

# ARTEX-NEXT

**AI 驱动的授权安全测试与内网安全评估平台**

多供应商 · 多网关 · 多模型 · 跨平台（Windows / Linux / macOS / Docker / Termux）

<p>
  <img src="https://img.shields.io/badge/Release-v1.3.0-brightgreen?style=flat-square" alt="Release" />
  <img src="https://github.com/huocai250/ARTEX-NEXT/actions/workflows/ci.yml/badge.svg" alt="CI" />
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go" />
  <img src="https://img.shields.io/badge/Next.js-16-000000?style=flat-square&logo=next.js&logoColor=white" alt="Next.js" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL" />
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square" alt="License" />
</p>

作者：**火柴 (huocai250)** · 当前正式版 **v1.3.0**（2027-01-01）

[English README](README_EN.md) · [更新日志](CHANGELOG.md) · [部署文档](deploy/DEPLOY.md)

</div>

---

## 目录

- [这是什么](#这是什么)
- [版本状态](#版本状态)
- [功能总览](#功能总览)
- [快速开始](#快速开始)
  - [Docker 部署（推荐）](#docker-部署推荐)
  - [Windows 一键安装](#windows-一键安装)
  - [Linux / Kali 本地安装](#linux--kali-本地安装)
  - [macOS 安装](#macos-安装)
  - [Termux（Android 手机）](#termuxandroid-手机)
- [第一次使用](#第一次使用)
- [LLM 配置与双向同步](#llm-配置与双向同步)
- [创建任务、三大 AI 与自动主链路](#创建任务三大-ai-与自动主链路)
- [执行模式与预算](#执行模式与预算)
- [FOFA 批量导入与知识/PoC 语料](#fofa-批量导入与知识poc-语料)
- [远控工作台、MianSha 与星链协同](#远控工作台miansha-与星链协同)
- [执行方式](#执行方式)
- [工具系统与工具路径](#工具系统与工具路径)
- [网络搜索来源](#网络搜索来源)
- [年度总结](#年度总结)
- [数据与数据库](#数据与数据库)
- [配置参考（.env 常用项）](#配置参考env-常用项)
- [常见问题 FAQ](#常见问题-faq)
- [开发与 CI](#开发与-ci)
- [安全边界](#安全边界)
- [技术栈与架构](#技术栈与架构)
- [参考项目](#参考项目)
- [许可证](#许可证)

---

## 这是什么

ARTEX-NEXT 把四个项目的长处融成一个平台：以 ARTEX 为基线，吸收 ARTEX-Pro 的三大 AI 系统、内网扩展版的内网评估能力、wpsec 的代理与拦截，升级为多模型、全程可审计的自主安全评估系统。v1.3.0 在此之上补齐了自动主链路闭环、执行模式与三档预算、FOFA 批量导入、知识与 PoC 语料、远控工作台、MianSha 端点控制台、星链协同和运行环境设置中心。

一句话：**AI 负责想和做，系统负责记，人负责定目标与授权。**

你只需要在「任务」里建一个任务、填好目标，系统会自动把任务下发给三大 AI（自动攻击面 → 自动参谋 → 自动续跳）和内网拓扑分析，并由自动主链路在后台多轮推进，不需要再去 AI 控制中心手动填写任何东西。后端是 Go 单二进制（前端静态导出后嵌入），数据存 PostgreSQL，Windows / Linux / macOS / Docker / Termux 都能跑。界面支持中英文切换（i18n）。

> **使用前提**：只对你拥有或已获得明确授权的目标使用。任务与工具按设计直接执行，目标是否在授权范围内由操作者在建任务时负责确认；Scope 仅作为任务范围信息保存，供发现、上下文与报表读取。

## 版本状态

| 项 | 状态 |
|---|---|
| 最新正式版 | **v1.3.0**（2027-01-01 发布，见 [Releases](https://github.com/huocai250/ARTEX-NEXT/releases) 与 [CHANGELOG](CHANGELOG.md)） |
| v1.3.0 内容 | 优化清单 1-24 落地、自动主链路闭环与任务控制面、执行模式与三档预算、FOFA 批量导入、知识/PoC 语料、远控工作台与 MianSha 端点、星链协同、运行环境设置中心、i18n、稳定性与测试加固、Termux 构建修复 |
| main 分支 | 与 v1.3.0 同步。想用最新代码就 clone main 自行构建 |
| 本地构建版本号 | 显示 `next-local` 是正常的：正式版本号只在打 `v*` 标签发布 Release 时产生，推送代码不会变版本号 |

## 功能总览

侧栏分三组：「功能」13 项、「ARTEX-NEXT」15 页、「系统」15 项。

### 功能组

| 页面 | 说明 |
|---|---|
| 仪表盘 | 总览与年度总结入口 |
| 对话 | 与 Agent 对话 |
| 任务 | 建任务的主入口：填标题、目标即可，范围信息（Scope）自动从目标推导 |
| 任务看板 | 任务状态看板视图 |
| 计划任务 | 定时/周期任务与任务模板复跑 |
| 发现 | 漏洞发现列表、复测闭环、报告导出（md/html/pdf，findings 流式导出） |
| 流量 | 记录的请求/响应流量查看 |
| 请求重发 | 数据包编辑与重放（Repeater） |
| 工具执行 | 手动执行工具并看回执 |
| LLM 录制 | LLM 调用录制回看 |
| 资产 | 资产节点与资产变更监控 |
| 资产同步 | 资产同步 |
| 工作空间 | 任务文件与工作空间管理 |

### ARTEX-NEXT 组

| 页面 | 说明 |
|---|---|
| AI 控制中心 | 自动下发状态、三大 AI 健康与配额、子系统开关、当前模型与任务队列 |
| 自动攻击面 | 全资产分析、风险排序、资产回写；每条结论强制证据锚定，无据拒绝 |
| 自动参谋 | 任务规划、风险判断、工具与调度建议；只建议不直接执行，计划由流水线执行 |
| 自动续跳 | 基于发现生成后续验证任务；锚定 finding，防循环、限深度 |
| 星链协同 | 节点来自 Coordinator 的真实执行回调，按轮次和因果边展示协同过程 |
| 执行模式与预算 | 三档预算（省着跑/正常跑/往死里跑）的真实预留与结算、用量与费用 |
| 自动主链路 | 自动闭环控制台：规划 → 执行工具 → 真实回执回灌 → 再规划，含暂停/继续/急停 |
| 知识与 PoC 语料 | 语料库存管理（只存资料文本，不执行 PoC）；含公开语料包 |
| FOFA 批量导入 | FOFA 检索、去重、批量建任务，结果全部回显后端返回值 |
| 远控工作台 | 远控会话管理（仅限授权目标） |
| MianSha 端点控制台 | 受管端点（`cmd/miansha` Agent）的注册与控制台 |
| 内网拓扑 | 资产发现建模、拓扑图、域识别、权限风险、攻击路径分析、凭据暴露审计 |
| LLM 管理中心 | Provider / Gateway / Model / Agent 分配，与系统「模型接入」双向同步 |
| 工具系统 | 30 个内置工具的健康、风险等级、执行审计（全部带进程内适配器，可选外部二进制覆盖） |
| 任务详情增强 | NEXT 任务真实状态、后台闭环轮次、工具审计；暂停后可继续自动推进 |

### 系统组

| 页面 | 说明 |
|---|---|
| 模型接入 | 填 API Key、选激活模型的地方（Key 的唯一存放处） |
| Agent | Agent 配置 |
| MCP | MCP 服务配置（含 browser，Termux 限制见下文） |
| Skill / 技能市场 | 技能管理与市场目录、一键安装 |
| 工具配置 | 工具路径等配置 |
| 通知推送 | 企微/钉钉/Telegram 等通用广播 |
| 拦截规则 / 资产拦截 / 审批记录 | 拦截与审批相关记录页 |
| 沙箱容器 | 沙箱容器管理 |
| 代理与出口 | 代理与 egress 出口配置 |
| 日志 | 系统日志（slog 结构化、脱敏） |
| 系统配置 | 系统级配置 |
| 运行环境设置 | 全部已登记环境变量的查看/覆盖/恢复，热生效与重启生效分开标注 |

## 快速开始


共同前提：需要一个 PostgreSQL 数据库（Docker 部署会自动带；本地部署需自备或用 Docker 起一个 PG）。默认访问地址 `http://127.0.0.1:8787`（端口可用 `ARTEX_PORT` 改）。

### Docker 部署（推荐）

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

应用镜像全部由本地代码构建（主服务内嵌前端），不拉上游应用镜像；但构建/运行仍需拉第三方基础镜像：`postgres:16-alpine`、`node:22-bookworm-slim`、`golang:1.26-bookworm`、`debian:bookworm-slim`、`python:3.12-slim-bookworm`（离线部署请提前 `docker pull` 这几个）。基础镜像已钉版本/digest，构建可复现。浏览器打开 `http://127.0.0.1:8787`（宿主机端口在 `.env` 用 `ARTEX_PORT` 改，默认 8787）。

部署入口只有一个口径（详见 [`deploy/DEPLOY.md`](deploy/DEPLOY.md)）：安装用根目录 `install.sh`（Windows 用 `deploy\install.ps1`），手动 Docker 与它选 Docker 等价；`docker-compose.yml` 是唯一基础编排，`docker-compose.dev.yml` / `docker-compose.prod.yml` 只是开发/生产覆盖层（须与基础一起 `-f`，不能单独 up；prod 默认只绑回环 `ARTEX_BIND=127.0.0.1` 且尊重 `ARTEX_PORT`）；四个 Dockerfile 是主服务/Worker/网关/沙箱分工、不是四选一。`deploy/install.sh` 是旧兼容入口，`build.sh` 只构建、`update.sh` 只升级，别与安装入口混用。

```bash
# 生产覆盖（回环绑定 + 日志轮转，需 Compose ≥2.24）
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
# 开发覆盖（暴露 PG 端口、前端热更新 profile）
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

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

Apple Silicon（M 系列，`uname -m` 显示 `arm64`）和 Intel（`x86_64`）都支持，安装步骤一样，脚本会自动按本机架构编译。两种方式：本地编译（推荐，不用 Docker）或 Docker Desktop 跑 [Docker 部署](#docker-部署推荐)。也可以用仓库自带的 Homebrew formula（已包含前端 UI 与 prompts/skills）。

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

### Termux（Android 手机）

ARTEX-NEXT 可以在 Android 手机的 Termux 里完整运行（后端、前端、PostgreSQL 都在本机），手机浏览器打开 `http://localhost:8787` 使用。

```bash
pkg install git golang nodejs postgresql
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
bash install.sh          # 选 2) 本地编译，数据库选已有 PostgreSQL
```

**数据库**：Termux 的 PostgreSQL 默认端口 **5432**，超级用户是当前用户名（`$(whoami)`，如 `u0_a460`），没有 `postgres` 角色。先建用户和库：

```bash
psql -h 127.0.0.1 -p 5432 -U $(whoami) -d postgres
```

```sql
CREATE USER artex WITH PASSWORD '你的密码';
CREATE DATABASE artex OWNER artex;
```

（两条分开执行，`CREATE DATABASE` 不能放在事务块里。）

**前端构建**：在 Termux 上自动改用 `--webpack`（Turbopack 不支持 android/arm64），看到 webpack 日志是正常现象，不用手动改 `package.json`。手机上构建约几分钟，属正常。

**本地改过文件导致 `git pull` 被拒时**，先 `git stash` 再 `git pull`，拉完 `git stash pop` 恢复。

#### ⚠️ Termux 已知限制：browser MCP 工具为 0 个（正常现象，不用修）

在 Termux 上启动时，你会看到类似日志：

```text
[mcp] 启动预初始化 browser 未完成（降级：设好任务目标后自动重试启用）: mcp: connection closed
Error: Unsupported platform: android
    at computeDefaultCacheDirectory (.../playwright-core/lib/coreBundle.js)
```

系统配置 → MCP → browser 的「工具列表」显示 **0 个工具 / 尚未发现工具**，点「刷新」也刷不出来。

**这是正常现象，不是配置错误，也不是程序坏了**，原因如下：

- browser MCP 底层是 Playwright（`npx playwright-mcp --browser chromium`），而 **Playwright 官方不支持 Android 平台**，在 Termux 里启动会直接报 `Unsupported platform: android` 并退出，MCP 连接随之关闭，所以工具列表必然是 0 个。
- 程序对此做了降级处理：启动日志明确标注「降级」，后端照常监听 8787、egress 代理、内网发现、工具执行器、任务流水线等其他功能**全部不受影响**，只有「AI 操作浏览器」这一项能力在 Termux 本机不可用。
- 不要为了它去装 Termux 的 chromium 包硬凑：Playwright 的平台检测在更前面就拦住了，装了也过不去，只会白折腾。

**想要浏览器能力，二选一：**

1. **关掉 browser MCP（推荐，日志干净）**：在系统配置的 MCP 里禁用 browser 服务即可，其他功能照常。手机上跑评估、看报告完全够用。
2. **远程浏览器（http 模式）**：browser MCP 支持 `http`（远程 Streamable HTTP）模式。在一台电脑/服务器上运行 playwright-mcp 服务，Termux 这边在 browser 的配置里把类型从 `stdio`（本地起进程）改成 `http`，填远程服务地址，即可远程使用浏览器工具，工具列表会正常显示。

一句话：**Termux 上 browser 工具 0 个是平台限制导致的预期状态，关掉或走远程 http 即可，不需要也不用改代码。**

## 第一次使用

1. 打开 `http://127.0.0.1:8787`，按页面提示创建管理员账号并登录。
2. 进系统组「模型接入」，添加你的 LLM 配置（Base URL、API Key、模型名），点「激活」。
3. （可选）进「执行模式与预算」选预算档位，默认「正常跑」；怕烧钱先选「省着跑」。
4. 进「任务」，新建任务，填标题和目标（URL / IP / CIDR / 域名），开始。也可以用「FOFA 批量导入」检索后批量建任务。
5. 去「AI 控制中心」看自动下发状态；「自动主链路」看后台闭环轮次；攻击面、参谋、续跳、内网拓扑页看各 AI 的结果。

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
- 用量记账已统一：三套 LLM 栈共用 `llmcore` 记账口径，缓存 token、思考 token 都计入，不再漏记。

推荐做法：只在「模型接入」填 Key 并激活，其余不用管。

## 创建任务、三大 AI 与自动主链路


**不用在 AI 控制中心填任何东西。** 流程是全自动的：

1. 你在「任务」里建任务、填目标并开始。
2. 系统自动从任务目标（URL / IP / CIDR / 域名）推导范围信息（Scope），精确到主机、不扩大后缀，LLM 网关地址自动排除；Scope 供任务、发现与报表读取。
3. 自动创建 NEXT 任务并下发流水线：**攻击面 → 参谋 → 续跳**，内网拓扑一并分析。没有资产数据时，先用推导出的目标合成资产喂给攻击面。
4. 「AI 控制中心」的「自动下发」列表实时显示每条下发的状态（下发中 / 已下发 / 失败）、目标、当前阶段；15 秒自动刷新。
5. MCP 浏览器等组件在程序启动时预初始化，任务目标一设自动启用，不用在 `.env` 里手填 Scope。（Termux 上 browser MCP 因 Playwright 不支持 Android 恒为 0 个工具，见 [Termux 一节](#-termux-已知限制browser-mcp-工具为-0-个正常现象不用修)。）

三大 AI 各自的约束：

- **攻击面**：结论必须锚定证据（资产/发现），无据条目拒绝并记录；LLM 不可用时规则降级，置信度强制标为不足，不编造。
- **参谋**：只产出建议（计划/风险/工具/调度/假设五类），工具风险等级以注册表为准如实标注。
- **续跳**：基于发现生成后续任务，三重防循环（配额、指纹去重、深度上限默认 3），生成的任务由流水线直接执行。

「任务」和「任务详情（NEXT 增强）」的区别：前者是旧任务入口，后者是 NEXT 任务入口；两边都会自动启动，不用再手动点「开始自动推进」。

**NEXT 任务的后台闭环**：在「任务详情（NEXT 增强）」创建 NEXT 任务后，后端自动在服务进程内启动多轮「规划 → 执行工具 → 真实回执回灌 → 再规划」，直到目标有证据确认、预算用尽、没有新的可执行计划或任务被取消。页面每 3 秒显示真实后台状态和轮次；预算耗尽或任务被暂停时，任务保留为 `paused`，补齐预算/额度后可点「继续自动推进」从共享上下文接着跑。`ARTEX_NEXT_AUTO_PIPELINE=off` 只关闭自动启动，不影响手动入口。自动闭环是否推进取决于已激活的 LLM、可用工具、目标和外部目标响应，不代表任意目标都一定能成功。

**自动任务控制面**：任务检查点（目标、已执行步骤指纹、轮次、恢复次数与自动化状态）落 PostgreSQL，服务重启后只恢复此前仍在 `running`/排队中的任务，不会复活人工暂停、取消、失败或已完成的任务。默认最多同时执行 2 个自动任务、4 个工具调用，工具启动至少间隔 100ms；等待槽位不占工具配额。任务页支持暂停、继续和全局急停/恢复：暂停保留检查点，全局急停会取消当前自动任务与旧任务自动流水线并阻止新自动执行；恢复闸门不会自动重放已取消任务，需要操作者显式继续。可用 `ARTEX_NEXT_AUTOMATION_MAX_TASKS`、`ARTEX_NEXT_AUTOMATION_MAX_TOOLS`、`ARTEX_NEXT_AUTOMATION_MIN_TOOL_INTERVAL_MS` 调整（显式 `0` 表示该维度不限，非法值回退默认）。

**运行环境设置中心**：「系统 → 运行环境设置」覆盖全部已登记的字面量环境变量，而不只是 `.env.example` 中列出的常用项：可按名称、分类或说明搜索，查看当前值、生效来源和分类，修改覆盖值，或把覆盖项恢复为 `.env`/进程默认值。除原有的部署、网关、数据库、沙箱等分组外，还单独列出**日志、费用与观测**、**预算与限额**、**FOFA 资产搜索**、**Miansha 受管节点**，以及 Next 的出口、模型、范围、工具与数据路径。热生效项保存后立即写入当前进程；标为“重启生效”的项会保存并提示待重启，点击“重启服务”才应用。只读项会区分“外部部署配置”（例如镜像、容器配额、数据库/伴生网关凭据）与“站内专用设置管理”（模型接入、运行时开关、主密钥等已有持久化控制面），并说明原因，不能在这里覆盖。

- 接口为 `GET /api/settings/environment`、`PUT /api/settings/environment`（带 `expected_revision` 的原子批量更新）和 `POST /api/settings/environment/restart`；沿用管理端登录保护。无需重启的项保存即生效，重启类项在下次启动时、数据库子系统初始化之前加载。
- 仅保存操作者显式覆盖的普通环境变量到数据目录的 `runtime-env.json`（原子写入，`0600` 权限）；不会把整个进程环境或 `.env` 回写到文件。恢复覆盖只取消界面中的覆盖，不会删除 `.env` 或系统环境变量。数据库里的模型接入等设置仍在各自原页面管理。
- 页面不会返回密钥、令牌、密码等敏感变量的原值或默认值；只显示“已配置/未配置”，留空保存表示保持原密钥，只有显式填写新值才更新。错误不会回显提交值；服务端会校验枚举、端口、正整数等约束后整批生效，任一无效项都不会保存。
- “重启服务”只适用于由 ARTEX 自身托管并可重启的启动方式，其他部署会提示手动重启；当前启动方式不支持时返回 `restart_unavailable`。重启会中断正在运行的任务，界面会在点击前确认，不会自动绕过任务控制面。
- **覆盖完整性由测试守卫**：注册表除检查 `.env.example` 与 Compose 插值外，还静态扫描生产 Go 代码中的 `os.Getenv`/`os.LookupEnv` 和环境读取辅助函数；新增读取项若未登记，`go test ./config` 会失败。`ARTEX_MIANSHA_STATE`、`ARTEX_MIANSHA_SERVICE_STATE` 仅由独立 Agent 在自己主机读取，因此只做只读登记；不会伪装成能从控制面热改。
- **热生效与重启边界**：当前 11 项热生效——`ARTEX_HTTP_USER_AGENT`、`ARTEX_REPEATER_ALLOW_LOCAL`、`ARTEX_LOG_HTTP`、`ARTEX_SKILL_MARKET_DIR`、`ARTEX_WORKER_STALE_SECONDS`，以及 `ARTEX_NEXT_BUDGET_{SAVER,BALANCED}_{TOKENS,OUTPUT,COST}` 六个数值上限。它们由实际读取方在每次请求、领任务或预算检查时重新读取；预算上限修改会影响正在运行任务的下一次预算检查，但不退还已记账用量。其余可写项为重启类：日志级别/格式/输出、慢请求阈值、模型价格表、货币标签、默认预算档位、FOFA 地址/密钥、Miansha 注册口令和各类持久化路径/Secret 在下次启动加载。`ARTEX_NEXT_BUDGET_MODE` 只决定启动默认值，已在站内保存的执行档位优先。
- **校验与回退**：布尔、端口、整数、非负整数/费用、URL、枚举、慢请求阈值、日志级别、预算上限和模型价格 JSON 均在整批保存前校验；模型价格拒绝负数、空模型名、未知字段和尾部垃圾，运行时的价格解析也会拒绝负价并回退为未定价，避免污染预算。货币标签只改变展示，不换算历史费用或汇率。保存失败会回滚同一批次的热环境修改。HTTP 请求记录器改为首次使用时读取 `ARTEX_SLOW_REQUEST_MS`，这样启动时应用的运行覆盖不会被包初始化提前固化。

## 执行模式与预算

「执行模式与预算」页管理真实预算：数字来自后端预留/结算，不是演示数据。两种执行模式都自动运行已启用工具，区别在预算档位：

| 档位 | 单任务 Token 上限 | 单次输出上限 | 单任务费用上限 | 适合 |
|---|---|---|---|---|
| 省着跑（`saver`） | 120,000 | 2,048 | 0.20 | 先探路、省 Token；到上限停止新的模型调用 |
| 正常跑（`balanced`，默认） | 800,000 | 8,192 | 2.00 | 日常均衡，兼顾质量与成本 |
| 往死里跑（`max`） | 不限 | 不限（模型自身上限仍生效） | 不限 | 拉满跑，费用自担 |

- 上限可用环境变量改：`ARTEX_NEXT_BUDGET_{SAVER,BALANCED}_{TOKENS,OUTPUT,COST}`，在「运行环境设置」里是热生效项，修改影响正在运行任务的下一次预算检查，但不退还已记账用量。
- 启动默认档位由 `ARTEX_NEXT_BUDGET_MODE` 决定（`saver`/`balanced`/`max`），站内已保存的档位优先。
- 预算耗尽时任务保留为 `paused` 并保留检查点；换档或调高上限后点「继续自动推进」接着跑，不用重建任务。
- 货币标签只改展示，不换算历史费用；模型价格表在运行环境设置里维护，负价等非法价格会被拒绝并回退为未定价，避免污染预算。

## FOFA 批量导入与知识/PoC 语料

**FOFA 批量导入**：「FOFA 批量导入」页用你配置的 FOFA 凭据真实检索、去重并批量建任务，检索/去重/建任务结果全部回显后端返回值，不预置目标、不伪造成功。FOFA 地址与密钥在「系统 → 运行环境设置」的 FOFA 资产搜索分组里配置（密钥只显示已配置/未配置，重启生效）。导入的目标同样只限你已获授权的范围，建任务前请自行核对。

**知识与 PoC 语料**：「知识与 PoC 语料」页管理后端持久化的资料文本库存，含随包提供的公开语料。注意口径：本页只读写资料文本，**不执行 PoC、不读取本地文件、不访问目标**；数量目标仅反映库存条数，不代表内容经审核、可靠或实测有效。语料供 AI 上下文与人工查阅使用，引用到任务结论时仍须证据锚定。

## 远控工作台、MianSha 与星链协同

- **远控工作台**：管理远控会话（连接、会话状态与操作记录）。仅限你拥有或已获明确授权的主机；会话事件写审计日志。
- **MianSha 端点控制台**：受管端点 Agent 在 `cmd/miansha`，在目标主机（授权范围内）运行后向控制面注册，控制台统一查看端点状态并下发管理操作。Miansha 注册口令等在「运行环境设置」的 Miansha 受管节点分组配置（重启生效）；`ARTEX_MIANSHA_STATE`、`ARTEX_MIANSHA_SERVICE_STATE` 只由 Agent 在自己主机读取，控制面只读登记。
- **星链协同**：把 Coordinator 的真实执行回调按轮次和因果边画出来，看多 Agent/多阶段之间谁触发了谁、结果如何回灌；不使用演示图或模型自述补齐结果。
- **请求重发**（功能组）：对记录的请求改包重放，配合「流量」页做手工验证；本地目标重放受 `ARTEX_REPEATER_ALLOW_LOCAL` 控制（热生效）。

## 执行方式


- Worker / 旧工具路径（Bash / 自定义工具 / MCP / webfetch）提交后直接执行，不逐项等待人工确认；风险等级（LOW / MEDIUM / HIGH / CRITICAL）只作标注与排序提示，以工具注册表为准。
- Scope 是任务范围信息：随任务保存，供资产发现、上下文与报表读取；填得准有助于发现与报告质量。目标是否在授权内，由操作者在建任务时负责。
- 子系统开关：「AI 控制中心」五项开关默认开，但名实边界要分清：**外部工具执行器**（`ARTEX_NEXT_TOOL_EXEC`）只控制外部二进制命令，关掉后 30 个内置工具的进程内适配器照常执行，不是工具总开关；**session/隧道恒开不可关**（`ARTEX_NEXT_SESSION` 与 UI 切换均无效，状态如实回报恒开）；资产探测、内网发现、egress 出口代理可运行时切换、`=off` 显式关，重启后以 `.env` 为准。布尔值统一方言：`on/true/1/yes` 开、`off/false/0/no` 关，无法识别的值启动日志会警告并按默认值处理。
- 不按风险/Scope 拒绝，不等于永不被拒：参数校验失败、子系统开关关闭（如探测/发现/egress 关）、egress 出口限制、灾难命令下限、以及旧路径的 `ARTEX_EMERGENCY_STOP=on`（紧急停止变量，见 `.env.example`）仍会拒绝执行。
- 工具参数做注入校验。argv 数组执行只适用于 NEXT 外部二进制工具；内置适配器是进程内 Go 实现（无 argv），旧 Bash 路径经平台 shell 执行命令字符串。
- 审计记录：NEXT 工具执行（含拒绝）写结构化日志并落库 `next_tool_executions`，session/隧道事件写审计日志，调度与开关切换有日志记录；结论区分 confirmed / suspected / insufficient 并锚定证据。这不是"一切操作全量审计"：旧路径 Bash/MCP 等不经 NEXT 工具审计落库。

## 工具系统与工具路径


「工具系统」页列出 30 个内置工具的健康状态、风险等级和执行审计：侦察（dns_lookup、http_probe、port_scan、tls_check、service_fingerprint、web_surface、api_surface）、主动探测（param/crlf/cors/redirect/ssti/xss/command_injection/path_traversal/sqli 等 probe）、vuln_scan、credential_audit、lateral_validation、http_replay、asset_import、report_generate、payload_transform、corpus_search、security_skill、remote_session、miansha_control 与 webshell 三件套。30 个全部带进程内 Go 适配器，显示「内置适配器 · 健康」的工具开箱可用，不用装任何东西。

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

任一工具都可按命名规则指定外部二进制覆盖内置适配器；`.env.example` 列了最初 10 个工具的变量示例，其余工具同理（如 `ARTEX_NEXT_TOOL_SQLI_PROBE_PATH`）。外部工具执行器开关 `ARTEX_NEXT_TOOL_EXEC=on`（默认开，`=off` 显式关；关掉后内置适配器照常执行）。填了不存在的工具路径时启动日志会警告，且执行器开时外部命令优先、失败不回退适配器——路径填错请修路径或关执行器走适配器。Termux/Android 上内置适配器为纯 Go 实现可正常运行，工具健康检查按适配器口径报健康；只有外部二进制受平台限制。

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
- 数据库迁移版本化（版本 + 校验和，可回滚），升级时自动执行。
- 健康检查会真查数据库：DB 不可用时健康接口返回 503，不会假装正常。
- 署名行在「系统配置」页底部。
- 自动任务检查点、预算用量、FOFA 导入记录、知识/PoC 语料与远控会话状态都落 PostgreSQL；运行环境覆盖值单独存数据目录 `runtime-env.json`（`0600`），不回写 `.env`。

### 清除数据库（全部数据清零）

先停掉程序（exe / 服务 / 容器），然后用超级用户连接：

```bash
psql -h 127.0.0.1 -U postgres -d postgres
```

```sql
DROP DATABASE artex;
CREATE DATABASE artex OWNER artex;
```

重启程序会自动建表，回到全新状态。用 `artex` 用户连会提示权限不足（没有建库权限），必须用 `postgres` 超级用户；Termux 上超级用户是 `$(whoami)`，macOS Homebrew 上是你的 macOS 用户名。

## 配置参考（.env 常用项）


完整模板见 `.env.example`（全部变量有注册表登记，含防漂移测试；密钥类变量无默认值）。常用项：

| 变量 | 说明 |
|---|---|
| `ARTEX_PORT` | 访问端口，默认 8787（Docker 基础编排与 prod 覆盖都尊重） |
| `ARTEX_BIND` | 仅 prod 覆盖：管理口绑定地址，默认 `127.0.0.1`（走反代），直曝改 `0.0.0.0` |
| `ARTEX_MEMORY_LIMIT` | 主服务容器内存上限，默认 `4g`（小内存机调小） |
| `POSTGRES_HOST/PORT/USER/PASSWORD/DB/SSLMODE` | 数据库连接（安装脚本自动写，改密码时这里和 `config.json` 要一致） |
| `DEEPSEEK_API_KEY` 等 | 可选。页面里填的 Key 优先；环境变量只作默认配置来源，占位符视为未配置 |
| `ARTEX_NEXT_TOOL_EXEC` | 外部二进制工具执行器 `on`（默认）/ `off`；关掉后内置适配器照常执行 |
| `ARTEX_EMERGENCY_STOP` | 旧路径紧急停止：`on` 时 Bash/自定义工具/MCP/webfetch 被拒绝（NEXT 工具层不经此变量）；默认 `off` |
| `ARTEX_NEXT_TOOL_<工具名>_PATH` | 外部工具二进制路径，见工具系统一节 |
| `ARTEX_NEXT_SCOPE_HOSTS/DOMAINS/CIDRS` | 可选的全局范围信息。任务目标会自动推导，一般不用填 |
| `ARTEX_NEXT_BUDGET_MODE` | 启动默认预算档位：`saver` / `balanced`（默认）/ `max`；站内已保存档位优先 |
| `ARTEX_NEXT_BUDGET_{SAVER,BALANCED}_{TOKENS,OUTPUT,COST}` | 省着跑/正常跑的单任务 Token、单次输出、费用上限，运行环境设置页可热改 |
| `ARTEX_NEXT_AUTOMATION_MAX_TASKS/MAX_TOOLS/MIN_TOOL_INTERVAL_MS` | 自动任务并发与工具间隔，见自动任务控制面 |
| `ARTEX_NEXT_AUTO_PIPELINE` | `off` 关闭自动启动闭环（手动入口不受影响），默认开启 |
| FOFA / Miansha 相关变量 | 在「系统 → 运行环境设置」的 FOFA 资产搜索、Miansha 受管节点分组里查看与修改，密钥只显示已配置/未配置 |

> `.env` 里有真实密码和 Key，**不要提交到仓库、不要截图外发**。截图里露出过数据库密码的，装完请改掉。配置文件写坏（JSON 语法错误、顶层/database 不是对象、已知字段类型错误或文件不可读）且需要读它时程序启动报错；只有同时设置 `ARTEX_PG_DSN` 与 `ARTEX_SKILL_DIR` 覆盖时文件内容才完全不生效，此时启动日志仍会醒目警告。未知/拼错字段会被忽略并在启动日志警告。`ARTEX_PORT` 填错（非 1-65535）会警告并回退 8787，不会误报端口占用。

## 常见问题 FAQ


**Termux 上 browser MCP 显示 0 个工具 / 日志报 `Unsupported platform: android`？**
正常现象：Playwright 不支持 Android，browser MCP 在 Termux 本机起不来，其他功能不受影响。关掉 browser MCP 或改远程 http 模式，详见 [Termux 一节](#-termux-已知限制browser-mcp-工具为-0-个正常现象不用修)。

**双击 exe 闪退 / 打不开？**
新版不会闪退：数据库没配好或端口被占时窗口停住打印原因。先确认 PostgreSQL 在跑、`config.json` / `.env` 里的密码一致、8787 没被占用。

**启动日志有红字 / 橙字？**
橙字一般是 Docker 没开（本地模式不用管）。MCP 浏览器相关提示已降级：启动预初始化、设任务目标后自动启用（Termux 例外，见上）。

**连接测试 401 Authentication Fails？**
Key 不对或没填。去「模型接入」检查激活配置的 Key；管理中心和模型接入是同步的，只改一处即可。

**LLM 管理中心和模型接入对不上？**
已做双向同步：名称、默认模型、激活状态自动跟随，页面 15 秒自动刷新。若还看到旧的 `profile-N` 命名或多余的默认 deepseek，`git pull` 重建到最新版。

**任务建了，三大 AI 没动静？**
看 AI 控制中心「自动下发」列表的状态和错误；确认任务填了目标（URL/IP/域名）、模型接入有激活配置。攻击面降级（degraded）多半是 LLM 没配好。

**工具页显示「未安装」？**
内置适配器不用装；需要外部二进制的工具按[工具路径](#工具系统与工具路径)填 `.env` 后重启。

**`git pull` 提示本地修改会被覆盖？**
`git stash` 后再 `git pull`，拉完 `git stash pop`。

**PowerShell 脚本中文乱码 / 解析错误？**
脚本已带 UTF-8 BOM 修复；拉最新代码。自己改 `.ps1` 时保持 UTF-8 BOM。

**Go 下载依赖失败（proxy.golang.org 连不上）？**
脚本自动检测换镜像；仍失败手动设 `go env -w GOPROXY=https://goproxy.cn,direct` 后重试。

**版本显示 `next-local`？**
本地构建的正常状态。正式版看 [Releases](https://github.com/huocai250/ARTEX-NEXT/releases)（当前 v1.3.0）。

**预算耗尽、任务停在 paused？**
当前档位上限到了：去「执行模式与预算」换档或调高上限，再回任务页点「继续自动推进」，检查点会接着跑，不用重建任务。

**运行环境设置改了没生效？**
看该项标注：热生效项保存即生效；“重启生效”项要保存后点“重启服务”（或手动重启）才应用；只读项由外部部署或站内专用页面管理，页面会写明原因。

**数据删了代码还在 / 删了代码数据还在？**
数据在 PostgreSQL。清数据见[清除数据库](#清除数据库全部数据清零)。

## 开发与 CI


- 后端：`go vet ./...`、`go test ./...`（含 PostgreSQL 真库测试，CI 用 postgres:16 service）。
- 前端：`cd web && npm ci && npx tsc --noEmit && npm test`。
- CI：仓库 `.github/workflows/ci.yml` 定义 push / PR 触发的后端（go vet + go test，带 PG 真库）与前端（tsc + 全量测试）双 job，见仓库 Actions 页（徽章即指向该 workflow）。
- 发布：打 `v*` 标签推送，Release 工作流自动抽取 CHANGELOG 对应段落作为 Release Notes 并发布五平台 zip + SHA256SUMS 并标记 Latest。
- 开发与验收文档在 [`docs/upgrade/`](docs/upgrade/)：最终报告、用户指南、故障排查、验收清单；自检脚本 `deploy/selfcheck.sh` / `deploy/selfcheck.ps1`。

## 安全边界


- 只测你拥有或已获明确授权的目标；执行前由操作者确认目标授权
- 风险等级作标注与排序提示；Scope 作任务范围信息
- 真实凭据最小化处理：Key 只存模型接入一处、不回显、不外传、不硬编码，日志自动脱敏
- 不做隐蔽持久化，不做未授权接管
- 所有结论区分 confirmed / suspected / insufficient，证据锚定，不编造漏洞
- 审计记录：NEXT 工具执行落库、session 事件与开关切换写审计日志（旧路径不经 NEXT 工具审计）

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
    ├── LLM Gateway：多供应商 · 多网关 · 选路 / 熔断 / 故障转移 / 成本统计（llmcore 统一记账）
    ├── Tool Registry：工具注册 · 风险等级标注 · 执行审计
    ├── Automation：自动主链路闭环 · 检查点恢复 · 执行模式与三档预算 · 并发与急停控制
    ├── Corpus / FOFA：知识与 PoC 语料库存 · FOFA 批量检索去重建任务
    ├── Remote / MianSha / Starlink：远控会话 · 受管端点控制台 · 协同轮次与因果边
    ├── 审计：NEXT 工具执行落库 + 调度/session 日志
    └── PostgreSQL：版本化迁移 · 配额与工具审计落库
```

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

**ARTEX-NEXT v1.3.0 · 作者 火柴 (huocai250) · 参考 RuoJi6/ARTEX / huocai250/ARTEX-Pro / panda0x123/artex-ymh / wpsec/ARTEX-Pro · AGPL-3.0**

仅限授权目标使用，违者自负

</div>
