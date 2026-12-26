# ARTEX NEXT 部署（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0）

支持原生、Docker、Docker Compose、混合、分布式五种部署（提示词 §13）。
主服务镜像由本地 NEXT 代码多阶段 build（前端静态导出内嵌 `embedui`），
不用上游镜像 `ruoji6/artex`；打开首页不 404。

## 部署入口（唯一口径，不要混用）

| 入口 | 用途 | 说明 |
|---|---|---|
| `./install.sh`（Linux/macOS/Termux）/ `deploy\install.ps1`（Windows） | **推荐安装入口** | 交互选 Docker 部署或本地编译，自动写 `.env`/`config.json` |
| `docker compose up -d --build` | Docker 手动部署 | 与 `install.sh` 选 Docker 等价，只是 `.env` 要自己从 `.env.example` 改 |
| `./install.sh --local` / 原生二进制 | 本地编译部署 | 需自备 PostgreSQL；`deploy/artex-next.sh` 管生命周期 |
| `deploy/install.sh` | 旧兼容入口 | 等价 `deploy/artex-next.sh install`（原生），**不是**根目录 `install.sh`，新部署别用它选 Docker |
| `build.sh` / `deploy/build-matrix.sh` | 只构建 | 产二进制/zip，不部署、不写配置（Release 工作流也走 `build.sh`） |
| `./update.sh --upgrade` | 只升级 | 已部署后升级/回滚，新装不要用它代替安装 |
| `start.sh` / `dev.sh` | 只启动/开发 | `start.sh` 守护拉起已装好的二进制；`dev.sh` 本地开发（后端+前端热更新） |

## 一步启动（Docker Compose，推荐）
```bash
cp .env.example .env   # 改占位密码；ARTEX_HOST_DATA_DIR 改为本机 ./data 绝对路径
docker compose up -d --build
docker compose ps      # 全部 healthy 后打开 http://localhost:8787
bash deploy/selfcheck.sh   # 一键自检（接线/健康/接口）
```
或用安装脚本（自动补 .env、本地 build 全部镜像含沙箱、等健康检查）：
`./install.sh --docker --yes`。

## 镜像与 Compose 文件

四个 Dockerfile 是分工、不是四选一；三个 compose 是「基础 + 覆盖层」、不是三套独立部署：

Compose 文件：
- `docker-compose.yml` **唯一基础编排**：postgres + 主服务（本地 build）+ docker-socket-proxy
  + artex-gateway；`--profile worker` 独立 Worker，`--profile build-sandbox` 构建沙箱镜像。
- `docker-compose.dev.yml` 开发覆盖（须与基础一起 `-f`）：PG 端口、前端 `next dev`
  （`--profile dev-frontend`，:3000）、沙箱透明网关默认关；工具真实执行默认开
  （`.env` 设 `ARTEX_NEXT_TOOL_EXEC=off` 可关），与基础编排同口径。
- `docker-compose.prod.yml` 生产覆盖（须与基础一起 `-f`）：管理口默认只绑回环
  （`ARTEX_BIND`，反代做 TLS）、宿主机端口尊重 `ARTEX_PORT`（默认 8787）、日志轮转、自动重启。
  用法：`docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build`（Compose ≥2.24）。
- 原 `docker-compose.bench.yml` 已删除：它引用的 `Dockerfile.bench` 与 `bench/.env.example`
  在本仓库不存在，测评/基准直接用基础编排（需要时再单独补 bench 镜像，不要引用不存在的文件）。

镜像：`Dockerfile`（主服务，linux/amd64+arm64）、`Dockerfile.worker`（Worker 节点）、
`Dockerfile.gateway`（透明网关）、`Dockerfile.sandbox`（工具沙箱，镜像名默认
`artex-next-sandbox:latest`，与 `.env` 的 `ARTEX_SANDBOX_IMAGE` 一致）。

## 原生部署（三平台）
先构建内嵌前端的二进制矩阵，再用生命周期脚本管理：
```bash
bash deploy/build-matrix.sh                 # Linux/macOS：6 目标，全部 embedui
bash deploy/artex-next.sh env-check
bash deploy/artex-next.sh install           # 装二进制 + .env，并提示服务安装法
bash deploy/artex-next.sh start|stop|restart|status|update|uninstall [--purge]
```
```powershell
powershell deploy\build-matrix.ps1          # Windows
powershell deploy\artex-next.ps1 install
powershell deploy\artex-next.ps1 start     # stop/restart/status/update/uninstall/env-check
deploy\artex-next.bat start                # bat 入口同上
```
原生部署需自备 PostgreSQL 并在 `config.json` 配连接（或 `./install.sh --local` 交互生成），
或只用 Docker 起 PG。平台支持：Windows 10/11/Server 2019+、Ubuntu/Debian/Kali/Rocky/
Alma/Fedora/openSUSE、macOS Intel/Apple Silicon，amd64+arm64；第三方工具在某平台
不可用时 Health 报 unavailable，不假装兼容（见 `deploy/tool-paths.md`）。

后台服务：
- Linux systemd：`deploy/systemd/artex-next.service`（改路径/User 后 cp 到 /etc/systemd/system/）。
- macOS launchd：`deploy/macos/com.artex.next.plist`（改路径后 cp 到 ~/Library/LaunchAgents/）。
- Windows 服务：管理员 `powershell deploy\windows\install-service.ps1 install`
  （有 NSSM 装真服务，无 NSSM 退开机计划任务，脚本会明说）。

Termux / android-arm64：前端构建自动 `--webpack`（`deploy/build-frontend.sh`
事前检测 + 失败清缓存重试），`install.sh --local` / `update.sh --local` /
`build.sh` / `build-matrix.sh` 均已接，不用再手动改 `package.json`。

## 混合 / 分布式
见 `deploy/HYBRID-DISTRIBUTED.md`：独立 Worker、远程节点注册/心跳/分发、
多 Worker 扩容、集中日志/审计与高可用数据库的预留方式。

## 配置
- `.env` 见 `.env.example`：数据库、沙箱、NEXT 开关（迁移/工具执行）、工具 Path、集群令牌。
  `.env.example` 的变量 Compose 全部透传进主服务（NEXT 相关项同时进 Worker），
  含 10 个 `ARTEX_NEXT_TOOL_*_PATH` 工具路径；改 `.env` 后 `docker compose up -d` 重建容器生效。
- 端口/内存默认值（全仓同口径）：访问端口 `ARTEX_PORT=8787`（基础与 prod 覆盖都尊重，
  代理口固定 8788）；主服务内存 `ARTEX_MEMORY_LIMIT=4g`（`mem_limit` 与 `memswap_limit`
  同值，小内存机在 `.env` 调小）；PostgreSQL 默认端口 5432（`config.example.json` 同）。
- LLM：在旧系统 LLM profile 里配供应商与 Key，NEXT 三大 AI 经 llmpool 复用故障转移；无 profile 时规则降级。
- 工具真实执行默认开（`ARTEX_NEXT_TOOL_EXEC=off` 显式关）+ 填工具 Path；执行不设审批/风险/Scope 门控，提交后直接运行。session/探测/发现/egress 同默认开。

## 升级 / 回滚 / 备份
- Docker：`./update.sh --upgrade`（快照 + 本地重 build + 健康检查，失败自动回滚）；
  或拉新代码后 `docker compose up -d --build`。next 迁移 0001-0007 启动时事务化
  自动应用，校验和防篡改；`ARTEX_NEXT_MIGRATIONS=off` 可跳过 next 迁移。
- 原生：`bash deploy/artex-next.sh update`（备份旧二进制 .old 后重构建重启）。
- 数据备份：`docker compose exec postgres pg_dump -U artex artex > backup.sql`，
  另备份 `./data`（jwt.key 等）与 `.env`；恢复即灌回 dump + 还原 data/ 后重启。

## 安全边界
只测已获授权的目标，执行前由操作者确认授权（系统不设审批/范围门控）；凭据不落明文；日志脱敏；
控制面非 root、沙箱隔离、docker-socket-proxy 最小权限（见 compose 内注释）。
