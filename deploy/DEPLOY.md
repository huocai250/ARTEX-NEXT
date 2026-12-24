# ARTEX NEXT 部署（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0）

支持原生、Docker、Docker Compose、混合、分布式五种部署（提示词 §13）。
主服务镜像由本地 NEXT 代码多阶段 build（前端静态导出内嵌 `embedui`），
不用上游镜像 `ruoji6/artex`；打开首页不 404。

## 一步启动（Docker Compose，推荐）
```bash
cp .env.example .env   # 改占位密码；ARTEX_HOST_DATA_DIR 改为本机 ./data 绝对路径
docker compose up -d --build
docker compose ps      # 全部 healthy 后打开 http://localhost:8787
bash deploy/selfcheck.sh   # 一键自检（接线/健康/接口）
```
或用安装脚本（自动补 .env、本地 build 全部镜像含沙箱、等健康检查）：
`./install.sh --docker --yes`。

Compose 文件：
- `docker-compose.yml` 基础：postgres + 主服务（本地 build）+ docker-socket-proxy
  + artex-gateway；`--profile worker` 独立 Worker，`--profile build-sandbox` 构建沙箱镜像。
- `docker-compose.dev.yml` 开发覆盖：PG 端口、前端 `next dev`（`--profile dev-frontend`，:3000）、工具执行关。
- `docker-compose.prod.yml` 生产覆盖：管理口默认只绑回环（反代做 TLS）、日志轮转、自动重启。
  用法：`docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build`（Compose ≥2.24）。

镜像：`Dockerfile`（主服务，linux/amd64+arm64）、`Dockerfile.worker`（Worker 节点）、
`Dockerfile.gateway`（透明网关）、`Dockerfile.sandbox`（工具沙箱）。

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
  Compose 会把 `ARTEX_NEXT_*` / `ARTEX_CLUSTER_TOKEN` 透传进主服务与 Worker。
- LLM：在旧系统 LLM profile 里配供应商与 Key，NEXT 三大 AI 经 llmpool 复用故障转移；无 profile 时规则降级。
- 工具真实执行第九轮默认开（`ARTEX_NEXT_TOOL_EXEC=off` 显式关）+ 填工具 Path，仍受授权范围/审批/CRITICAL 门控；session/探测/发现/egress 同默认开，CRITICAL 仍默认关。

## 升级 / 回滚 / 备份
- Docker：`./update.sh --upgrade`（快照 + 本地重 build + 健康检查，失败自动回滚）；
  或拉新代码后 `docker compose up -d --build`。next 迁移 0001-0007 启动时事务化
  自动应用，校验和防篡改；`ARTEX_NEXT_MIGRATIONS=off` 可跳过 next 迁移。
- 原生：`bash deploy/artex-next.sh update`（备份旧二进制 .old 后重构建重启）。
- 数据备份：`docker compose exec postgres pg_dump -U artex artex > backup.sql`，
  另备份 `./data`（jwt.key 等）与 `.env`；恢复即灌回 dump + 还原 data/ 后重启。

## 安全边界
只测授权范围目标；高风险审批；CRITICAL 默认关；凭据不落明文；日志脱敏；
控制面非 root、沙箱隔离、docker-socket-proxy 最小权限（见 compose 内注释）。
