# ARTEX NEXT 故障排查文档

作者：火柴(huocai250)  
参考项目：ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec  
许可证：AGPL-3.0

## 1. 先收集这三样

不要一上来反复重启或改配置。先保存：

1. 自检完整输出：`bash deploy/selfcheck.sh` 或 `powershell deploy\selfcheck.ps1`
2. `docker compose ps` 输出
3. `docker compose logs --tail=100` 输出，遮住密码、Token、Key

不要发送 `.env` 原文件。截图遮住 Key、密码、Token 与真实目标敏感信息。

## 2. Docker 未安装或引擎未运行

现象：`docker --version`、`docker compose version` 或 `docker info` 报错；自检前三项红。

处理：Windows/macOS 打开 Docker Desktop，等引擎 running；Linux 确认 Docker 服务已启动且当前用户有权限。三个命令都正常后再启动 Compose。

## 3. `.env` 不存在或仍有占位值

现象：自检提示 `.env` 不存在或还有占位密码；Compose 启动后数据库鉴权失败。

处理：

```bash
cp .env.example .env
```

修改 `POSTGRES_PASSWORD`、`ARTEX_PG_APP_PASSWORD`、`ARTEX_GATEWAY_TOKEN`、`ARTEX_DOCKER_PROXY_TOKEN`、`ARTEX_HOST_DATA_DIR`。两个数据库密码必须不同。不要把 `.env` 提交到 Git。

如果已经用错误密码初始化过 PostgreSQL 数据卷，只改 `.env` 可能仍无法登录。先备份，再由维护者确认是改数据库内密码还是重建数据卷；不要直接删卷。

## 4. Compose 起不来或容器不 healthy

先看：

```bash
docker compose ps
docker compose logs --tail=100
```

常见原因：端口 8787 被占用、`.env` 路径错误、数据库密码不一致、宿主机 data 路径不存在、镜像拉取失败、磁盘或内存不足。处理端口冲突时先确认占用进程，不要盲目改多个端口。镜像拉取失败保留完整错误，区分网络、代理与镜像不存在。

## 5. 主页面打不开

现象：`http://localhost:8787` 连接拒绝或超时，自检主页面红。

检查：主服务容器是否 running/healthy、端口映射是否仍为 8787、本机防火墙或代理是否拦截 localhost。容器未起来时先看日志，不要只刷新浏览器。

## 6. NEXT 健康接口返回 401 或 403

未登录访问 `/api/next/health` 返回 401/403 通常表示接口已挂载且受 JWT 鉴权保护。先登录页面再看 AI 控制中心。若登录后仍 403，保存页面截图、请求路径与同一时间日志，检查账号权限与反向代理是否剥离鉴权头。

## 7. NEXT 健康或查询接口返回 503

503 表示 Store/数据库未接线或未就绪。检查 PostgreSQL 是否 healthy、`ARTEX_NEXT_MIGRATIONS` 是否为 on、主服务日志是否有迁移错误、数据库连接配置是否正确。不要把 503 当成空数据；系统设计就是无 Store 时明确失败、不编造结果。

## 8. 迁移失败或校验和不一致

现象：启动日志出现 migration、checksum、advisory lock 或 `next_schema_migrations` 相关错误。

处理：先停服务并备份数据库。不要手工改已应用迁移文件或删除迁移记录。记录失败版本号与完整错误。临时隔离可设 `ARTEX_NEXT_MIGRATIONS=off` 启动旧系统，但 NEXT 落库与查询会不可用。回滚必须先备份，再由维护者执行 down/RollbackTo。

## 9. 页面数据不更新或为空

前端 MockNote 已清除、八页绑真实查询 API（第十轮逐页核实，登录态全量验收未做）。先区分：

- 健康徽标红：后端或鉴权问题。
- 健康正常但列表为空：可能尚无任务数据，也可能接口返回空或报错被页面明确提示。
- 页面明确报错：保存报错原文，不要把空列表当真实结果。

保存页面截图、浏览器地址、接口状态码与日志。

## 10. LLM 无结果、全部 insufficient 或规则降级

常见原因：旧系统没有激活 profile、Key 错误、模型名错误、BaseURL 不兼容、供应商限流、网络或代理不通。先在 LLM profile 中确认供应商、模型与 Key，再用自有授权目标跑最小任务。无 profile 时系统规则降级，`confidence=insufficient` 是预期行为，不代表发现漏洞。

不要把 Key 粘进任务描述或截图。真实供应商尚未完成端到端联调，连接测试页面正常也不能替代一次真实任务验证。

## 11. Scope 被拒绝或接口返回 403

检查任务 Scope 是否为空、目标是否不在 Scope 内、域名/IP/网段格式是否一致。空 Scope 与越界目标被拒绝是安全门控正常工作。不要扩大到全网绕过；应把 Scope 改成与授权文件一致的最小范围。

HIGH 工具未审批、CRITICAL 未开启也会返回 403。先走审批流程；CRITICAL 默认关闭，不要为验收临时全开。

## 12. 配额返回 429

429 表示该任务或 Agent 配额已用完。先看 AI 控制中心与配额查询，确认是否重复点击、循环续跳或任务配置过小。不要直接改数据库配额；保留任务 ID、Agent 类型与时间，交维护者判断是正常限额还是重复消耗。

## 13. 续跳返回 409 或不生成任务

续跳默认开启（三大 AI 一致）；返回 409 表示已被显式关闭（ARTEX_NEXT_FOLLOWUP=off 或控制中心开关），确认 Scope、证据、审批与深度上限后重新开启。若已开启仍无任务，检查输入是否有任务结果/findings/参谋建议、证据是否可锚定、是否达到深度上限、指纹是否与历史重复、配额是否耗尽。

## 14. 工具 unavailable 或执行返回 503

内置工具默认未安装，Path 为空时 unavailable 正常。真实执行第九轮起默认开，`ARTEX_NEXT_TOOL_EXEC=off` 可显式关。

工具 Path 由 `next/tool_paths.go` 解析全部 `ARTEX_NEXT_TOOL_<工具名>_PATH`、主服务启动时消费；填写后健康状态仍 unavailable 时先核路径在容器内是否存在/可执行。不要绕过 Tool Registry 直接在页面或任务里拼 shell 命令。

## 15. 参数或证据返回 400

400 常见于未知参数、必填缺失、类型错误、枚举/正则不符、疑似 shell 注入字符、目标 flag 注入、无证据引用。按接口错误信息逐项修正。不要把整段 shell 命令塞进单个参数；工具执行使用 argv 数组，不走 shell 拼接。

## 16. 未注册工具返回 404

检查工具名拼写与工具页列表。参谋或续跳建议了未注册工具时会被拒绝，这是防幻觉门控。不要临时把任意命令注册成低风险工具。

## 17. 原生构建失败

确认 Go 版本满足 `go.mod`，构建输出目录可写，磁盘空间足够。Linux/macOS 用 `bash deploy/build-matrix.sh`，Windows 用 `powershell deploy\build-matrix.ps1`。交叉编译通过不等于原生运行通过；运行仍需要 PostgreSQL、`.env`、沙箱与网关配置。

## 18. 数据库备份失败

确认 PostgreSQL 容器运行中，用户名与数据库名与 `.env` 一致：

```bash
docker compose exec postgres pg_dump -U artex artex > backup.sql
```

备份文件大小为 0 不算成功。升级、回滚、删卷前必须先确认备份可读。

## 19. 什么时候停下来找维护者

出现以下情况不要继续试：迁移校验和不一致、数据库鉴权反复失败、需要删数据卷、真实工具要开启 CRITICAL、Scope 与授权不一致、日志出现凭据明文、Compose 需要改安全相关挂载或权限。保存自检输出、脱敏截图、日志与复现步骤后交维护者。

## 20. Termux / android-arm64 前端构建失败

Turbopack 不支持 Termux/android-arm64。构建脚本 `web/scripts/build-static.mjs` 会自动 fallback 到 `--webpack`；也可手动强制：`NEXT_BUILD_WEBPACK=1` 或给脚本传 `--webpack`。看到 webpack 构建日志属预期行为，不是故障。仍失败时保存完整构建日志与 Node 版本。
