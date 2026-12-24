# ARTEX NEXT 验收清单（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro，AGPL-3.0）

照着从上往下点。每步写了「看到什么算对」和「不对截哪」。全程只测你自己授权的目标。

## 0. 先跑一键自检（装完后任意时刻可跑）

- Linux/macOS：`bash deploy/selfcheck.sh`
- Windows PowerShell：`powershell deploy\selfcheck.ps1`
- 看到：每行前面是 `[绿]` 或 `[红]`，最后一行汇总。红的把整段输出截图发我。

## 1. 装 Docker

- Windows/macOS：装 Docker Desktop，打开它，等左下角变绿（Engine running）。
- Linux：`docker --version` 和 `docker compose version` 都能输出版本号。
- 算对：两个命令都有版本号。截：命令报错的完整输出。

## 2. 拉代码

```bash
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
```

- 算对：目录里有 `docker-compose.yml`、`.env.example`、`deploy/`。
- 注意：推送口径（2026-12-24 第十轮核对仓库记录）：完整源码已推送——`huocai250/ARTEX-NEXT` 含 2026-12-23T23:22Z 的 `full source batch 0–4` 五个提交（完整源码 1034 文件记录）及后续 release workflow 提交（核对时 HEAD `394bba5`）；`publish/` 116 文件增量集未推送，其后各修复轮（含第十轮）改动只在本地 `work/`、未推送。推送增量时以仓库现 HEAD 为基线合并，不再按「完整基线未进仓」处理。本轮不推送、未改 `publish/`。增量推送确认后以仓库为准；缺文件先截图问我，别自己找别的版本。补完文件（stream/trace_log/egress/cluster/discovery/session_tunnel/tool_paths 等）应在 `next/` 下，清单见 PACKAGE-MANIFEST.md。

## 3. 填 .env

```bash
cp .env.example .env
```

打开 `.env`，至少改这几处（占位值必须换掉）：

- `POSTGRES_PASSWORD`：改成你自己的强密码
- `ARTEX_PG_APP_PASSWORD`：改成另一个强密码（和上面不同）
- LLM Key 三选一填：`ANTHROPIC_API_KEY` / `OPENAI_API_KEY` / `GEMINI_API_KEY`，或留空进页面再配
- `ARTEX_NEXT_TOOL_EXEC`：第九轮默认开（仍受 Scope/审批门控）；验收环境收紧时设 `=off`
- 工具 Path（`ARTEX_NEXT_TOOL_<工具名>_PATH`，主服务启动消费）与续跳/discovery/egress/session-tunnel/cluster 开关已接线；验收环境收紧时逐项设 `=off`

- 算对：`.env` 里没有 `change-me` 之类占位字样。截：不要截 .env 内容发任何人（有密码），只截文件名列表。

## 4. 启动

```bash
docker compose up -d
docker compose ps
```

- 算对：`postgres` 和主服务状态都是 `healthy` 或 `running`，端口 8787 在监听。
- 不对：`docker compose logs --tail=100` 把最后 100 行截图（注意遮住密码行）。

## 5. 打开页面

浏览器开 `http://localhost:8787`

- 算对：能看到登录/初始化页；按页面提示建管理员账号后进仪表盘。
- 左侧栏有「ARTEX NEXT」分组：AI 控制中心、攻击面、参谋、续跳、内网、LLM 管理、工具。
- 不对：截浏览器报错页 + `docker compose ps` 输出。

## 6. 填 LLM Key（第 3 步没填的话）

进 LLM 管理页 → 新建 Provider/Profile → 填供应商、模型、Key（页面只存环境变量名/配置，不回显明文）→ 点连接测试。

- 算对：连接测试成功，AI 控制中心三大 AI 健康徽标变绿。
- 不对：截连接测试的报错信息（遮住 Key）。

## 7. 跑三大 AI（用你自己的授权目标，如本地靶场/自有站点）

1. 建任务：填目标 + 授权范围（Scope 必填，空范围会被系统拒绝，这是对的）。
2. 攻击面：跑一次，看条目列表——每条结论带证据，置信度分 confirmed/suspected/insufficient。
3. 参谋：看五类建议（规划/风险/工具/调度/假设），HIGH 以上工具建议应显示「待审批」。
4. 续跳：默认开（可显式关闭），看生成的后续任务——应全部是待审批，不会直接执行。
5. 内网页：看拓扑图和攻击路径，路径应标注 theoretical/confirmed-config，不会写「已验证」。
6. 工具页：10 个内置工具定义+健康状态，未装的显示 unavailable 是正常的。

- 算对：以上每步有结果或明确的降级提示（无 Key 时规则降级、confidence=insufficient，不编造漏洞）。前端八页应显示真实接口数据或明确报错，不应再有 MockNote；流式/Tool Calling/egress/cluster/discovery/session-tunnel 已接主链路（httptest/mock 级，第十轮 H3 核实），真实环境验收仍按本清单逐项实跑。
- Termux/android-arm64 构建前端：自动 fallback `--webpack`（或 `NEXT_BUILD_WEBPACK=1` 强制），看到 webpack 日志算对。
- 不对：截出问题那页 + 浏览器地址栏 + 同时间 `docker compose logs --tail=50`。

## 8. 安全红线抽查（可选，2 分钟）

- Scope 留空提交任务 → 应被拒绝。
- 目标填范围外地址 → 应被拒绝（403）。
- CRITICAL 工具（如 lateral_validation）→ 应显示默认关闭，无法直接执行。

三条都拒绝 = 门控正常。

## 9. 关机与备份

```bash
docker compose exec postgres pg_dump -U artex artex > backup.sql
docker compose down
```

- 算对：`backup.sql` 文件大小不为 0。

## 出问题发我什么

1. 自检脚本完整输出
2. 出问题那步的截图（遮密码/Key）
3. `docker compose logs --tail=100`（遮密码行）

别发 .env 原文件。
