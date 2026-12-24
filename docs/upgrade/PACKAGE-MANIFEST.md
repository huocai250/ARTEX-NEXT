# ARTEX NEXT 完整源码与待推送文件清单

作者：火柴(huocai250)  
参考项目：ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec  
许可证：AGPL-3.0  
日期：2026-12-24

## 结论

- 原待推送增量文件集：`~/workspace/artex-next/publish/`，共 **116 个文件**（含本清单旧版），总字节数 641545 bytes（2026-12-24 复核）。
- 2026-12-24 补完轮新增收录 19 个文件（见“补完轮新增收录”），应收录总数 **135 个文件**；publish/ 实际仍为 116 个，待主对话重组文件集并终核，本轮未推送、未改 publish/。
- 该文件集是覆盖 ARTEX 基线的 NEXT 增量与修改文件，不是脱离基线单独运行的完整仓库。完整源码 = ARTEX 基线工作树 `~/workspace/artex-next/work/` 中排除生成物后的全部文件；推送时必须确认目标仓库已含完整基线，或先合并基线再覆盖本增量集。
- 推送口径（2026-12-24 第十轮核对仓库记录）：完整源码已推送——`huocai250/ARTEX-NEXT` 含 2026-12-23T23:22Z 的 `full source batch 0–4` 五个提交（完整源码 1034 文件记录）及后续 release workflow 提交（核对时 HEAD `394bba5`）；`publish/` 116 文件增量集未推送，其后各修复轮（含第十轮）改动只在本地 `work/`、未推送。推送增量时以仓库现 HEAD 为基线合并，不再按「完整基线未进仓」处理。本轮不推送、未改 `publish/`。

## 分类计数

| 顶层路径 | 文件数 |
|---|---:|
| `.env.example` | 1 |
| `.gitignore` | 1 |
| `LICENSE` | 1 |
| `README.md` | 1 |
| `agent` | 1 |
| `db` | 1 |
| `deploy` | 8 |
| `docs` | 35（补完轮 +4，应为 39） |
| `next` | 44（补完轮 +14，应为 58） |
| `prompts` | 8 |
| `server` | 3 |
| `web` | 12（补完轮 +1，应为 13） |

## 与 ARTEX 基线差异

- 删除文件：0。
- 修改基线文件：`.env.example`、`agent/side_questions_test.go`、`db/db.go`、`server/server.go`、`web/src/i18n/messages.ts`、`web/src/navigation/sidebar/sidebar-items.ts`；Phase 12 另修改 `.gitignore` 放行 `docs/upgrade/`。
- 新增：`next/` 全部源码/测试/迁移与 down 脚本、`prompts/` 八模板、`server/next_wire.go`、`server/next_llm.go`、Web 八页与共享组件/API client、`deploy/`、`docs/upgrade/` 全部审计/阶段/进度/最终/使用/排查/验收文档。
- README 为 ARTEX NEXT 专用说明，进度表为 PARTIAL 口径（不全 ✅）；LICENSE 为 AGPL-3.0 并已补版权行（火柴 huocai250）。
- 排除：`web/node_modules/`、`web/.next/`、`web/out/`、`web/tsconfig.tsbuildinfo`、`web/next-env.d.ts`、构建二进制、本地 `.env`、数据库与运行时密钥。

## 完整源码组成

- ARTEX 基线：Go 后端、旧 API、旧数据库 schema、Next.js 前端、Docker/Compose、沙箱与网关等完整文件。
- NEXT 增量：本清单所列 116 个待推送文件覆盖到基线同路径。
- 若目标仓库只有此前分阶段推送的增量而没有完整基线，不能直接 `docker compose up -d`；必须先补齐基线。验收清单中的 clone 后文件检查就是为发现这一问题。

## 待推送文件逐项清单

- `.env.example`
- `.gitignore`
- `LICENSE`
- `README.md`
- `agent/side_questions_test.go`
- `db/db.go`
- `deploy/DEPLOY.md`
- `deploy/build-matrix.ps1`
- `deploy/build-matrix.sh`
- `deploy/install.ps1`
- `deploy/install.sh`
- `deploy/selfcheck.ps1`
- `deploy/selfcheck.sh`
- `deploy/tool-paths.md`
- `docs/upgrade/FINAL-REPORT.md`
- `docs/upgrade/PACKAGE-MANIFEST.md`
- `docs/upgrade/TROUBLESHOOTING.md`
- `docs/upgrade/USER-GUIDE.md`
- `docs/upgrade/acceptance-checklist.md`
- `docs/upgrade/audit/api-compatibility.md`
- `docs/upgrade/audit/architecture-map.md`
- `docs/upgrade/audit/code-trace-report.md`
- `docs/upgrade/audit/database-compatibility.md`
- `docs/upgrade/audit/dependency-analysis.md`
- `docs/upgrade/audit/feature-matrix.md`
- `docs/upgrade/audit/license-review.md`
- `docs/upgrade/audit/migration-decisions.md`
- `docs/upgrade/audit/phase0-environment.md`
- `docs/upgrade/audit/repository-inventory.md`
- `docs/upgrade/audit/security-review.md`
- `docs/upgrade/phase10-report.md`
- `docs/upgrade/phase11-report.md`
- `docs/upgrade/phase2-report.md`
- `docs/upgrade/phase3-report.md`
- `docs/upgrade/phase4-report.md`
- `docs/upgrade/phase5-report.md`
- `docs/upgrade/phase6-report.md`
- `docs/upgrade/phase7-report.md`
- `docs/upgrade/phase8-report.md`
- `docs/upgrade/phase9-report.md`
- `docs/upgrade/progress/changed-files.md`
- `docs/upgrade/progress/completed-tasks.md`
- `docs/upgrade/progress/current-status.md`
- `docs/upgrade/progress/known-issues.md`
- `docs/upgrade/progress/next-steps.md`
- `docs/upgrade/progress/pending-tasks.md`
- `docs/upgrade/progress/technical-decisions.md`
- `docs/upgrade/progress/test-results.md`
- `docs/upgrade/progress/token-usage.md`
- `next/advisor.go`
- `next/advisor_api.go`
- `next/advisor_test.go`
- `next/align.go`
- `next/align_test.go`
- `next/attack_surface.go`
- `next/attack_surface_api.go`
- `next/attack_surface_test.go`
- `next/coordinator.go`
- `next/followup.go`
- `next/followup_api.go`
- `next/followup_test.go`
- `next/intranet.go`
- `next/intranet_api.go`
- `next/intranet_test.go`
- `next/llm.go`
- `next/log_usage.go`
- `next/migrate.go`
- `next/migrations/0001_next_foundation.sql`
- `next/migrations/0002_attack_surface.sql`
- `next/migrations/0003_advisor.sql`
- `next/migrations/0004_followup.sql`
- `next/migrations/0005_intranet.sql`
- `next/migrations/0006_tools.sql`
- `next/migrations/0007_compat.sql`
- `next/migrations/down/0001_next_foundation.sql`
- `next/migrations/down/0002_attack_surface.sql`
- `next/migrations/down/0003_advisor.sql`
- `next/migrations/down/0004_followup.sql`
- `next/migrations/down/0005_intranet.sql`
- `next/migrations/down/0006_tools.sql`
- `next/migrations/down/0007_compat.sql`
- `next/next.go`
- `next/next_test.go`
- `next/pgstore.go`
- `next/pgstore_test.go`
- `next/prompt.go`
- `next/query_api.go`
- `next/registry.go`
- `next/task.go`
- `next/tool.go`
- `next/tool_api.go`
- `next/tool_system.go`
- `next/tool_system_test.go`
- `prompts/attack_surface.md`
- `prompts/continuation.md`
- `prompts/evidence.md`
- `prompts/intranet.md`
- `prompts/report.md`
- `prompts/review.md`
- `prompts/strategy.md`
- `prompts/system.md`
- `server/next_llm.go`
- `server/next_wire.go`
- `server/server.go`
- `web/src/app/(main)/next/advisor/page.tsx`
- `web/src/app/(main)/next/ai/page.tsx`
- `web/src/app/(main)/next/attack-surface/page.tsx`
- `web/src/app/(main)/next/followup/page.tsx`
- `web/src/app/(main)/next/intranet/page.tsx`
- `web/src/app/(main)/next/llm/page.tsx`
- `web/src/app/(main)/next/task/page.tsx`
- `web/src/app/(main)/next/tools/page.tsx`
- `web/src/components/next/next-ui.tsx`
- `web/src/i18n/messages.ts`
- `web/src/lib/next-api.ts`
- `web/src/navigation/sidebar/sidebar-items.ts`

## 补完轮新增收录（2026-12-24，修复中/待验证）

- `next/cluster.go`
- `next/cluster_test.go`
- `next/discovery.go`
- `next/discovery_test.go`
- `next/egress.go`
- `next/egress_test.go`
- `next/session_tunnel.go`
- `next/session_tunnel_test.go`
- `next/stream.go`
- `next/stream_test.go`
- `next/tool_paths.go`
- `next/tool_paths_test.go`
- `next/trace_log.go`
- `next/trace_log_test.go`
- `docs/upgrade/audit/audit-notes-main.md`
- `docs/upgrade/audit/audit-notes-pro.md`
- `docs/upgrade/audit/audit-notes-refs.md`
- `docs/upgrade/vuln-scan-20261224.md`
- `web/scripts/build-static.mjs`

## 推送前检查

- [ ] 用户已审批推送。
- [ ] 目标仓库完整基线状态已确认。
- [ ] 无 `.env`、真实 Key、密码、Token、数据库或二进制生成物。
- [ ] README 进度为 PARTIAL 口径，LICENSE 为 AGPL-3.0 且含版权行，作者与参考项目标注保留。
- [ ] publish/ 已重组收录补完轮 19 个文件（应收录 135 个），并与本清单逐项对齐。
- [ ] 推送后按验收清单实跑 Docker/PG/LLM/三大 AI。
