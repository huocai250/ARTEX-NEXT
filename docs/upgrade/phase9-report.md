# Phase 9 数据与 API 兼容报告

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec · AGPL-3.0
日期：2026-12-24 · 结论：PARTIAL（接线完成并构建通过；真实 PG/LLM 联调阻塞）

## 接线清单
- 迁移：旧 schema.sql 幂等执行不变，其后同一 advisory lock 内事务化应用 next 迁移 0001-0007（新增 0007_compat 备份表+查询索引）；校验和防篡改；备份点 next_migration_backups；down 脚本 0001-0007 齐全，RollbackTo 降序回滚；ARTEX_NEXT_MIGRATIONS=off 关闭开关。只新增 next_ 对象，不改旧 63 表。
- PG 实现：next/pgstore.go 实现 Surface/Advisor/Followup/Intranet/ToolAudit/Quota/Task/Usage/Event 全部接口；配额原子消耗（超限 ErrQuotaExceeded）；凭据只存暴露引用无明文；审计 reason 脱敏。
- 路由：server/next_wire.go 把 /api/next/* 挂入主 mux，同走 requireAuth JWT；Coordinator 注册攻击面/参谋/续跳/内网四 handler，事件落库 Sink；工具内置定义注册，真实执行器需 ARTEX_NEXT_TOOL_EXEC=on 才启用（仍受门控）。
- 查询 API：health/stats/quota/usage/migrations、attack-surface/entries、advisor/records、intranet/topology、tools/executions、next 任务创建/启动/查询（含落库恢复）。无 PG 时查询明确 503 不编造。前端 next-api.ts 已接这些接口。
- 兼容矩阵：audit/database-compatibility.md 与 api-compatibility.md 已更新 Phase 9 落地节；旧约 370 API 零改动。

## 优化点（方向不变）
- 迁移与旧 schema 同锁串行，避免多实例竞态；每条迁移独立事务，失败不留半截。
- Scope/Quota 补 JSON 标签，前端可直接传 hosts/domains/cidrs。
- 工具真实执行默认关，环境变量显式开启，比提示词更保守。

## 测试
- go vet ./next/ ./db/ ./server/ PASS
- go test ./next/ 31/31 PASS（新增 fake DB 迁移/回滚/配额/落库/查询 API 3 项）
- go test ./db/ -run TestApplySchema|TestSchema PASS；./server/ -run TestHealth|TestAuth PASS
- go build ./cmd/artex 成功（52MB）

## 阻塞
- 本机无 PostgreSQL/Docker：真实 PG 迁移/回滚/查询联调未做，fake DB 验证 SQL 路径。
- LLM Client 未接旧 llmpool：三大 AI 规则降级，健康接口如实标注；接线留 Phase 10/11 联调。
- 前端页面仍有 MockNote 占位文案，数据接口已备，页面消费改造未全量。

## Phase 10 建议
跨平台部署：Docker/Compose 含 PG、Windows/Linux/macOS 构建矩阵、工具 Path 按平台配置、真实 PG 冒烟（迁移→回滚→再迁移）、LLM 接 llmpool。
