# 数据库兼容

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见同目录 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（2026-12-24 已补齐收录至本目录）。


PostgreSQL为主，SQLite仅流量索引/备份。无版本化迁移：db/schema.sql启动幂等整份执行(CREATE IF NOT EXISTS+ALTER+advisory lock)。表数：ARTEX63、wpsec56、内网版49。内网独有pending_scope/finding_checks/sessions/credentials/tunnels+honeypot列；wpsec独有网络空间/通知/资产拦截/交付报告12表。并集可行但同名表约束与db/db.go逐项核；NEXT建议引入版本化迁移+回滚，保留幂等追加兼容旧库。

## Phase 9 落地（2026-12-24）
- 旧 schema.sql 幂等整份执行保留不变；其后同一 advisory lock 内应用 next_ 版本化迁移 0001-0007（事务化、校验和、备份点 next_migration_backups）。
- 只新增 next_ 前缀表/索引，不改旧 63 表；ARTEX_NEXT_MIGRATIONS=off 可关闭。
- 回滚：down 脚本 0001-0007 齐全，RollbackTo(toVersion) 降序执行并删记录，先记备份点。
- 真实 PG 联调未做（本机无 PG），fake DB 验证 SQL 路径。

## 第二轮（2026-12-24）
- 集群队列落库复用 0009 next_cluster_tasks（Save/Update/Load + 启动 Restore，assigned/running 重置 pending），无新迁移。
- 统一任务映射启动恢复（LoadUnifiedMappings）；紧急停止落库（SaveEmergencyStop）。
- 存量明文 Key 迁移在 db.Open() 启动时真实调用 MigratePlaintextKeys（失败不阻断、打日志）。
- 真实 PG 仍未联调（环境阻塞）。

## 第五轮（2026-12-24）
- 本轮无新迁移、无表结构变更：HIGH 审批复用既有 approvals 绑定字段（risk 列区分 HIGH/CRITICAL，查找按风险下限过滤）。
- 真实 PG 联调仍环境阻塞；迁移 0001-0009 与回滚口径不变。
