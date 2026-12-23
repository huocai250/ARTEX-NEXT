# 数据库兼容

作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（同目录上级）。


PostgreSQL为主，SQLite仅流量索引/备份。无版本化迁移：db/schema.sql启动幂等整份执行(CREATE IF NOT EXISTS+ALTER+advisory lock)。表数：ARTEX63、wpsec56、内网版49。内网独有pending_scope/finding_checks/sessions/credentials/tunnels+honeypot列；wpsec独有网络空间/通知/资产拦截/交付报告12表。并集可行但同名表约束与db/db.go逐项核；NEXT建议引入版本化迁移+回滚，保留幂等追加兼容旧库。
