# 功能矩阵

作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（同目录上级）。


| 功能 | ARTEX | Pro | 内网版 | wpsec | 迁移决策 |
|---|---|---|---|---|---|
| 自主渗透循环Planner/Worker | 有 | 有 | 有(旧) | 有 | 基线保留 |
| 自动攻击面 | 无 | 有(薄) | 无 | 无 | 适配重写(见code-trace) |
| 自动参谋 | 无 | 有(浅) | 无 | 无 | 适配重写 |
| 自动续跳 | 无 | 有(最浅,默认关) | 无 | 无 | 适配重写 |
| 内网honeydetect/recon | 无 | 无 | 有 | 无 | 直接移植(低) |
| session/tunnel | 无 | 无 | 有 | 无 | 分期移植(高,授权门控) |
| egress代理 | gateway线 | 无 | 部分 | 有1060行 | 三方裁决 |
| notify/网络空间/交付报告 | 部分 | 有 | 无 | 有 | 按需适配 |
| gateway/internal沙箱网关 | 有 | 无 | 无 | 无 | 基线保留 |
| MCP双向/Skills | 有 | 有 | 有 | 有 | 基线保留 |
| 凭据库/pending_scope | 无 | 无 | 有 | 无 | 适配(最小化采集) |
