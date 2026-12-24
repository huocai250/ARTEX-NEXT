# pending-tasks.md

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考项目：ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec · 许可证：AGPL-3.0

> 状态口径（2026-12-24 文档修正轮）：本轮补完项标“修复中/待验证”，待主对话终核；真实 PG/Docker/LLM/工具联调为环境阻塞。不虚报完成。

- 主对话终核：补完项接线、publish/ 文件集重组。推送口径（2026-12-24 第十轮核对仓库记录）：完整源码已推送（full source batch 0–4，1034 文件记录，HEAD `394bba5`）；publish/ 116 文件增量集未推送，各修复轮改动只在本地 work/。本轮不推送、未改 publish/。
- 【环境阻塞】用户部署环境验收：Docker Compose、真实 PostgreSQL 迁移/回滚、LLM profile/Key、三大 AI 实跑、真实工具逐个验收。
- 前端八页登录态与数据绑定全量验收。
- 真实环境补跑 server/traffic 剩余测试、全仓 govulncheck、npm audit、三平台原生运行。
- egress 的 TLS SNI/WAF 降噪/批准档案未迁移，如需补齐另行排期。
