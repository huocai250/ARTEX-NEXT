# next-steps.md

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考项目：ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec · 许可证：AGPL-3.0

> 状态口径（2026-12-24 文档修正轮）：本轮补完项标“修复中/待验证”，待主对话终核；真实 PG/Docker/LLM/工具联调为环境阻塞。不虚报完成。

1. 主对话终核补完项接线（tool_paths 消费、stream/egress/cluster/discovery/session_tunnel 挂载、前端绑定），确认完整基线与增量文件集的合并方式。推送口径（2026-12-24 第十轮核对仓库记录）：完整源码已推送（full source batch 0–4，1034 文件记录，HEAD `394bba5`）；publish/ 116 文件增量集未推送，各修复轮改动只在本地 work/。本轮不推送、未改 publish/。
2. 按 `docs/upgrade/acceptance-checklist.md` 在部署环境实跑自检、Compose、PG、LLM 与三大 AI（解除环境阻塞）。
3. 根据红项修复；全仓重跑 `go test ./...` 与 govulncheck `./...`，在可直连环境跑 npm audit。
