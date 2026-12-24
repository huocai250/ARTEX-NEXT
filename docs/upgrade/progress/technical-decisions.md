# technical-decisions.md

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考项目：ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec · 许可证：AGPL-3.0

> 状态口径（2026-12-24 文档修正轮）：本轮补完项标“修复中/待验证”，待主对话终核；真实 PG/Docker/LLM/工具联调为环境阻塞。不虚报完成。

- ARTEX 为唯一主基线；ARTEX-Pro 三大 AI 只作原型，按 V4.0 重写；内网版与 wpsec 不整仓覆盖。
- 整体 AGPL-3.0，保留作者火柴(huocai250)与参考项目标注；LICENSE 已补版权行。
- 新代码独立 `next/` 包，Coordinator 统一调度，证据锚定、配额落库、规则降级不编造。
- Scope 在工具执行层校验；空 Scope 全拒；HIGH+ 审批；CRITICAL 默认关；参谋只建议，续跳只生成待审批任务；横向/session/tunnel/egress/discovery 默认关、显式开启+审批+审计（补完，接线待终核）。
- Key 只经环境变量名或旧系统 profile，不硬编码、不回显明文；凭据审计不收集明文。
- 旧 schema 与旧 API 保留；NEXT 迁移 0001–0009 版本化、校验和、备份点与 down 回滚。
- 工具 argv 数组执行、防注入、被拒审计；真实执行默认关；Path 经 ARTEX_NEXT_TOOL_*_PATH（tool_paths.go 解析，接线待终核）。
- Termux/android-arm64 前端构建自动 fallback --webpack（web/scripts/build-static.mjs）。
- Phase 12 只放行 `.gitignore` 的 `docs/upgrade/`，生成物与本地 `.env` 不进待推送集。
