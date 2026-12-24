# changed-files.md

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考项目：ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec · 许可证：AGPL-3.0

> 状态口径（2026-12-24 文档修正轮）：本轮补完项标“修复中/待验证”，待主对话终核；真实 PG/Docker/LLM/工具联调为环境阻塞。不虚报完成。

- 新增：`next/`（含本轮补完 stream/trace_log/egress/cluster/discovery/session_tunnel/tool_paths 及各自测试）、`prompts/`、`server/next_wire.go`、`server/next_llm.go`、`deploy/`、`docs/upgrade/`（含 audit/audit-notes-*.md 证据、vuln-scan-20261224.md）。
- 新增前端：`web/src/app/(main)/next/` 八页、`web/src/components/next/next-ui.tsx`、`web/src/lib/next-api.ts`、`web/scripts/build-static.mjs`（Termux/android-arm64 自动 --webpack fallback）。
- 修改基线：`.env.example`、`agent/side_questions_test.go`、`db/db.go`、`server/server.go`、`web/src/i18n/messages.ts`、`web/src/navigation/sidebar/sidebar-items.ts`、`.gitignore`（仅放行 docs/upgrade）、`README.md`（进度口径 PARTIAL）、`LICENSE`（补版权行）。
- 删除：无。
- 排除生成物：`web/node_modules/`、`web/.next/`、`web/out/`、tsbuildinfo、next-env、二进制、本地 `.env`。
- 完整清单见 `docs/upgrade/PACKAGE-MANIFEST.md`（含补完文件；publish/ 实际文件集待主对话重组终核）。
