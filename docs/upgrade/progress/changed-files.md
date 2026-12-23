# changed-files.md

作者：火柴(huocai250)

- 新增：`next/`、`prompts/`、`server/next_wire.go`、`server/next_llm.go`、`deploy/`、`docs/upgrade/`。
- 新增前端：`web/src/app/(main)/next/` 八页、`web/src/components/next/next-ui.tsx`、`web/src/lib/next-api.ts`。
- 修改基线：`.env.example`、`agent/side_questions_test.go`、`db/db.go`、`server/server.go`、`web/src/i18n/messages.ts`、`web/src/navigation/sidebar/sidebar-items.ts`、`.gitignore`（仅放行 docs/upgrade）。
- 删除：无。
- 排除生成物：`web/node_modules/`、`web/.next/`、`web/out/`、tsbuildinfo、next-env、二进制、本地 `.env`。
- 完整待推送清单见 `docs/upgrade/PACKAGE-MANIFEST.md`。
