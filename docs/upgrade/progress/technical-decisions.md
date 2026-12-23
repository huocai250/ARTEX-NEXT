# technical-decisions.md

作者：火柴(huocai250)

- ARTEX 为唯一主基线；ARTEX-Pro 三大 AI 只作原型，按 V4.0 重写；内网版与 wpsec 不整仓覆盖。
- 整体 AGPL-3.0，保留作者火柴(huocai250)与参考项目标注。
- 新代码独立 `next/` 包，Coordinator 统一调度，证据锚定、配额落库、规则降级不编造。
- Scope 在工具执行层校验；空 Scope 全拒；HIGH+ 审批；CRITICAL 默认关；参谋只建议，续跳只生成待审批任务，内网只分析。
- Key 只经环境变量名或旧系统 profile，不硬编码、不回显明文；凭据审计不收集明文。
- 旧 schema 与旧 API 保留；NEXT 迁移 0001–0007 版本化、校验和、备份点与 down 回滚。
- 工具 argv 数组执行、防注入、被拒审计；真实执行默认关。
- Phase 12 只放行 `.gitignore` 的 `docs/upgrade/`，生成物与本地 `.env` 不进待推送集。
