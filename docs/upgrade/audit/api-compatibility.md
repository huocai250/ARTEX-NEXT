# API兼容

作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（同目录上级）。


ARTEX约370处HandleFunc，/api下tasks/exploration/intercept/llm/agents/assets/traffic/proxy/sandbox/mcp/notify等，SSE实时流，JWT(bcrypt)+Basic+API Token。内网版独有约30条(sessions/tunnels/stage/gate/auto-allow/auth refresh)；wpsec/Pro独有约46-50条，wpsec多GET /api/audit少4条asset-candidates。三大AI无独立API(仅settings开关)。NEXT须保旧路由、新增/version化新域、统一错误码与scope校验在工具执行层。

## Phase 9 落地（2026-12-24）
- 旧约 370 API 路由零改动；新增 /api/next/* 挂入同一 mux，同走 requireAuth JWT（无免鉴权入口）。
- 兼容矩阵：旧 tasks/assets/llm/agents/traffic 等保持原路径/方法/响应；next 域独立命名空间，不覆盖旧路径。
- 新增查询：GET /api/next/{health,stats,quota,usage,migrations}、attack-surface/entries、advisor/records、intranet/topology、tools/executions；任务 POST /api/next/tasks、POST /api/next/tasks/{id}/start、GET /api/next/tasks/{id}。
- 错误码沿用 next 既有映射：越界/CRITICAL/未审批 403、配额 429、未运行/续跳未开启 409、参数/证据 400、未注册 404、不可用 503、无 store 503。
