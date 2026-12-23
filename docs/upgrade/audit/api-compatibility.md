# API兼容

作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（同目录上级）。


ARTEX约370处HandleFunc，/api下tasks/exploration/intercept/llm/agents/assets/traffic/proxy/sandbox/mcp/notify等，SSE实时流，JWT(bcrypt)+Basic+API Token。内网版独有约30条(sessions/tunnels/stage/gate/auto-allow/auth refresh)；wpsec/Pro独有约46-50条，wpsec多GET /api/audit少4条asset-candidates。三大AI无独立API(仅settings开关)。NEXT须保旧路由、新增/version化新域、统一错误码与scope校验在工具执行层。
