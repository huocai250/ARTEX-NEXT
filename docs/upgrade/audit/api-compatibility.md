# API兼容

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见同目录 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（2026-12-24 已补齐收录至本目录）。


ARTEX约370处HandleFunc，/api下tasks/exploration/intercept/llm/agents/assets/traffic/proxy/sandbox/mcp/notify等，SSE实时流，JWT(bcrypt)+Basic+API Token。内网版独有约30条(sessions/tunnels/stage/gate/auto-allow/auth refresh)；wpsec/Pro独有约46-50条，wpsec多GET /api/audit少4条asset-candidates。三大AI无独立API(仅settings开关)。NEXT须保旧路由、新增/version化新域、统一错误码与scope校验在工具执行层。

## Phase 9 落地（2026-12-24）
- 旧约 370 API 路由零改动；新增 /api/next/* 挂入同一 mux，同走 requireAuth JWT（无免鉴权入口）。
- 兼容矩阵：旧 tasks/assets/llm/agents/traffic 等保持原路径/方法/响应；next 域独立命名空间，不覆盖旧路径。
- 新增查询：GET /api/next/{health,stats,quota,usage,migrations}、attack-surface/entries、advisor/records、intranet/topology、tools/executions；任务 POST /api/next/tasks、POST /api/next/tasks/{id}/start、GET /api/next/tasks/{id}。
- 错误码沿用 next 既有映射：越界/CRITICAL/未审批 403、配额 429、未运行/续跳未开启 409、参数/证据 400、未注册 404、不可用 503、无 store 503。

## 第二轮新增/变更（2026-12-24）
- 新增 POST /api/next/legacy/tasks/{id}/pipeline（旧任务进三大 AI 闭环）。
- 新增 POST /api/next/sessions/{id}/tunnel/forward、GET .../tunnels、POST .../tunnel/{tid}/close。
- POST /api/next/llm/test 改逐项真实测试（base_url/api_path/auth/model_exists/text/usage/stream/json/tool_calling），返回 items，保留兼容字段。
- /api/next/* 角色分级：API token（artex_mcp_）viewer/operator、cluster token operator、管理员 JWT admin；旧 API 鉴权不变。

## 第五轮变更（2026-12-24）
- `POST /api/next/cluster/approvals/verify` 限 Worker/admin，普通 operator 返回 403（此前 operator 可校验并消费批准）。
- 集群 Handler（register/heartbeat/nodes/dispatch）admin JWT 无集群 token 可用；Worker 仍走 X-Cluster-Token，operator 无 token 401。
- `POST /api/next/tools/register` 响应新增生效 `risk` 字段（ssh 类/无 target 下限 HIGH 回显）；旧 API 路由仍零改动。
