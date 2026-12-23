# 架构图

作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（同目录上级）。


主项目ARTEX：MainAgent(人机接口)→Planner(唯一intent生成)→Worker(并发领取intent,Docker沙箱执行)→server/engine.go探索图循环；manager任务、orchestration跨任务编排、scheduler/triggers定时事件；guard+intercept工具审批门控(allow/deny/ask+JEV LLM裁判)；llmpool多profile故障转移；mcphttp远程MCP客户端+server暴露自身MCP Server(token+scope)；goals分解、retester复测、ChatAgent。
最大包 server/(196文件) db/(120) agent/(81)。前端32页。部署三镜像(主服务非root单二进制/sandbox工具链/gateway CAP_NET_ADMIN)+compose(postgres/socket-proxy/roles/perms/gateway/internal/sandbox)。
Pro比主项目少 internal/(沙箱/网关/netguard)、llmhttp/，多一键安装器/Kali捆绑/dev_docs。内网版独有 honeydetect/recon/session/stage/tunnel。wpsec≈Pro分叉快照。
