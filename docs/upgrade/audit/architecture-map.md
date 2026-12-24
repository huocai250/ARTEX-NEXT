# 架构图

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见同目录 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（2026-12-24 已补齐收录至本目录）。


主项目ARTEX：MainAgent(人机接口)→Planner(唯一intent生成)→Worker(并发领取intent,Docker沙箱执行)→server/engine.go探索图循环；manager任务、orchestration跨任务编排、scheduler/triggers定时事件；guard+intercept工具审批门控(allow/deny/ask+JEV LLM裁判)；llmpool多profile故障转移；mcphttp远程MCP客户端+server暴露自身MCP Server(token+scope)；goals分解、retester复测、ChatAgent。
最大包 server/(196文件) db/(120) agent/(81)。前端32页。部署三镜像(主服务非root单二进制/sandbox工具链/gateway CAP_NET_ADMIN)+compose(postgres/socket-proxy/roles/perms/gateway/internal/sandbox)。
Pro比主项目少 internal/(沙箱/网关/netguard)、llmhttp/，多一键安装器/Kali捆绑/dev_docs。内网版独有 honeydetect/recon/session/stage/tunnel。wpsec≈Pro分叉快照。

## NEXT 落地架构（2026-12-24 第二轮）
- `next/` 独立包：Coordinator 统一调度攻击面/参谋/策略（独立 StrategyAgent）/续跳/内网/Evidence/Review/Report；RunPipeline 真执行 LOW/MEDIUM 计划、HIGH/CRITICAL 进审批。
- 旧任务主闭环：`server/next_pipeline.go` 旧任务→UnifiedTasks→FeedLegacy→RunPipeline→WritebackSink 回写旧 assets/findings；`POST /api/next/legacy/tasks/{id}/pipeline`，`ARTEX_NEXT_AUTO_PIPELINE` 默认开（=off 关），创建后自动跑。
- 流量链：Manager.ProxyAddr 路由 NEXT egress（白名单）或用户 globalProxy；capture 开时 egress 作 MITM 上游（用户代理优先）。
- Platform Adapter（`next/platform_adapter.go`）：路径/进程/网络/服务/权限/工具发现统一抽象，工具发现与平台信息已消费。

## 第五轮增补（2026-12-24）
- Provider 插件真协议注册：清单 protocol 声明 base_kind/api_path/auth/headers/capabilities，注册表带能力声明并在请求层门控；音频输入经统一 Request.Audios 翻译三协议。
- Worker 原生进程注册失败退避重试、心跳失败重注册，控制面/Worker 审批校验限 Worker/admin。
- 测试口径：`go test ./next/` 193 条 PASS（第十轮；189/183/169/142 为第九轮/第八轮/第七轮/第五轮历史口径）；推送口径见 FINAL-REPORT（完整源码已推送+publish 116 增量未推送）。
