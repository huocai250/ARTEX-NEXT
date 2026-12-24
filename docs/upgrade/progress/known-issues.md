# known-issues.md

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考项目：ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec · 许可证：AGPL-3.0

> 单一状态源：与 FINAL-REPORT.md 第十轮修复记录口径一致（2026-12-24）。

- 【环境阻塞】真实 PostgreSQL（迁移/集群落库/配额并发）、Docker、LLM
  供应商、工具二进制、三平台原生运行、登录态浏览器未联调；server PG
  相关测试待 ARTEX_PG_DSN。
- 【环境阻塞】沙箱容器内流量经 NEXT egress 的可达性未实机验证（宿主机
  agent 流量已接主链）。
- 【未完成】npm audit registry 403，前端依赖漏洞数未知；govulncheck
  全仓已扫并修复至 0 可达。
- 流式/Tool Calling 已接 Agent 主链路（第十轮 H3 核实）；
  egress TLS SNI/WAF 降噪/批准档案未迁移。
- Pro 自动辅助文档与代码两处不符；web/LICENSE MIT 范围未明，按
  AGPL-3.0 保守处理。推送口径（2026-12-24 第十轮核对仓库记录）：完整源码已推送（full source batch 0–4，1034 文件记录，HEAD `394bba5`）；publish/ 116 文件增量集未推送，各修复轮改动只在本地 work/。本轮不推送、未改 publish/。
