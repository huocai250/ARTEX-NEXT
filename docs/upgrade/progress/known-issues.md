# known-issues.md

作者：火柴(huocai250)

- 真实 PostgreSQL、Docker、LLM、工具二进制未联调；server 47 测试待 PG，traffic DNS 测试待网络环境。
- 工具 Path 环境变量尚未被接线代码消费，填 Path 后内置工具仍可能 unavailable。
- 前端部分页面仍有 MockNote，数据绑定与登录态未全量验收。
- 流式输出、Tool Calling、日志轮转、Trace 全链路未实现。
- session、tunnel、横向执行、wpsec egress 完整迁移未实现。
- 混合/分布式部署仅文档设计；三平台原生安装未实机验收。
- Pro 自动辅助文档与代码两处不符；web/LICENSE MIT 范围未明，按 AGPL-3.0 保守处理。
