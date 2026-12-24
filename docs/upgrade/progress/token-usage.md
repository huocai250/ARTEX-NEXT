# token-usage.md

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考项目：ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec · 许可证：AGPL-3.0

> 状态口径（2026-12-24 文档修正轮）：本轮补完项标“修复中/待验证”，待主对话终核；真实 PG/Docker/LLM/工具联调为环境阻塞。不虚报完成。

开发过程未调用外部 LLM API 做真实联调，外部 LLM token 消耗 0。系统内 Token/成本统计模块与用量表已实现，价格表生效时间/缓存写价/货币为本轮补完（修复中/待验证），真实用量待用户配置 profile 后产生。
