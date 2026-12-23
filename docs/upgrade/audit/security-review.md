# 安全审查

作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（同目录上级）。


未发现真实硬编码生产密钥(命中为测试夹具/mock/CSS误报，位置见笔记，未抄值)。注意：compose密码/token走.env个别有默认值形式部署须改强随机；selfupdate/minisign.go内嵌公钥迁移换自有密钥对；session/ldpreload_x86_64.so预编译二进制应源码重建；deploy_params/sessions/credentials运行时凭据与jwt.key保护。设计红线：授权Scope工具执行层校验、高风险审批、凭据最小化不外传、不做隐蔽持久化/未授权接管；session/tunnel/横向验证默认关+专项授权。
