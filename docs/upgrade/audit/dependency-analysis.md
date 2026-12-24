# 依赖分析

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见同目录 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（2026-12-24 已补齐收录至本目录）。


核心：Autumn-27/norma(主/Pro/wpsec v0.4.3,内网版v0.3.8须升级适配)、pgx、modernc sqlite、go-mitmproxy、dnsx、gVisor、mvdan/sh、golang-jwt、uuid。前端Next16/React19/shadcn/radix/Tailwind4/zustand。Pro少gvisor/mvdan-sh/CodeMirror/i18n。风险：norma为同作者外部SDK是LLM/Agent抽象命门；Go1.26.x本机未装；内网版旧依赖与主线差一截，移植须先对齐版本。

## 第二轮（2026-12-24）
- govulncheck 全仓：初扫 4 可达漏洞（golang.org/x/net v0.61.0 三项、klauspost/compress v1.18.6 一项，均为基线依赖）；已升级 x/net v0.64.0、compress v1.20.2（连带 x/sync/sys/text/tools 小升），go build/vet ./... 通过，复扫 0 可达（另 1 个导入包漏洞不可达）。
- npm audit 仍未完成（registry 403），前端漏洞数未知。

## 第五轮（2026-12-24）
- 本轮无新增第三方依赖：音频翻译、协议注册、旧路径门均为标准库实现（regexp/strings/net/http）。
- govulncheck/npm audit 口径不变（见 vuln-scan-20261224.md）；前端未改，无需重跑 tsc 的代码变更（文档口径除外）。
