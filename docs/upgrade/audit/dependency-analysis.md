# 依赖分析

作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（同目录上级）。


核心：Autumn-27/norma(主/Pro/wpsec v0.4.3,内网版v0.3.8须升级适配)、pgx、modernc sqlite、go-mitmproxy、dnsx、gVisor、mvdan/sh、golang-jwt、uuid。前端Next16/React19/shadcn/radix/Tailwind4/zustand。Pro少gvisor/mvdan-sh/CodeMirror/i18n。风险：norma为同作者外部SDK是LLM/Agent抽象命门；Go1.26.x本机未装；内网版旧依赖与主线差一截，移植须先对齐版本。
