# 迁移决策

作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（同目录上级）。


基线决策：以ARTEX新线为唯一基线(有gateway/internal/新功能)，不整仓覆盖。顺序建议：
1. Phase2基础：装Go1.26、LLM Provider抽象(多供应商/网关/模型路由/预算计量)、Coordinator骨架、版本化迁移。
2. 三大AI按V4.0重写(Pro原型参考)：攻击面资产回写+证据锚定、参谋独立模型可配、续跳锚定finding+持久化配额/防循环。
3. 内网低耦合包honeydetect/recon/stage先行，session/tunnel后置专项授权门控。
4. wpsec小补丁集逐文件三方裁决(egress/拦截UI/测试增量)。
5. 前端AI控制中心、跨平台部署、全面测试。
难度：整体中高；最大风险基线分叉(内网版旧上游、wpsec与Pro160文件互有改动)、norma版本差、AGPL义务、沙箱/网关与隧道egress三方冲突。
