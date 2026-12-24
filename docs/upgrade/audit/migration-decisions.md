# 迁移决策

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见同目录 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（2026-12-24 已补齐收录至本目录）。


基线决策：以ARTEX新线为唯一基线(有gateway/internal/新功能)，不整仓覆盖。顺序建议：
1. Phase2基础：装Go1.26、LLM Provider抽象(多供应商/网关/模型路由/预算计量)、Coordinator骨架、版本化迁移。
2. 三大AI按V4.0重写(Pro原型参考)：攻击面资产回写+证据锚定、参谋独立模型可配、续跳锚定finding+持久化配额/防循环。
3. 内网低耦合包honeydetect/recon/stage先行，session/tunnel后置专项授权门控。
4. wpsec小补丁集逐文件三方裁决(egress/拦截UI/测试增量)。
5. 前端AI控制中心、跨平台部署、全面测试。
难度：整体中高；最大风险基线分叉(内网版旧上游、wpsec与Pro160文件互有改动)、norma版本差、AGPL义务、沙箱/网关与隧道egress三方冲突。

## 第二轮决策（2026-12-24）
- 安全门默认 fail-closed 而非默认放行；CRITICAL 审批绑定具体命令一次性消费。
- 故障转移严格选路：宁可明确报错，不静默发往未配置模型/丢能力。
- egress 默认关、显式开启才接主链；用户 globalProxy 优先于 NEXT egress。
- 自动流水线默认关（ARTEX_NEXT_AUTO_PIPELINE），手动端点随时可用。
- 插件清单只声明配置（协议映射/工具定义），不执行任意代码。

## 第五轮决策（2026-12-24）
- 提示词外收紧两项放宽并记录边界：网络解释器/curl -L 以 Scope+HIGH 绑定审批替代强制 Contained；tools/register 允许 ssh 类/无目标工具但风险下限 HIGH。间接目标不放宽（文件内容不在审批哈希内）。
- 推送口径（第十轮核对仓库记录）：完整源码已推送（full source batch 0–4，1034 文件记录）；publish/ 116 增量集未推送，各修复轮改动只在本地 work/；本轮不推送。
