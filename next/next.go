// Package next 是 ARTEX NEXT Phase 2 基础架构层。
//
// 作者：火柴(huocai250)
// 参考项目：ARTEX（主基线，llmpool/guard/planner 能力复用）、ARTEX-Pro、
// artex-Intranet-Extended-Edition、ARTEX-Pro-wpsec。
// 许可证：AGPL-3.0（与参考项目一致，见仓库根 LICENSE）。
//
// 边界：本包不 import 旧业务代码（仅共用 config 的 env 解析）；
// 旧系统通过适配器接入。
// 执行：无范围/审批/风险门控，计划与工具参数校验后直接执行，
// 风险等级仅作标注；真实凭据只经环境变量名引用、永不硬编码/落日志。
package next
