# technical-decisions.md

作者：火柴(huocai250)

- ARTEX 为唯一基线，整体 AGPL-3.0，保留参考项目标注
- 严格按 V4.0 阶段/方向执行，不缩减不跳阶段；审计只用于落地细节
- 优化点（2026-12-24 Phase 2，方向不变）：
  1. 三大 AI 重写挂 Coordinator 非原样移植 Pro autoassist（过薄/配额不落库/无证据锚定）
  2. 新代码独立 next/ 纯标准库包，不直接改旧大包，降分叉冲突
  3. API Key 只存环境变量名，落实 V4.0 9.1
  4. 版本+校验和迁移替代 schema.sql 整份执行，落实第十五章
  5. DeepSeek V4.1 Flash 仅默认配置不硬编码，照 V4.0 8.6
  6. LLM 管理中心前端按阶段划分留 Phase 8

- Phase3优化：越界整轮拒、证据缺失拒条目、降级强制insufficient、前端留Phase8。

- Phase 4 优化：工具风险以注册表为准纠正LLM自报；无输入拒绝无据规划；Coordinator事件Type带建议ID防去重吞建议。

- Phase 5 优化：深度达限返回停止原因非错误；指纹(目标+动作+工具+证据)双层去重+DB唯一约束；生成任务无条件 WAITING_APPROVAL 不直接执行。
- Phase 7：参数校验先于审批；argv 参数数组+注入字符双防；风险以注册表为准；被拒审计；内置工具只定义不捆绑载荷。
- Phase 9 优化：迁移同锁串行+单条事务；Scope/Quota JSON标签；工具执行默认关需环境变量开启
