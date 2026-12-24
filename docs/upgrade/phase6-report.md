# Phase 6 内网安全评估报告

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250)。参考项目：artex-Intranet-Extended-Edition（honeydetect/recon/session/tunnel 思路）。许可证：AGPL-3.0。
结论：**PARTIAL**（后端分析链完成；前端拓扑页 Phase 8、工具真实接线 Phase 7、真实 LLM 联调需 Key、PG 实现待旧系统接线）。

## 已实现（work/next/）
- intranet.go：资产发现模型（主机/服务/网段/域/角色）、拓扑图（节点/边/证据/可信度/暴露度/关键资产）、域识别（域控/信任/身份计数）、权限关系与风险（过度授权/服务账户/委派）、攻击路径 BFS 分析（theoretical 与 confirmed-config 强制区分，最高只到配置确认，绝不伪装已验证；生成 WAITING_APPROVAL 受控验证建议）、凭据暴露审计（只记位置/类型/账户引用+修复建议，明文标记输入整轮拒绝）、蜜罐启发式识别、配额落库接口、Coordinator intranet handler（AgentIntranet 已存在于 align.go）。
- intranet_api.go：POST /api/next/intranet、GET health；越界 403、配额 429、未运行 409。
- migrations/0005_intranet.sql：节点/边/路径/凭据暴露四表，路径 kind CHECK 约束，凭据表无明文列。

## 红线执行
只分析不执行：不做真实横向移动/隧道/凭据收集；Discover 可注入接口默认零网络请求；session/tunnel 后置授权门控未实现执行；空 Scope 全拒、越界主机整轮拒、证据必填；高风险只生成待审批建议。

## 测试
go vet 通过，go test ./next/ **24/24 PASS**（原 21 + 新增 3：正常链、拒绝路径全覆盖、Coordinator+API）。

## 优化点（方向不变）
- 路径分析穿过中间关键资产继续延伸到域控（不截断）；凭据明文标记在输入层拒绝而非脱敏后存储；蜜罐识别纯启发式不发探测包。

## 阻塞
Store/Quota 的 PG 实现待旧系统接线；无 LLM Key；Docker/PG 本机无；真实发现工具接线 Phase 7。

## Phase 7 建议
工具系统：注册/适配/参数校验/输出解析/风险控制，把攻击面/参谋/续跳/内网的工具建议接到 Tool Registry 执行层，CRITICAL 默认关、高风险审批、范围校验不变。
