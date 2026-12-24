# Phase 7 工具系统报告

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250)。参考项目：ARTEX（旧工具/MCP/Skills 执行层）、ARTEX-Pro、artex-Intranet-Extended-Edition、ARTEX-Pro-wpsec。许可证：AGPL-3.0。
结论：**PARTIAL**（注册/适配/校验/解析/风险控制后端链完成；前端工具页 Phase 8、真实工具二进制接线与旧系统 Worker 桥接待部署环境、真实 LLM 联调需 Key、PG 实现待旧系统接线）。

## 已实现（work/next/）
- tool_system.go：ToolDef 完整注册定义（名称/类别/版本/路径/参数 Schema/平台/架构/执行方式/超时/风险/适用目标/输出格式/权限/错误处理，V4.0 第十一章）；ParamSpec 参数校验（未知参数拒、必填、类型、枚举、正则、长度、数值范围、shell 注入字符拒、target flag 注入拒）；BuildArgv 参数数组构建永不 shell 拼接；CommandRunner 可注入执行器 + ExecRunner（exec.CommandContext 参数数组）；ParseOutput 通用解析 json/lines/kv/text + 自定义 Parse；Health 安装/平台/架构检查，缺失明确 unavailable 不崩溃；ToolAuditStore 执行审计接口，被拒尝试同样落审计，参数只记键名。
- 建议桥接：ToolSuggestion 统一入口 + ExecutePlan 直接消费参谋/续跳 PlanTask；链路 建议→证据校验→CRITICAL 开关→参数校验→范围校验→HIGH+ 审批→超时执行→结构化 ToolResult 回填（findings/evidence/exit_code/脱敏截断 raw_output）。攻击面/参谋/续跳/内网四源共用同一入口，source 字段区分审计。
- 内置工具定义 10 个：dns_lookup、http_probe、port_scan、tls_check、service_fingerprint、vuln_scan(HIGH)、credential_audit(HIGH)、lateral_validation(CRITICAL 默认关)、asset_import、report_generate。只有定义与适配模板，不捆绑真实攻击载荷；Path 为空=未安装，部署时按平台配置。
- tool_api.go：GET /api/next/tools（定义+健康状态）、POST /api/next/tools/execute、GET health；越界/CRITICAL/未审批 403、参数/证据 400、未注册 404、不可用 503、未运行 409。
- migrations/0006_tools.sql：next_tools 注册表 + next_tool_executions 执行审计表（status CHECK、无凭据明文列）。

## 红线执行
不执行真实渗透工具对真实目标（测试全 mock）；执行器可注入、默认无执行器明确 unavailable 不假装成功；参数数组不用 shell；空 Scope 全拒、越界拒；CRITICAL 默认关、HIGH+ 审批；风险以注册表为准，建议自报 LOW 不能降级绕审批；无证据建议拒绝；输出脱敏+截断（默认 64KiB）。

## 测试
go vet 通过，go test ./next/ **28/28 PASS**（原 24 + 新增 4：注册/校验/注入拒绝、范围/CRITICAL/审批/证据/空 Scope 拒绝+审计、mock 执行/解析/脱敏截断/无执行器 unavailable、API 列表/执行/越界 403）。

## 优化点（方向不变）
- 参数校验在审批之前（不为无效参数打扰审批人）；注入字符纵深防御（参数数组之外再拒 shell 元字符与 flag 注入）；被拒尝试同样审计；内置工具只给定义不捆绑载荷，Path 部署时配置。

## 阻塞
真实工具二进制未接线（需部署环境装工具并配 Path + ExecRunner）；Store/Audit 的 PG 实现待旧系统接线（接口+表已备）；无 LLM Key；Docker/PG 本机无。

## Phase 8 建议
前端升级：AI 控制中心、攻击面、参谋、续跳、内网拓扑、LLM 管理中心、任务详情、工具页，消费 Phase 3-7 已备 API。
