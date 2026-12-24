# 安全审查

> **历史文档标注（第十一轮）**：本文为历史阶段记录，内容反映当时状态，可能已被后续修复取代；当前行为以代码、CHANGELOG 与 USER-GUIDE 为准。


作者：火柴(huocai250) · 参考 ARTEX / ARTEX-Pro / artex-Intranet-Extended-Edition / ARTEX-Pro-wpsec
日期：2026-12-24 · Phase 1 只读审计（未运行/构建/测试仓库代码，未在仓库内跑git）
详细证据见同目录 audit-notes-main.md / audit-notes-pro.md / audit-notes-refs.md（2026-12-24 已补齐收录至本目录）。


未发现真实硬编码生产密钥(命中为测试夹具/mock/CSS误报，位置见笔记，未抄值)。注意：compose密码/token走.env个别有默认值形式部署须改强随机；selfupdate/minisign.go内嵌公钥迁移换自有密钥对；session/ldpreload_x86_64.so预编译二进制应源码重建；deploy_params/sessions/credentials运行时凭据与jwt.key保护。设计红线：授权Scope工具执行层校验、高风险审批、凭据最小化不外传、不做隐蔽持久化/未授权接管；session/tunnel/横向验证默认关+专项授权。

## 第二轮修复追踪（2026-12-24）
- S1 旧路径安全门 fail-closed：`next/legacy_gate.go` Scope 空时网络命令全拒、纯本地放行审计、Strict 全拒；目标提取覆盖任意 scheme/IPv4/IPv6/CIDR/host:port/user@host/任意 TLD/整数 IP 归一，变量展开/目标清单/监听模式不可校验即拒；CRITICAL 审批绑定 kind+目标+命令哈希、一次性消费（`SubmitLegacyCritical`+`FindBoundApproval`）。回归：TestLegacyGateFailClosed/TargetExtraction/CriticalBinding。
- H4 紧急停止取消在途：bash/工具/Coordinator Dispatch/LLM 均 RegisterInflight，SystemAPI 紧急停止同时 RevokeAll 会话并落库。
- H5 egress 接主链：固定监听（默认 127.0.0.1:18080）、白名单=Scope 域名（含 *. 子域）/主机/CIDR、黑名单=排除名单、上游可配；Manager 路由 capture 关直连、开作 MITM 上游。沙箱容器内流量是否经此代理取决于沙箱网络配置，未实机验证。
- 角色分级：管理员 JWT=admin；cluster token=operator；API token 按 scope 映射 viewer/operator、永不 admin，只放行 /api/next/*。
- 依赖漏洞：govulncheck 全仓初扫 4 个可达（x/net、klauspost/compress），已升级修复，复扫 0 可达。详见 ../vuln-scan-20261224.md。

## 第五轮核查（2026-12-24，高1+中5+低4）
- 旧路径门（`next/legacy_gate.go`+`next/repair5_legacy.go`）：未知命令带已提取目标按网络相关拦、版本 stem 归一、间接目标无 Contained 拒、tar/sed exec 动作拦；网络解释器/curl -L 放宽为 Scope 内+绑定 HIGH 审批（一次性消费，HIGH 不满足 CRITICAL 门，`FindBoundApprovalWithRisk`）。
- 集群面：approvals verify 限 Worker/admin（operator 不可消费批准）；集群 Handler admin JWT 可用、operator 无 token 仍 401。
- 工具注册放宽边界：ssh 类/无 target 工具 admin 可注册但风险下限 HIGH 审批兜底；解释器/shell 本体、硬编码目标、覆盖内置仍禁。
- 残差（未宣称消除）：静态目标提取对编码/拼接/文件内容不可见，靠 Contained/HIGH 审批/Scope 三层兜底；真实 PG/Docker/工具联调仍环境阻塞。
