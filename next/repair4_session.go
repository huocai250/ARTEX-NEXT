// 第四轮修复 H3：session/lateral 审批记录真提交 + approval_id 透传。
// 作者：火柴(huocai250)，AGPL-3.0。
//
// 2026-12-24：session 的 HIGH/CRITICAL 审批门控已移除。
// ensureApproval / submitApprovalRecord 已删除；这里只保留兼容的
// 审批绑定参数与 approval_id 正则（不再参与门控）。
package next

import "regexp"

// lateralParams 横向审批绑定参数（历史绑定格式，兼容保留；不再用于门控）。
func lateralParams(plan *LateralValidationPlan) map[string]any {
	params := map[string]any{
		"target": plan.Target, "purpose": plan.Purpose,
		"session_id": plan.SessionID, "risk": plan.Risk.String(),
	}
	if plan.TestAccount != nil {
		// 第十一轮 M2：测试账户身份进审批绑定（协议/用户名/
		// 凭据引用名），批准后换账户即失效；不含凭据值。
		// 第十二轮 H4：login_path/自签选项/域/表单字段名
		// 一并绑定，批准后换路径或放宽证书校验即失效。
		params["test_account_protocol"] = plan.TestAccount.Protocol
		params["test_account_username"] = plan.TestAccount.Username
		params["test_account_ref"] = plan.TestAccount.CredentialRef
		params["test_account_login_path"] = plan.TestAccount.LoginPath
		params["test_account_allow_self_signed"] = plan.TestAccount.AllowSelfSigned
		params["test_account_domain"] = plan.TestAccount.Domain
		params["test_account_form_username_field"] = plan.TestAccount.FormUsernameField
		params["test_account_form_password_field"] = plan.TestAccount.FormPasswordField
	}
	return params
}

var approvalIDRe = regexp.MustCompile(`appr_[A-Za-z0-9]+`)
