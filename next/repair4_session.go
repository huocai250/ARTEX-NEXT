// 第四轮修复 H3：session/lateral 审批记录真提交 + approval_id 透传。
// 作者：火柴(huocai250)，AGPL-3.0。
// 生产接线（Approvals 非空）时 HIGH/CRITICAL 不再只靠 approved_by
// 字符串：无已批准记录先真提交审批并拒绝（错误带 approval_id），
// admin 批准后带 approval_id 重试，绑定校验（动作/目标/参数哈希/
// 任务）通过后一次性消费，防重放。未接 Approvals 时兼容旧
// Approver 回调口径（测试/独立部署）。
package next

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
)

// ensureApproval 审批门：返回实际消费的 approval_id。
// params 为绑定参数（与提交记录 Parameters 一致，含 target）。
func (m *SessionManager) ensureApproval(ctx context.Context, action string, risk RiskLevel,
	scope Scope, taskID, target, approvedBy, approvalID, planID string,
	params map[string]any, evidence []string) (string, error) {
	if err := scope.CheckRisk(risk); err != nil {
		return "", err
	}
	if risk < scope.ApprovalThreshold() {
		return approvalID, nil
	}
	if m.cfg.Approvals == nil {
		// 兼容旧口径：approved_by + Approver 回调。
		if strings.TrimSpace(approvedBy) == "" {
			return "", fmt.Errorf("%w: %s %s 无审批记录", ErrNotApproved, action, risk)
		}
		if m.cfg.Approver == nil {
			return "", fmt.Errorf("%w: %s %s（未配置审批器）", ErrNotApproved, action, risk)
		}
		args := map[string]any{"target": target, "approved_by": approvedBy,
			"_approval_id": approvalID, "_plan_id": planID, "_task_id": taskID}
		for k, v := range params {
			args[k] = v
		}
		ok, err := m.cfg.Approver(ctx, action, risk, args)
		if err != nil {
			return "", err
		}
		if !ok {
			return "", fmt.Errorf("%w: %s %s", ErrNotApproved, action, risk)
		}
		return approvalID, nil
	}
	// 生产口径：真审批记录。
	if approvalID == "" {
		if id, ok := m.cfg.Approvals.FindBoundApprovalWithRisk(action, target, params, taskID, risk); ok {
			approvalID = id
		}
	}
	if approvalID == "" && planID != "" {
		// 横向计划生成时已提交记录，按 plan_id 找回。
		for _, a := range m.cfg.Approvals.List(ctx, taskID, "") {
			if a.PlanID == planID &&
				m.cfg.Approvals.IsApprovedForWithRisk(a.ID, planID, action, target, params, taskID, risk) {
				approvalID = a.ID
				break
			}
		}
	}
	if approvalID == "" {
		if planID == "" {
			h := sha256.Sum256([]byte(action + "|" + taskID + "|" + normalizeTarget(target) +
				"|" + ArgsHash(action, target, params)))
			planID = action + "-" + hex.EncodeToString(h[:8])
		}
		rec, err := m.cfg.Approvals.SubmitPlan(ctx, taskID, PlanTask{
			TaskID: planID, Tool: action, Target: target,
			Action: action + " " + target, RiskLevel: risk.String(),
			Parameters: params, Evidence: evidence,
			Status: PlanWaitingApproval,
		}, approvedBy)
		if err != nil {
			return "", fmt.Errorf("%w: %s 审批提交失败: %v", ErrNotApproved, action, err)
		}
		return rec.ID, fmt.Errorf("%w: %s %s 已提交审批 approval_id=%s，批准后带 approval_id 重试",
			ErrNotApproved, action, risk, rec.ID)
	}
	args := map[string]any{"_approval_id": approvalID, "_plan_id": planID, "_task_id": taskID}
	for k, v := range params {
		args[k] = v
	}
	ok, err := m.cfg.Approvals.Approver()(ctx, action, risk, args)
	if err != nil || !ok {
		if err != nil {
			return approvalID, err
		}
		return approvalID, fmt.Errorf("%w: %s %s 审批未批准或不绑定", ErrNotApproved, action, risk)
	}
	if !m.cfg.Approvals.ConsumeBound(ctx, approvalID, planID, action, target, params, taskID, risk) {
		return approvalID, fmt.Errorf("%w: %s 批准已被消费或过期", ErrNotApproved, action)
	}
	return approvalID, nil
}

// submitApprovalRecord 计划生成时真提交审批记录，返回 approval_id。
func (m *SessionManager) submitApprovalRecord(ctx context.Context, action string, risk RiskLevel,
	taskID, target, planID string, params map[string]any, evidence []string) string {
	if m.cfg.Approvals == nil {
		return ""
	}
	rec, err := m.cfg.Approvals.SubmitPlan(ctx, taskID, PlanTask{
		TaskID: planID, Tool: action, Target: target,
		Action: action + " " + target, RiskLevel: risk.String(),
		Parameters: params, Evidence: evidence, Status: PlanWaitingApproval,
	}, "")
	if err != nil {
		return ""
	}
	return rec.ID
}

// lateralParams 横向审批绑定参数（提交与执行校验必须一致）。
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
