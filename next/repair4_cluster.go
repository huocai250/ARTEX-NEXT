// 第四轮修复 H3：Worker 审批校验端点。作者：火柴(huocai250)，AGPL-3.0。
// Worker 本地无审批记录，HIGH/CRITICAL 执行前经控制面校验
// approval_id 已批准且绑定工具/目标/参数哈希，并可原子一次性消费；
// 不能只凭集群载荷自报 approval_id 放行。路径在 /api/next/cluster/
// 下，Worker 用 X-Cluster-Token 即可达（operator 角色）。
// 第五轮 M1：verify 含一次性消费，限集群 Worker 身份或 admin，
// 普通 operator（API token/人类）不得校验或消费他人批准。
package next

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

func (api *SystemAPI) verifyClusterApproval(w http.ResponseWriter, r *http.Request) {
	if !IsClusterWorker(r.Context()) && RoleFromContext(r.Context()) != RoleAdmin {
		writeAPIError(w, http.StatusForbidden, "forbidden",
			"集群审批校验限 Worker/admin（operator 不可校验或消费批准）")
		return
	}
	if api.Approvals == nil {
		writeAPIError(w, http.StatusServiceUnavailable, "unavailable", "审批未接线")
		return
	}
	var req struct {
		ApprovalID string         `json:"approval_id"`
		PlanID     string         `json:"plan_id"`
		Tool       string         `json:"tool"`
		Target     string         `json:"target"`
		Args       map[string]any `json:"args"`
		Consume    bool           `json:"consume"`
		// 第六轮 H2：任务与风险下限一并绑定校验/消费。
		TaskID string `json:"task_id"`
		Risk   string `json:"risk"`
	}
	if !decodeJSON(w, r, &req, 1<<20) {
		return
	}
	if req.ApprovalID == "" && req.PlanID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"approved": false, "reason": "无 approval_id/plan_id"})
		return
	}
	// 重启后内存为空时从落库回填。
	if !api.Approvals.IsApproved(req.ApprovalID, req.PlanID) {
		_ = api.Approvals.List(r.Context(), "", "approved")
	}
	if req.TaskID == "" || req.Risk == "" {
		writeJSON(w, http.StatusOK, map[string]any{"approved": false, "reason": "task_id/risk 必填（审批绑定任务与风险下限）"})
		return
	}
	minRisk := parseRiskLevel(req.Risk)
	if !api.Approvals.IsApprovedForWithRisk(req.ApprovalID, req.PlanID, req.Tool, req.Target, req.Args, req.TaskID, minRisk) {
		writeJSON(w, http.StatusOK, map[string]any{"approved": false, "reason": "未批准或与工具/目标/参数/任务/风险不绑定"})
		return
	}
	if req.Consume && !api.Approvals.ConsumeBound(r.Context(), req.ApprovalID, req.PlanID,
		req.Tool, req.Target, req.Args, req.TaskID, minRisk) {
		writeJSON(w, http.StatusOK, map[string]any{"approved": false, "reason": "批准已被消费或过期"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"approved": true})
}

// --- 集群凭据过滤（第四轮中低）---
// 载荷递归解析：凭据类键的值必须是 env:/keyring:/ref:// 等引用形态，
// 任意字符串命中私钥/Bearer/AWS/GitHub 令牌模式拒绝；含 "env:" 字样
// 不再整单放行。结果回报脱敏后落库。

var credKeyPattern = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|credential)`)

func isSecretRef(v string) bool {
	v = strings.TrimSpace(v)
	for _, p := range []string{"env:", "keyring:", "ref://", "vault://", "credref:", "hash:sha256:"} {
		if strings.HasPrefix(strings.ToLower(v), p) && len(v) > len(p) {
			return true
		}
	}
	return false
}

func checkNoPlaintextCreds(raw json.RawMessage) error {
	if len(raw) == 0 {
		return nil
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		// 非 JSON 载荷按文本模式查。
		if credPattern.Match(raw) {
			return fmt.Errorf("next: 集群载荷疑似含明文凭据，拒绝下发（只传引用）")
		}
		return nil
	}
	return walkCreds(v, "")
}

func walkCreds(v any, key string) error {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			if err := walkCreds(val, k); err != nil {
				return err
			}
		}
	case []any:
		for _, e := range t {
			if err := walkCreds(e, key); err != nil {
				return err
			}
		}
	case string:
		if credKeyPattern.MatchString(key) && t != "" && !isSecretRef(t) {
			return fmt.Errorf("next: 集群载荷字段 %q 疑似明文凭据，拒绝下发（只传 env:/keyring:/ref:// 引用）", key)
		}
		for _, pat := range credAuditPatterns {
			if pat.Kind == "assignment" || pat.Kind == "env-secret" {
				continue
			}
			if pat.Re.MatchString(t) {
				return fmt.Errorf("next: 集群载荷含 %s 明文，拒绝下发", pat.Kind)
			}
		}
	}
	return nil
}
