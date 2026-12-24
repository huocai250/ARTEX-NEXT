// 第四轮修复 H3：Worker 审批校验端点（兼容保留）。
// 审批门控已移除：直接返回 approved=true，不再检查/消费任何批准记录。
package next

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
)

func (api *SystemAPI) verifyClusterApproval(w http.ResponseWriter, r *http.Request) {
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
