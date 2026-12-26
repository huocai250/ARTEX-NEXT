// 第十二轮中低项：批准档案导入校验。作者：火柴(huocai250)，AGPL-3.0。
// 导入前整档校验：结构/状态/风险/ID 唯一、approved 必须带
// 决定人与绑定（工具/目标/参数哈希），Plan 与绑定哈希须
// 一致（防篡改计划挪用批准），参数不得含明文凭据，时间
// 合理。任一无效整档拒绝，不部分导入。
// 第十三轮 M5 凭据深检：参数递归深检（嵌套 map/切片、
// 键名变体 passwd/pwd/credential/private_key/cookie 等、
// 值形态 Bearer/Basic/PEM/sk-/ghp_/AKIA/JWT/URL userinfo/
// key=value 内嵌），且档案全部字符串字段（reason/objective/
// evidence/target 等）同查，不再只查顶层参数键名。
package next

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

var approvalIDPattern = regexp.MustCompile(`^[A-Za-z0-9_\-]{1,128}$`)

// ValidateApprovalArchive 校验批准档案（导入与 UI 预检同口径）。
func ValidateApprovalArchive(arc ApprovalArchive) error {
	if arc.Version != 1 {
		return fmt.Errorf("next: 批准档案 version %d 不支持", arc.Version)
	}
	if len(arc.Approvals) > 10000 {
		return fmt.Errorf("next: 批准档案条目 %d 超上限 10000", len(arc.Approvals))
	}
	seen := map[string]bool{}
	for i, row := range arc.Approvals {
		if !approvalIDPattern.MatchString(row.ID) {
			return fmt.Errorf("next: 批准档案第 %d 条 id 无效", i+1)
		}
		if seen[row.ID] {
			return fmt.Errorf("next: 批准档案 id %s 重复", row.ID)
		}
		seen[row.ID] = true
		switch row.Status {
		case "pending", "approved", "rejected", "executed":
		default:
			return fmt.Errorf("next: 批准档案 %s status %q 无效", row.ID, row.Status)
		}
		switch strings.ToUpper(row.Risk) {
		case "LOW", "MEDIUM", "HIGH", "CRITICAL":
		default:
			return fmt.Errorf("next: 批准档案 %s risk %q 无效", row.ID, row.Risk)
		}
		if row.Status == "approved" && !row.Consumed {
			if strings.TrimSpace(row.DecidedBy) == "" {
				return fmt.Errorf("next: 批准档案 %s 已批准但无 decided_by", row.ID)
			}
			if row.Tool == "" || row.Target == "" || row.ArgsHash == "" {
				return fmt.Errorf("next: 批准档案 %s 已批准但缺绑定（tool/target/args_hash）", row.ID)
			}
		}
		if row.Plan != nil {
			if row.Tool != "" && row.Plan.Tool != row.Tool {
				return fmt.Errorf("next: 批准档案 %s plan.tool 与绑定不一致", row.ID)
			}
			if row.Target != "" &&
				normalizeTarget(row.Plan.Target) != normalizeTarget(row.Target) {
				return fmt.Errorf("next: 批准档案 %s plan.target 与绑定不一致", row.ID)
			}
			if row.ArgsHash != "" &&
				ArgsHash(row.Plan.Tool, row.Plan.Target, row.Plan.Parameters) != row.ArgsHash {
				return fmt.Errorf("next: 批准档案 %s plan 参数哈希与绑定不一致（疑似篡改）", row.ID)
			}
			if path, bad := deepCredentialCheck(row.Plan.Parameters, "parameters"); bad {
				return fmt.Errorf("next: 批准档案 %s %s 疑似明文凭据，拒绝导入", row.ID, path)
			}
		}
		// M5：档案全部字符串字段深检（凭据可藏 reason/
		// objective/evidence/target/actual_result 等任意处）。
		for field, val := range archiveStringFields(row) {
			if credentialValueSuspect(val) {
				return fmt.Errorf("next: 批准档案 %s 字段 %s 疑似明文凭据，拒绝导入", row.ID, field)
			}
		}
		if !row.CreatedAt.IsZero() && row.CreatedAt.After(time.Now().Add(24*time.Hour)) {
			return fmt.Errorf("next: 批准档案 %s created_at 在未来", row.ID)
		}
		if row.ExpiresAt != nil && !row.CreatedAt.IsZero() &&
			row.ExpiresAt.Before(row.CreatedAt) {
			return fmt.Errorf("next: 批准档案 %s expires_at 早于 created_at", row.ID)
		}
	}
	return nil
}

// credentialKeySuspect 键名是否凭据类（变体全覆盖：
// password/passwd/pwd/secret/token/api_key/apikey/
// credential/private_key/access_key/session/cookie/
// authorization/bearer/auth/client_secret 等）。
// *_ref/*_env/detail_hash/args_hash 等引用/哈希键不算。
func credentialKeySuspect(key string) bool {
	lk := strings.ToLower(strings.TrimSpace(key))
	lk = strings.ReplaceAll(strings.ReplaceAll(lk, "-", "_"), " ", "_")
	for _, safe := range []string{"_ref", "_env", "_hash", "_id", "_name",
		"_type", "_path", "_field", "_exists"} {
		if strings.HasSuffix(lk, safe) {
			return false
		}
	}
	switch lk {
	case "password", "passwd", "pwd", "secret", "token", "api_key",
		"apikey", "credential", "credentials", "private_key",
		"access_key", "secret_key", "session", "cookie",
		"authorization", "auth", "bearer", "client_secret",
		"refresh_token", "access_token", "id_token", "jwt",
		"ssh_key", "passphrase", "otp", "totp":
		return true
	}
	for _, sub := range []string{"password", "passwd", "secret", "token",
		"api_key", "apikey", "credential", "private_key",
		"access_key", "cookie", "passphrase"} {
		if strings.Contains(lk, sub) {
			return true
		}
	}
	return false
}

// credentialRefValue 值是否为合法引用/哈希形态（放行）。
func credentialRefValue(s string) bool {
	s = strings.TrimSpace(s)
	for _, pfx := range []string{"env:", "keyring:", "ref://", "vault://",
		"credref:", "hash:sha256:", "sha256:"} {
		if strings.HasPrefix(s, pfx) {
			return true
		}
	}
	return false
}

var (
	credBearerPat = regexp.MustCompile(`(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}`)
	credKVPat     = regexp.MustCompile(`(?i)(password|passwd|pwd|secret|token|api[_-]?key|credential|private[_-]?key|authorization|cookie)\s*[:=]\s*[^\s"',}\]]+`)
	credBarePat   = regexp.MustCompile(`\b(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[A-Za-z0-9_-]{20,})\b`)
	credJWTPat    = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b`)
	credURLPat    = regexp.MustCompile(`(?i)[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@`)
)

// credentialValueSuspect 字符串值是否含明文凭据形态。
// 纯引用值（env:/keyring: 等）与 *** 脱敏值放行。
func credentialValueSuspect(s string) bool {
	if s == "" || credentialRefValue(s) {
		return false
	}
	if strings.Contains(s, "-----BEGIN") &&
		strings.Contains(s, "PRIVATE KEY-----") {
		return true
	}
	if credBearerPat.MatchString(s) || credBarePat.MatchString(s) ||
		credJWTPat.MatchString(s) || credURLPat.MatchString(s) {
		return true
	}
	if m := credKVPat.FindStringSubmatch(s); m != nil {
		// password=env:NAME / token=*** 不算明文。
		rest := s[strings.Index(s, m[0])+len(m[0]):]
		_ = rest
		val := m[0][strings.IndexAny(m[0], ":=")+1:]
		val = strings.TrimSpace(val)
		if val != "***" && !credentialRefValue(val) {
			return true
		}
	}
	return false
}

// deepCredentialCheck 参数递归深检：嵌套 map/切片逐层，
// 凭据类键的字符串值非引用即拒；任意字符串值含凭据形态拒。
func deepCredentialCheck(v any, path string) (string, bool) {
	switch t := v.(type) {
	case map[string]any:
		for k, val := range t {
			p := path + "." + k
			if credentialKeySuspect(k) {
				if sv, ok := val.(string); ok && sv != "" &&
					sv != "***" && !credentialRefValue(sv) {
					return p, true
				}
				if _, isStr := val.(string); !isStr && val != nil {
					// 凭据键下嵌套结构继续深检内部。
					if pp, bad := deepCredentialCheck(val, p); bad {
						return pp, true
					}
				}
				continue
			}
			if pp, bad := deepCredentialCheck(val, p); bad {
				return pp, true
			}
		}
	case []any:
		for i, val := range t {
			if pp, bad := deepCredentialCheck(val,
				fmt.Sprintf("%s[%d]", path, i)); bad {
				return pp, true
			}
		}
	case string:
		if credentialValueSuspect(t) {
			return path, true
		}
	}
	return "", false
}

// archiveStringFields 档案行全部字符串字段（M5 深检面）。
func archiveStringFields(row Approval) map[string]string {
	out := map[string]string{
		"target": row.Target, "reason": row.Reason,
		"requested_by": row.RequestedBy, "decided_by": row.DecidedBy,
		"tool": row.Tool,
	}
	if row.Plan != nil {
		p := row.Plan
		out["plan.target"] = p.Target
		out["plan.scope"] = p.Scope
		out["plan.objective"] = p.Objective
		out["plan.action"] = p.Action
		out["plan.tool"] = p.Tool
		out["plan.authorization_requirement"] = p.AuthorizationRequirement
		out["plan.expected_result"] = p.ExpectedResult
		out["plan.actual_result"] = p.ActualResult
		out["plan.next_action"] = p.NextAction
		for i, e := range p.Evidence {
			out[fmt.Sprintf("plan.evidence[%d]", i)] = e
		}
		for i, d := range p.Dependencies {
			out[fmt.Sprintf("plan.dependencies[%d]", i)] = d
		}
	}
	return out
}
