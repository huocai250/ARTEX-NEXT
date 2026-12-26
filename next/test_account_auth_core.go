// 第十一轮修复 M1/M2/M4 与低项（续跳深度/批准档案迁移）：
// 作者：火柴(huocai250)，AGPL-3.0。
//   - M1：发现 256 上限 env（ARTEX_NEXT_DISCOVERY_MAX_HOSTS）
//     /UI 可调（SystemAPI discovery-max-hosts，见 system_api.go）。
//   - M2：横向/凭据验证补专用测试账户认证验证（授权内）：
//     http-basic/http-bearer/ldap-bind，凭据只经 env:/keyring:
//     引用解析、不落明文不入证据；无凭据基线对照防公开端点误报。
//   - M4：自动流水线默认开（ARTEX_NEXT_AUTO_PIPELINE=off 关）。
//   - 低：续跳深度 env 可配（ARTEX_NEXT_FOLLOWUP_MAX_DEPTH）；
//     批准档案导出/导入迁移（JSON，导入不复活已消费/已过期批准）。
package next

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// DefaultDiscoveryMaxHosts 发现目标上限默认值（原硬编码 256）。
const DefaultDiscoveryMaxHosts = 256

// MaxDiscoveryMaxHosts 上限的 sanity 天花板（防误填天文数字
// 把发现打成全网扫描；发现目标来自任务 Scope 信息+限速）。
const MaxDiscoveryMaxHosts = 65536

// DiscoveryMaxHostsFromEnv env 可调发现上限。
// ARTEX_NEXT_DISCOVERY_MAX_HOSTS=<n>；缺省回 256，填了无效值
// 回 256 并打警告，超天花板截断并打警告。
func DiscoveryMaxHostsFromEnv(getenv func(string) string) int {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := strings.TrimSpace(getenv("ARTEX_NEXT_DISCOVERY_MAX_HOSTS"))
	if raw == "" {
		return DefaultDiscoveryMaxHosts
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		warnInvalidEnvOnce("ARTEX_NEXT_DISCOVERY_MAX_HOSTS", raw, "默认值 256")
		return DefaultDiscoveryMaxHosts
	}
	if n > MaxDiscoveryMaxHosts {
		warnInvalidEnvOnce("ARTEX_NEXT_DISCOVERY_MAX_HOSTS", raw, "上限 65536（已截断）")
		return MaxDiscoveryMaxHosts
	}
	return n
}

// ClampDiscoveryMaxHosts UI 设置值归一（<=0 回默认，超天花板截断）。
func ClampDiscoveryMaxHosts(n int) int {
	if n <= 0 {
		return DefaultDiscoveryMaxHosts
	}
	if n > MaxDiscoveryMaxHosts {
		return MaxDiscoveryMaxHosts
	}
	return n
}

// AutoPipelineEnabledFromEnv M4：自动流水线默认开，
// ARTEX_NEXT_AUTO_PIPELINE=off/false/0/no 显式关。
func AutoPipelineEnabledFromEnv(getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	return envBoolOr(getenv, "ARTEX_NEXT_AUTO_PIPELINE", true)
}

// FollowupMaxDepthFromEnv 低项：续跳深度可配，默认 3，
// ARTEX_NEXT_FOLLOWUP_MAX_DEPTH=<n>（1..32，防误填无限续跳）。
func FollowupMaxDepthFromEnv(getenv func(string) string) int {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := strings.TrimSpace(getenv("ARTEX_NEXT_FOLLOWUP_MAX_DEPTH"))
	if raw == "" {
		return 3
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		warnInvalidEnvOnce("ARTEX_NEXT_FOLLOWUP_MAX_DEPTH", raw, "默认值 3")
		return 3
	}
	if n > 32 {
		warnInvalidEnvOnce("ARTEX_NEXT_FOLLOWUP_MAX_DEPTH", raw, "上限 32（已截断）")
		return 32
	}
	return n
}

// --- M2 专用测试账户认证验证 ---

// TestAccountAuth 专用测试账户（授权方提供的验证账户，非真实
// 用户凭据收集）：凭据只接受 env:NAME/keyring:NAME 引用。
type TestAccountAuth struct {
	// Protocol 第十二轮 H4 补齐：http-basic|http-bearer|
	// http-form|ldap-bind|ldaps-bind|winrm|ssh|smb。
	Protocol      string `json:"protocol"`
	Username      string `json:"username,omitempty"`
	CredentialRef string `json:"credential_ref"` // env:NAME|keyring:NAME
	// LoginPath http/winrm 协议的验证路径（http-basic/bearer
	// 默认 /，http-form 默认 /login，winrm 默认 /wsman 且裸
	// 主机 https:5986 优先，第十三轮 M3）；进审批绑定，
	// 批准后换路径失效（H4）。
	LoginPath string `json:"login_path,omitempty"`
	// AllowSelfSigned 显式允许自签/未知证书（https/ldaps/
	// winrm-https）与未知 SSH 主机密钥；默认严格校验。
	// 进审批绑定。
	AllowSelfSigned bool `json:"allow_self_signed,omitempty"`
	// Domain SMB/WinRM 域（可空，SMB 空时取服务端通告域）。
	Domain string `json:"domain,omitempty"`
	// FormUsernameField/FormPasswordField http-form 表单字段名
	// （默认 username/password）；进审批绑定。
	FormUsernameField string `json:"form_username_field,omitempty"`
	FormPasswordField string `json:"form_password_field,omitempty"`
}

// Validate 校验测试账户声明（明文凭据拒绝）。
func (a *TestAccountAuth) Validate() error {
	if a == nil {
		return nil
	}
	switch a.Protocol {
	case "http-basic", "http-bearer", "http-form", "ldap-bind",
		"ldaps-bind", "winrm", "ssh", "smb":
	default:
		return fmt.Errorf("next: 测试账户 protocol %q 无效（http-basic|http-bearer|http-form|ldap-bind|ldaps-bind|winrm|ssh|smb）", a.Protocol)
	}
	// login_path 只接受站内绝对路径，防批准后换到站外/注入头。
	if lp := strings.TrimSpace(a.LoginPath); lp != "" {
		if !strings.HasPrefix(lp, "/") || strings.Contains(lp, "://") ||
			strings.ContainsAny(lp, "\r\n\x00") {
			return errors.New("next: 测试账户 login_path 须为 / 开头的站内路径")
		}
	}
	for _, f := range []string{a.FormUsernameField, a.FormPasswordField} {
		if f != "" && !regexp.MustCompile(`^[A-Za-z0-9_\-\[\]]+$`).MatchString(f) {
			return errors.New("next: 测试账户表单字段名无效")
		}
	}
	if a.Protocol != "http-bearer" && strings.TrimSpace(a.Username) == "" {
		return errors.New("next: 测试账户 username 必填")
	}
	ref := strings.TrimSpace(a.CredentialRef)
	if !strings.HasPrefix(ref, "env:") && !strings.HasPrefix(ref, "keyring:") {
		return fmt.Errorf("%w: 测试账户 credential_ref 只接受 env:NAME/keyring:NAME 引用", ErrPlaintextCredential)
	}
	if !validSecretRef(ref) {
		return errors.New("next: 测试账户 credential_ref 引用无效")
	}
	return nil
}

// AuthVerifyResult 测试账户认证验证结果（无凭据值）。
type AuthVerifyResult struct {
	Status   string `json:"status"` // auth_validated|auth_rejected|auth_inconclusive|auth_error
	Protocol string `json:"protocol"`
	Username string `json:"username,omitempty"`
	Detail   string `json:"detail"`
}

// VerifyTestAccountAuth 在授权 Scope 内用专用测试账户做一次
// 认证验证。http 协议先无凭据基线请求：基线已 2xx 说明端点
// 公开，结论 inconclusive 不误报；基线 401/403 且带凭据 2xx/3xx
// 才 validated。ldap-bind 做一次 simple bind 后立即 unbind。
func VerifyTestAccountAuth(ctx context.Context, scope Scope, target string,
	acct *TestAccountAuth) (*AuthVerifyResult, error) {
	if acct == nil {
		return nil, errors.New("next: 测试账户为空")
	}
	if err := acct.Validate(); err != nil {
		return nil, err
	}
	secret := resolveSecretRefValue(ctx, acct.CredentialRef)
	if secret == "" {
		return &AuthVerifyResult{Status: "auth_error", Protocol: acct.Protocol,
			Username: acct.Username, Detail: "凭据引用解析为空（env/keyring 未配置）"}, nil
	}
	switch acct.Protocol {
	case "ldap-bind", "ldaps-bind":
		return ldapBindVerify(ctx, scope, target, acct, secret)
	case "http-form":
		return httpFormVerify(ctx, scope, target, acct, secret)
	case "winrm":
		return winrmVerify(ctx, scope, target, acct, secret)
	case "ssh":
		return sshVerify(ctx, scope, target, acct, secret)
	case "smb":
		return smbVerify(ctx, scope, target, acct, secret)
	default:
		return httpAuthVerify(ctx, scope, target, acct, secret)
	}
}

func httpAuthVerify(ctx context.Context, scope Scope, target string,
	acct *TestAccountAuth, secret string) (*AuthVerifyResult, error) {
	u, err := authTargetURL(target, acct.LoginPath)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{Proxy: nil,
			DialContext: SafeDialContext(scope, 3*time.Second),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12,
				InsecureSkipVerify: acct.AllowSelfSigned}}, //nolint:gosec // 显式自签选项（审批绑定）
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // 不跟随，防跳出授权范围
		},
	}
	do := func(withAuth bool) (int, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return 0, err
		}
		if withAuth {
			if acct.Protocol == "http-basic" {
				req.SetBasicAuth(acct.Username, secret)
			} else {
				req.Header.Set("Authorization", "Bearer "+secret)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		_ = resp.Body.Close()
		return resp.StatusCode, nil
	}
	base, err := do(false)
	if err != nil {
		return &AuthVerifyResult{Status: "auth_error", Protocol: acct.Protocol,
			Username: acct.Username, Detail: "基线请求失败: " + Redact(err.Error())}, nil
	}
	code, err := do(true)
	if err != nil {
		return &AuthVerifyResult{Status: "auth_error", Protocol: acct.Protocol,
			Username: acct.Username, Detail: "认证请求失败: " + Redact(err.Error())}, nil
	}
	res := &AuthVerifyResult{Protocol: acct.Protocol, Username: acct.Username}
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		res.Status = "auth_rejected"
		res.Detail = fmt.Sprintf("测试账户认证被拒（HTTP %d，基线 %d）", code, base)
	case base >= 200 && base < 400:
		res.Status = "auth_inconclusive"
		res.Detail = fmt.Sprintf("无凭据基线已可访问（HTTP %d），端点公开，认证结论不确定（带凭据 %d）", base, code)
	case code >= 200 && code < 400:
		res.Status = "auth_validated"
		res.Detail = fmt.Sprintf("测试账户认证通过（基线 HTTP %d → 带凭据 %d）", base, code)
	default:
		res.Status = "auth_inconclusive"
		res.Detail = fmt.Sprintf("认证响应不确定（基线 HTTP %d，带凭据 %d）", base, code)
	}
	return res, nil
}

// authTargetURL 目标归一为 http(s) URL：裸主机默认 http，
// host:port 按 443/8443 推 https；路径取 LoginPath 或目标自带。
func authTargetURL(target, loginPath string) (string, error) {
	t := strings.TrimSpace(target)
	if strings.Contains(t, "://") {
		u, err := url.Parse(t)
		if err != nil || u.Host == "" {
			return "", fmt.Errorf("next: 测试账户目标无效 %q", target)
		}
		if loginPath != "" {
			u.Path = loginPath
		}
		if u.Path == "" {
			u.Path = "/"
		}
		return u.String(), nil
	}
	host := t
	scheme := "http"
	if h, p, err := net.SplitHostPort(t); err == nil {
		host = net.JoinHostPort(h, p)
		if p == "443" || p == "8443" {
			scheme = "https"
		}
	}
	path := loginPath
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return scheme + "://" + host + path, nil
}

// ldapBindVerify LDAP simple bind 一次验证（BER 手工编码，
// bind 后立即 unbind，不做目录查询）。
func ldapBindVerify(ctx context.Context, scope Scope, target string,
	acct *TestAccountAuth, secret string) (*AuthVerifyResult, error) {
	host := hostOf(target)
	port := 389
	useTLS := acct.Protocol == "ldaps-bind" ||
		strings.HasPrefix(strings.ToLower(strings.TrimSpace(target)), "ldaps://")
	if useTLS {
		port = 636
	}
	if _, ps, err := net.SplitHostPort(strings.TrimSpace(target)); err == nil {
		if p, err := strconv.Atoi(ps); err == nil && p > 0 {
			port = p
			if p == 636 {
				useTLS = true
			}
		}
	}
	dial := SafeDialContext(scope, 3*time.Second)
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err == nil && useTLS {
		tlsConn := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS12,
			ServerName: host, InsecureSkipVerify: acct.AllowSelfSigned}) //nolint:gosec // 显式自签选项
		if herr := tlsConn.HandshakeContext(ctx); herr != nil {
			_ = conn.Close()
			return &AuthVerifyResult{Status: "auth_error", Protocol: acct.Protocol,
				Username: acct.Username, Detail: "LDAPS TLS 握手失败: " + Redact(herr.Error())}, nil
		}
		conn = tlsConn
	}
	if err != nil {
		return &AuthVerifyResult{Status: "auth_error", Protocol: acct.Protocol,
			Username: acct.Username, Detail: "LDAP 连接失败: " + Redact(err.Error())}, nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := conn.Write(ldapBindRequest(1, acct.Username, secret)); err != nil {
		return &AuthVerifyResult{Status: "auth_error", Protocol: acct.Protocol,
			Username: acct.Username, Detail: "LDAP bind 发送失败"}, nil
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil || n == 0 {
		return &AuthVerifyResult{Status: "auth_error", Protocol: acct.Protocol,
			Username: acct.Username, Detail: "LDAP bind 无响应"}, nil
	}
	_, _ = conn.Write(ldapUnbindRequest(2))
	code, ok := ldapResultCode(buf[:n])
	res := &AuthVerifyResult{Protocol: acct.Protocol, Username: acct.Username}
	switch {
	case ok && code == 0:
		res.Status = "auth_validated"
		res.Detail = "测试账户 LDAP simple bind 成功（已 unbind）"
	case ok:
		res.Status = "auth_rejected"
		res.Detail = fmt.Sprintf("测试账户 LDAP bind 被拒（resultCode=%d）", code)
	default:
		res.Status = "auth_inconclusive"
		res.Detail = "LDAP bind 响应无法解析"
	}
	return res, nil
}

func berLen(n int) []byte {
	if n < 128 {
		return []byte{byte(n)}
	}
	var tmp []byte
	for n > 0 {
		tmp = append([]byte{byte(n)}, tmp...)
		n >>= 8
	}
	return append([]byte{0x80 | byte(len(tmp))}, tmp...)
}

func berTLV(tag byte, val []byte) []byte {
	out := []byte{tag}
	out = append(out, berLen(len(val))...)
	return append(out, val...)
}

// ldapBindRequest LDAPMessage{messageID, bindRequest[APPLICATION 0]
// {version 3, name, simple[0] password}}。
func ldapBindRequest(id int, dn, password string) []byte {
	body := berTLV(0x02, []byte{3})
	body = append(body, berTLV(0x04, []byte(dn))...)
	body = append(body, berTLV(0x80, []byte(password))...)
	msg := berTLV(0x02, []byte{byte(id)})
	msg = append(msg, berTLV(0x60, body)...)
	return berTLV(0x30, msg)
}

func ldapUnbindRequest(id int) []byte {
	msg := berTLV(0x02, []byte{byte(id)})
	msg = append(msg, berTLV(0x42, nil)...)
	return berTLV(0x30, msg)
}

// ldapResultCode 解析 BindResponse[APPLICATION 1] 首个 ENUMERATED。
func ldapResultCode(data []byte) (int, bool) {
	// 跳过外层 SEQUENCE 与 messageID，找 0x61 后首个 0x0a。
	for i := 0; i+2 < len(data); i++ {
		if data[i] != 0x61 {
			continue
		}
		j := i + 1
		if j >= len(data) {
			return 0, false
		}
		l := int(data[j])
		j++
		if l&0x80 != 0 {
			j += l & 0x7f
		}
		if j+2 < len(data) && data[j] == 0x0a {
			ln := int(data[j+1])
			if ln >= 1 && j+2 < len(data) {
				return int(data[j+2]), true
			}
		}
		return 0, false
	}
	return 0, false
}

// --- 低项：批准档案迁移 ---

// ApprovalArchive 批准档案（跨实例迁移形态）。只含审批元数据
// 与绑定哈希，不含任何凭据值。
type ApprovalArchive struct {
	Version    int        `json:"version"`
	ExportedAt time.Time  `json:"exported_at"`
	Approvals  []Approval `json:"approvals"`
}

// ExportApprovals 导出全部批准档案（内存+落库合并口径）。
func (m *ApprovalManager) ExportApprovals(ctx context.Context) ApprovalArchive {
	rows := m.List(ctx, "", "")
	sort.Slice(rows, func(i, j int) bool { return rows[i].CreatedAt.Before(rows[j].CreatedAt) })
	return ApprovalArchive{Version: 1, ExportedAt: time.Now(), Approvals: rows}
}

// ImportApprovals 导入批准档案：已存在 ID 跳过；已消费/已过期/
// 已执行批准不复活（导入后仍不可用）；pending/approved 未过期
// 保留原状态与绑定，落库同步。返回 (导入数, 跳过数)。
func (m *ApprovalManager) ImportApprovals(ctx context.Context, arc ApprovalArchive) (int, int, error) {
	// 第十二轮：整档校验（结构/绑定/明文凭据），无效整档拒绝。
	if err := ValidateApprovalArchive(arc); err != nil {
		return 0, 0, err
	}
	imported, skipped := 0, 0
	for _, row := range arc.Approvals {
		if row.ID == "" {
			skipped++
			continue
		}
		m.mu.Lock()
		if _, exists := m.byID[row.ID]; exists {
			m.mu.Unlock()
			skipped++
			continue
		}
		cp := row
		// 不复活：消费/过期/执行过的批准导入后强制不可用。
		if cp.Consumed || cp.Status == "executed" || cp.expired() {
			cp.Consumed = true
			if cp.Status == "approved" {
				cp.Status = "executed"
			}
		}
		m.byID[cp.ID] = &cp
		m.mu.Unlock()
		if m.Store != nil {
			_ = m.Store.SaveApproval(ctx, &cp)
		}
		imported++
	}
	if m.Logger != nil {
		m.Logger.WithCategory(LogApproval).Info(ctx, "approvals imported",
			"imported", imported, "skipped", skipped)
	}
	return imported, skipped, nil
}

// MarshalApprovalArchive / UnmarshalApprovalArchive JSON 形态。
func MarshalApprovalArchive(arc ApprovalArchive) ([]byte, error) { return json.Marshal(arc) }
func UnmarshalApprovalArchive(raw []byte) (ApprovalArchive, error) {
	var arc ApprovalArchive
	err := json.Unmarshal(raw, &arc)
	return arc, err
}
