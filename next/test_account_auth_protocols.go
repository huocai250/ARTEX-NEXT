// 第十二轮修复 H4：测试账户补表单/WinRM/SSH/SMB、自签
// 证书选项、LDAPS（test_account_auth_core.go）、login_path 进审批
// （lateral_params.go lateralParams）。
// 作者：火柴(huocai250)，AGPL-3.0。
// 全部验证只在授权 Scope 内、凭据只经引用解析、单次尝试
// （不做口令爆破/多凭据轮试）、结果不含凭据值。
package next

import (
	"context"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4" //nolint:staticcheck // NTLMv2 协议必需
	"golang.org/x/crypto/ssh"
)

// maxAuthVerifyBodyBytes 限制一次账户验证读取的 HTTP 响应体。
// 表单验证只检查登录页/提交结果中的密码框标记；超过上限时只保留
// 已读前缀，并禁止仅凭“没在前缀里看到密码框”宣布认证成功。
const maxAuthVerifyBodyBytes = maxResponseDrainBytes

func authHTTPClient(scope Scope, acct *TestAccountAuth) *http.Client {
	return &http.Client{
		Transport: &http.Transport{Proxy: nil,
			DialContext: SafeDialContext(scope, 0),
			TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12,
				InsecureSkipVerify: acct.AllowSelfSigned}}, //nolint:gosec // 显式自签选项（审批绑定）
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// httpFormVerify 表单登录验证：基线 GET 登录页，POST 表单
// 一次；重定向离开登录路径或响应不再含密码框判通过，
// 401/403 或仍回登录表单判拒绝，其余不确定不误报。
func httpFormVerify(ctx context.Context, scope Scope, target string,
	acct *TestAccountAuth, secret string) (*AuthVerifyResult, error) {
	// 第十三轮 M3：http-form 默认登录路径 /login（此前默认 /
	// 首页多无密码框，基线判定失效）；目标自带路径或显式
	// login_path 优先。
	loginPath := acct.LoginPath
	u, err := authTargetURL(target, loginPath)
	if err != nil {
		return nil, err
	}
	if loginPath == "" {
		if pu, perr := url.Parse(u); perr == nil &&
			(pu.Path == "" || pu.Path == "/") {
			pu.Path = "/login"
			u = pu.String()
			loginPath = "/login"
		} else if perr == nil {
			loginPath = pu.Path
		}
	}
	client := authHTTPClient(scope, acct)
	res := &AuthVerifyResult{Protocol: acct.Protocol, Username: acct.Username}
	baseReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	baseResp, err := client.Do(baseReq)
	if err != nil {
		res.Status = "auth_error"
		res.Detail = "表单基线请求失败: " + Redact(err.Error())
		return res, nil
	}
	baseBody, baseTruncated, baseReadErr := readHTTPBodyLimited(baseResp.Body, maxAuthVerifyBodyBytes)
	_ = baseResp.Body.Close()
	if baseReadErr != nil {
		res.Status = "auth_error"
		res.Detail = "表单基线响应读取失败: " + Redact(baseReadErr.Error())
		return res, nil
	}
	uf := acct.FormUsernameField
	if uf == "" {
		uf = "username"
	}
	pf := acct.FormPasswordField
	if pf == "" {
		pf = "password"
	}
	form := url.Values{uf: {acct.Username}, pf: {secret}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u,
		strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		res.Status = "auth_error"
		res.Detail = "表单登录请求失败: " + Redact(err.Error())
		return res, nil
	}
	body, postTruncated, postReadErr := readHTTPBodyLimited(resp.Body, maxAuthVerifyBodyBytes)
	_ = resp.Body.Close()
	if postReadErr != nil {
		res.Status = "auth_error"
		res.Detail = "表单登录响应读取失败: " + Redact(postReadErr.Error())
		return res, nil
	}
	if loginPath == "" {
		loginPath = "/login"
	}
	hasPw := func(b []byte) bool {
		lb := strings.ToLower(string(b))
		return strings.Contains(lb, `type="password"`) ||
			strings.Contains(lb, "type='password'") ||
			strings.Contains(lb, "type=password")
	}
	switch {
	case resp.StatusCode == http.StatusUnauthorized ||
		resp.StatusCode == http.StatusForbidden:
		res.Status = "auth_rejected"
		res.Detail = fmt.Sprintf("测试账户表单登录被拒（HTTP %d）", resp.StatusCode)
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		loc := resp.Header.Get("Location")
		if loc != "" && !strings.Contains(loc, loginPath) {
			res.Status = "auth_validated"
			res.Detail = fmt.Sprintf("测试账户表单登录通过（重定向离开登录页 HTTP %d）", resp.StatusCode)
		} else {
			res.Status = "auth_rejected"
			res.Detail = "测试账户表单登录后仍重定向回登录页"
		}
	case resp.StatusCode >= 200 && resp.StatusCode < 300 && hasPw(baseBody) && !hasPw(body) && !postTruncated:
		res.Status = "auth_validated"
		res.Detail = "测试账户表单登录通过（响应不再含密码框）"
	case resp.StatusCode >= 200 && resp.StatusCode < 300 && hasPw(body):
		res.Status = "auth_rejected"
		res.Detail = "测试账户表单登录后仍回登录表单"
	case resp.StatusCode >= 200 && resp.StatusCode < 300 && (baseTruncated || postTruncated):
		res.Status = "auth_inconclusive"
		res.Detail = fmt.Sprintf("表单登录响应超过 %d 字节验证读取上限，仅检查了响应前缀，无法确认认证结果",
			maxAuthVerifyBodyBytes)
	default:
		res.Status = "auth_inconclusive"
		res.Detail = fmt.Sprintf("表单登录响应不确定（基线 HTTP %d，提交 %d）",
			baseResp.StatusCode, resp.StatusCode)
	}
	return res, nil
}

// winrmTargetURL 第十三轮 M3：WinRM https 优先——裸主机
// （无 scheme 无端口）默认 https:5986，不再默认 http:5985
// 明文 Basic；显式 http:// 或 :5985 尊重操作者选择，
// :5986/443/8443 推 https，其余显式端口默认 https。
func winrmTargetURL(target, loginPath string) (string, error) {
	t := strings.TrimSpace(target)
	if strings.Contains(t, "://") {
		u, err := authTargetURL(t, loginPath)
		if err != nil {
			return "", err
		}
		pu, perr := url.Parse(u)
		if perr != nil {
			return "", perr
		}
		if pu.Port() == "" {
			port := "5985"
			if pu.Scheme == "https" {
				port = "5986"
			}
			pu.Host = net.JoinHostPort(pu.Hostname(), port)
		}
		return pu.String(), nil
	}
	host := t
	scheme, port := "https", "5986"
	if h, p, err := net.SplitHostPort(t); err == nil {
		host = h
		port = p
		if p == "5985" {
			scheme = "http"
		}
	}
	path := loginPath
	if path == "" {
		path = "/wsman"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return scheme + "://" + net.JoinHostPort(host, port) + path, nil
}

// winrmVerify WinRM 验证：WS-Man Identify 一次请求，
// Basic 认证（域用户 DOMAIN\user）；基线 401 且带凭据
// 200 判通过，带凭据仍 401 判拒绝（Negotiate-only 服务
// 结论不确定并明示，不冒充通过）。
func winrmVerify(ctx context.Context, scope Scope, target string,
	acct *TestAccountAuth, secret string) (*AuthVerifyResult, error) {
	loginPath := acct.LoginPath
	if loginPath == "" {
		loginPath = "/wsman"
	}
	u, err := winrmTargetURL(target, loginPath)
	if err != nil {
		return nil, err
	}
	const identify = `<?xml version="1.0" encoding="UTF-8"?>` +
		`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" ` +
		`xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">` +
		`<s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>`
	client := authHTTPClient(scope, acct)
	res := &AuthVerifyResult{Protocol: acct.Protocol, Username: acct.Username}
	do := func(withAuth bool) (int, string, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u,
			strings.NewReader(identify))
		if err != nil {
			return 0, "", err
		}
		req.Header.Set("Content-Type", "application/soap+xml;charset=UTF-8")
		if withAuth {
			user := acct.Username
			if acct.Domain != "" && !strings.Contains(user, "\\") {
				user = acct.Domain + "\\" + user
			}
			req.SetBasicAuth(user, secret)
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", err
		}
		// WinRM 只依据状态码和认证挑战头判断；排空正文仅用于复用连接。
		// 最多读取固定窗口，避免超大响应或无限流拖住验证。
		_, _ = io.CopyN(io.Discard, resp.Body, maxResponseDrainBytes)
		_ = resp.Body.Close()
		return resp.StatusCode, resp.Header.Get("WWW-Authenticate"), nil
	}
	base, _, err := do(false)
	if err != nil {
		res.Status = "auth_error"
		res.Detail = "WinRM 基线请求失败: " + Redact(err.Error())
		return res, nil
	}
	code, wwwAuth, err := do(true)
	if err != nil {
		res.Status = "auth_error"
		res.Detail = "WinRM 认证请求失败: " + Redact(err.Error())
		return res, nil
	}
	switch {
	case code >= 200 && code < 300 && base == http.StatusUnauthorized:
		res.Status = "auth_validated"
		res.Detail = "测试账户 WinRM 认证通过（WS-Man Identify）"
	case code == http.StatusUnauthorized &&
		strings.Contains(strings.ToLower(wwwAuth), "negotiate") &&
		!strings.Contains(strings.ToLower(wwwAuth), "basic"):
		res.Status = "auth_inconclusive"
		res.Detail = "WinRM 服务仅接受 Negotiate/NTLM，Basic 验证不确定"
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		res.Status = "auth_rejected"
		res.Detail = fmt.Sprintf("测试账户 WinRM 认证被拒（HTTP %d，基线 %d）", code, base)
	case code >= 200 && code < 300:
		res.Status = "auth_inconclusive"
		res.Detail = fmt.Sprintf("WinRM 无凭据基线已可访问（HTTP %d），结论不确定", base)
	default:
		res.Status = "auth_inconclusive"
		res.Detail = fmt.Sprintf("WinRM 响应不确定（基线 HTTP %d，带凭据 %d）", base, code)
	}
	return res, nil
}

// sshVerify SSH 密码认证一次验证。主机密钥：AllowSelfSigned
// 显式开启才接受未知主机密钥并回告指纹；未开启时结论
// 不确定并给出指纹供核对，不静默信任。
func sshVerify(ctx context.Context, scope Scope, target string,
	acct *TestAccountAuth, secret string) (*AuthVerifyResult, error) {
	host := hostOf(target)
	port := 22
	if _, ps, err := net.SplitHostPort(strings.TrimSpace(target)); err == nil {
		if p, err := strconv.Atoi(ps); err == nil && p > 0 {
			port = p
		}
	}
	res := &AuthVerifyResult{Protocol: acct.Protocol, Username: acct.Username}
	dial := SafeDialContext(scope, 0)
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		res.Status = "auth_error"
		res.Detail = "SSH 连接失败: " + Redact(err.Error())
		return res, nil
	}
	defer conn.Close()
	var fingerprint string
	cfg := &ssh.ClientConfig{
		User: acct.Username,
		Auth: []ssh.AuthMethod{ssh.Password(secret)},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			if acct.AllowSelfSigned {
				return nil
			}
			return fmt.Errorf("未知 SSH 主机密钥 %s", fingerprint)
		},
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn,
		net.JoinHostPort(host, strconv.Itoa(port)), cfg)
	if err != nil {
		switch {
		case fingerprint != "" && !acct.AllowSelfSigned:
			res.Status = "auth_inconclusive"
			res.Detail = "SSH 主机密钥未确认（" + fingerprint +
				"），核对后启用 allow_self_signed 重试"
		case strings.Contains(err.Error(), "unable to authenticate") ||
			strings.Contains(err.Error(), "auth"):
			res.Status = "auth_rejected"
			res.Detail = "测试账户 SSH 密码认证被拒"
		default:
			res.Status = "auth_error"
			res.Detail = "SSH 握手失败: " + Redact(err.Error())
		}
		return res, nil
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	_ = client.Close()
	res.Status = "auth_validated"
	res.Detail = "测试账户 SSH 密码认证通过（主机密钥 " + fingerprint + "）"
	return res, nil
}

// --- SMB2 + NTLMSSP（NTLMv2）单次会话验证 ---

func utf16le(s string) []byte {
	u := utf16.Encode([]rune(s))
	out := make([]byte, 2*len(u))
	for i, c := range u {
		binary.LittleEndian.PutUint16(out[2*i:], c)
	}
	return out
}

func hmacMD5(key, data []byte) []byte {
	m := hmac.New(md5.New, key)
	m.Write(data)
	return m.Sum(nil)
}

// ntowfv2 NTLMv2 密钥派生（MS-NLMP 3.3.2）。
func ntowfv2(password, user, domain string) []byte {
	h := md4.New()
	h.Write(utf16le(password))
	return hmacMD5(h.Sum(nil), utf16le(strings.ToUpper(user)+domain))
}

// ntlmv2Response 计算 NtChallengeResponse（NTProofStr+blob）。
func ntlmv2Response(password, user, domain string, serverChallenge,
	targetInfo, clientChallenge []byte, timestamp uint64) []byte {
	blob := []byte{0x01, 0x01, 0, 0, 0, 0, 0, 0}
	var ts [8]byte
	binary.LittleEndian.PutUint64(ts[:], timestamp)
	blob = append(blob, ts[:]...)
	blob = append(blob, clientChallenge...)
	blob = append(blob, 0, 0, 0, 0)
	blob = append(blob, targetInfo...)
	blob = append(blob, 0, 0, 0, 0)
	proof := hmacMD5(ntowfv2(password, user, domain),
		append(append([]byte{}, serverChallenge...), blob...))
	return append(proof, blob...)
}

func smb2Header(command uint16, messageID uint64, sessionID uint64,
	bodyLen int) []byte {
	hdr := make([]byte, 64)
	copy(hdr, []byte{0xfe, 'S', 'M', 'B'})
	binary.LittleEndian.PutUint16(hdr[4:], 64)
	binary.LittleEndian.PutUint16(hdr[12:], command)
	binary.LittleEndian.PutUint16(hdr[14:], 1) // credit request
	binary.LittleEndian.PutUint64(hdr[24:], messageID)
	binary.LittleEndian.PutUint64(hdr[40:], sessionID)
	_ = bodyLen
	return hdr
}

func smb2Send(conn net.Conn, pkt []byte) error {
	var frame [4]byte
	binary.BigEndian.PutUint32(frame[:], uint32(len(pkt)))
	if _, err := conn.Write(frame[:]); err != nil {
		return err
	}
	_, err := conn.Write(pkt)
	return err
}

func smb2Recv(conn net.Conn) ([]byte, error) {
	var frame [4]byte
	if _, err := io.ReadFull(conn, frame[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(frame[:]) & 0x00ffffff
	if n < 64 || n > 1<<20 {
		return nil, fmt.Errorf("SMB2 响应长度无效 %d", n)
	}
	buf := make([]byte, n)
	_, err := io.ReadFull(conn, buf)
	return buf, err
}

func smb2Status(pkt []byte) uint32 {
	if len(pkt) < 16 {
		return 0xffffffff
	}
	return binary.LittleEndian.Uint32(pkt[8:12])
}

// smbSecurityBuffer 从 SMB2 响应体取 SecurityBuffer
// （negotiate/session-setup 响应同为 offset/length 在
// 体内固定偏移：negotiate 64+56，session-setup 64+4）。
func smbSecurityBuffer(pkt []byte, bodyOff int) []byte {
	if len(pkt) < bodyOff+4 {
		return nil
	}
	off := int(binary.LittleEndian.Uint16(pkt[bodyOff:]))
	ln := int(binary.LittleEndian.Uint16(pkt[bodyOff+2:]))
	if off < 64 || off+ln > len(pkt) || ln == 0 {
		return nil
	}
	return pkt[off : off+ln]
}

func ntlmsspNegotiate() []byte {
	msg := make([]byte, 32)
	copy(msg, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:], 1)
	// UNICODE|REQUEST_TARGET|NTLM|EXTENDED_SESSIONSECURITY|
	// TARGET_INFO|VERSION 不声明（简化兼容）。
	binary.LittleEndian.PutUint32(msg[12:], 0x00088201)
	return msg
}

// parseNTLMChallenge 解析 type2：server challenge/target info/域。
func parseNTLMChallenge(msg []byte) (challenge, targetInfo []byte, domain string, ok bool) {
	if len(msg) < 48 || string(msg[:8]) != "NTLMSSP\x00" ||
		binary.LittleEndian.Uint32(msg[8:]) != 2 {
		return nil, nil, "", false
	}
	challenge = append([]byte{}, msg[24:32]...)
	tiLen := int(binary.LittleEndian.Uint16(msg[40:]))
	tiOff := int(binary.LittleEndian.Uint32(msg[44:]))
	if tiOff+tiLen <= len(msg) && tiLen > 0 {
		targetInfo = append([]byte{}, msg[tiOff:tiOff+tiLen]...)
	}
	// AV pairs 找 NbDomainName(2)/DnsDomainName(4)。
	for i := 0; i+4 <= len(targetInfo); {
		id := binary.LittleEndian.Uint16(targetInfo[i:])
		ln := int(binary.LittleEndian.Uint16(targetInfo[i+2:]))
		i += 4
		if id == 0 || i+ln > len(targetInfo) {
			break
		}
		if (id == 2 || id == 4) && domain == "" {
			raw := targetInfo[i : i+ln]
			var runes []rune
			for j := 0; j+1 < len(raw); j += 2 {
				runes = append(runes, rune(binary.LittleEndian.Uint16(raw[j:])))
			}
			domain = string(runes)
		}
		i += ln
	}
	return challenge, targetInfo, domain, true
}

func ntlmsspAuthenticate(user, domain string, ntResponse []byte) []byte {
	// 固定头 64 字节 + payload（domain/user/workstation/ntlm）。
	domB, userB := utf16le(domain), utf16le(user)
	headerLen := 64
	off := headerLen
	putField := func(msg []byte, at int, data []byte) {
		binary.LittleEndian.PutUint16(msg[at:], uint16(len(data)))
		binary.LittleEndian.PutUint16(msg[at+2:], uint16(len(data)))
		binary.LittleEndian.PutUint32(msg[at+4:], uint32(off))
		off += len(data)
	}
	msg := make([]byte, headerLen)
	copy(msg, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(msg[8:], 3)
	putField(msg, 12, nil)        // LmChallengeResponse 空
	putField(msg, 20, ntResponse) // NtChallengeResponse
	putField(msg, 28, domB)       // DomainName
	putField(msg, 36, userB)      // UserName
	putField(msg, 44, nil)        // Workstation
	// NegotiateFlags 与 type1 一致 + UNICODE。
	binary.LittleEndian.PutUint32(msg[60:], 0x00088201)
	msg = append(msg, ntResponse...)
	msg = append(msg, domB...)
	msg = append(msg, userB...)
	return msg
}

// smbVerify SMB2 协商 + NTLMSSP 会话建立一次验证：
// STATUS_SUCCESS 通过、STATUS_LOGON_FAILURE 拒绝、
// 其余状态不确定并回告状态码。
func smbVerify(ctx context.Context, scope Scope, target string,
	acct *TestAccountAuth, secret string) (*AuthVerifyResult, error) {
	host := hostOf(target)
	port := 445
	if _, ps, err := net.SplitHostPort(strings.TrimSpace(target)); err == nil {
		if p, err := strconv.Atoi(ps); err == nil && p > 0 {
			port = p
		}
	}
	res := &AuthVerifyResult{Protocol: acct.Protocol, Username: acct.Username}
	dial := SafeDialContext(scope, 0)
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		res.Status = "auth_error"
		res.Detail = "SMB 连接失败: " + Redact(err.Error())
		return res, nil
	}
	defer conn.Close()
	// NEGOTIATE（SMB 2.0.2/2.1，避免 3.1.1 预认证上下文）。
	negBody := make([]byte, 36)
	binary.LittleEndian.PutUint16(negBody[0:], 36)
	binary.LittleEndian.PutUint16(negBody[2:], 2) // dialect count
	binary.LittleEndian.PutUint16(negBody[4:], 1) // signing enabled
	_, _ = rand.Read(negBody[12:28])              // client guid
	negBody = append(negBody, 0x02, 0x02, 0x10, 0x02)
	if err := smb2Send(conn, append(smb2Header(0, 0, 0, len(negBody)), negBody...)); err != nil {
		res.Status = "auth_error"
		res.Detail = "SMB 协商发送失败"
		return res, nil
	}
	pkt, err := smb2Recv(conn)
	if err != nil || smb2Status(pkt) != 0 {
		res.Status = "auth_error"
		res.Detail = fmt.Sprintf("SMB 协商失败（status=0x%08x）", smb2Status(pkt))
		return res, nil
	}
	sessionSetup := func(msgID, sessionID uint64, blob []byte) ([]byte, error) {
		body := make([]byte, 24)
		binary.LittleEndian.PutUint16(body[0:], 25)
		body[3] = 1 // security mode: signing enabled
		binary.LittleEndian.PutUint16(body[12:], uint16(64+24))
		binary.LittleEndian.PutUint16(body[14:], uint16(len(blob)))
		pkt := append(smb2Header(1, msgID, sessionID, len(body)+len(blob)), body...)
		pkt = append(pkt, blob...)
		if err := smb2Send(conn, pkt); err != nil {
			return nil, err
		}
		return smb2Recv(conn)
	}
	pkt, err = sessionSetup(1, 0, ntlmsspNegotiate())
	if err != nil {
		res.Status = "auth_error"
		res.Detail = "SMB 会话建立发送失败"
		return res, nil
	}
	if st := smb2Status(pkt); st != 0xc0000016 { // MORE_PROCESSING_REQUIRED
		res.Status = "auth_inconclusive"
		res.Detail = fmt.Sprintf("SMB 会话建立响应不确定（status=0x%08x）", st)
		return res, nil
	}
	sessionID := binary.LittleEndian.Uint64(pkt[40:48])
	challenge, targetInfo, srvDomain, ok := parseNTLMChallenge(
		smbSecurityBuffer(pkt, 64+4))
	if !ok {
		res.Status = "auth_inconclusive"
		res.Detail = "SMB NTLMSSP 挑战无法解析"
		return res, nil
	}
	domain := acct.Domain
	if domain == "" {
		domain = srvDomain
	}
	clientChallenge := make([]byte, 8)
	_, _ = rand.Read(clientChallenge)
	// FILETIME 时间戳（1601 纪元 100ns）。
	ts := uint64(time.Now().Unix()+11644473600) * 10000000
	ntResp := ntlmv2Response(secret, acct.Username, domain,
		challenge, targetInfo, clientChallenge, ts)
	pkt, err = sessionSetup(2, sessionID,
		ntlmsspAuthenticate(acct.Username, domain, ntResp))
	if err != nil {
		res.Status = "auth_error"
		res.Detail = "SMB 认证发送失败"
		return res, nil
	}
	switch st := smb2Status(pkt); st {
	case 0:
		res.Status = "auth_validated"
		res.Detail = "测试账户 SMB NTLMv2 会话建立成功"
	case 0xc000006d, 0xc000006e, 0xc000006f, 0xc0000070, 0xc0000071, 0xc0000072:
		res.Status = "auth_rejected"
		res.Detail = fmt.Sprintf("测试账户 SMB 认证被拒（status=0x%08x）", st)
	default:
		res.Status = "auth_inconclusive"
		res.Detail = fmt.Sprintf("SMB 认证响应不确定（status=0x%08x）", st)
	}
	return res, nil
}
