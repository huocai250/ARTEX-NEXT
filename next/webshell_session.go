package next

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// 工具通道只内联一段方便模型阅读的 UTF-8 预览；完整字节仍在协议字段中。
	webShellSessionTextPreviewBytes = 256 * 1024
	webShellSessionMaxResponseBytes = 24 * 1024 * 1024
)

var webShellChallengePattern = regexp.MustCompile(`^[A-Za-z0-9._~-]{16,128}$`)

// webshellSessionReal 对已部署的 ARTEX 认证 WebShell 执行一次受限的 HTTP 请求。
// 这是无状态传输适配器：令牌只出现在本次请求头和函数栈，不落审计/输出，也不跟随重定向。
func webshellSessionReal(ctx context.Context, args map[string]any) (any, []any, error) {
	token := argString(args, "access_token")
	artifactID := strings.TrimSpace(argString(args, "artifact_id"))
	credentialSource := "access_token"
	if artifactID != "" {
		if !webShellArtifactIDPattern.MatchString(artifactID) {
			return nil, nil, fmt.Errorf("%w: artifact_id 格式无效", ErrParamInvalid)
		}
		artifact, ok := webShellArtifactVault.get(artifactID)
		if !ok {
			return nil, nil, fmt.Errorf("%w: artifact_id 不存在、已过期或当前进程已重启，请先重新生成", ErrParamInvalid)
		}
		if token != "" && token != artifact.Token {
			return nil, nil, fmt.Errorf("%w: artifact_id 与 access_token 不匹配，请仅使用 artifact_id", ErrParamInvalid)
		}
		token = artifact.Token
		credentialSource = "artifact_id"
	} else if !webShellAccessToken.MatchString(token) {
		return nil, nil, fmt.Errorf("%w: 需要 artifact_id 或格式有效的 access_token", ErrParamInvalid)
	}
	rawEndpoint := strings.TrimSpace(argString(args, "target"))
	u, err := url.Parse(rawEndpoint)
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.Fragment != "" {
		return nil, nil, fmt.Errorf("%w: target 须为不含用户信息、查询串或片段的 http(s) 端点", ErrParamInvalid)
	}
	u.Scheme = strings.ToLower(u.Scheme)
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, nil, fmt.Errorf("%w: target 仅支持 http 或 https 端点", ErrParamInvalid)
	}
	if u.Path == "" {
		u.Path = "/"
	}
	action := strings.ToLower(strings.TrimSpace(argString(args, "action")))
	if action == "" {
		action = "ping"
	}
	if !containsStr([]string{"ping", "exec", "list", "read", "write"}, action) {
		return nil, nil, fmt.Errorf("%w: action 只支持 ping、exec、list、read、write", ErrParamInvalid)
	}
	timeoutSec := argInt(args, "timeout_sec", 30)
	if timeoutSec < 1 || timeoutSec > 300 {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1-300 之间", ErrParamInvalid)
	}
	challenge := argString(args, "challenge")
	if challenge != "" {
		if action != "ping" {
			return nil, nil, fmt.Errorf("%w: challenge 仅用于 ping 控制验证", ErrParamInvalid)
		}
		if !webShellChallengePattern.MatchString(challenge) {
			return nil, nil, fmt.Errorf("%w: challenge 须为 16-128 位 URL 安全字符", ErrParamInvalid)
		}
	}

	form := url.Values{}
	form.Set("action", action)
	if challenge != "" {
		form.Set("challenge", challenge)
	}
	var writeBytes int
	switch action {
	case "exec":
		cmd := argString(args, "cmd")
		if strings.TrimSpace(cmd) == "" || strings.ContainsRune(cmd, '\x00') {
			return nil, nil, fmt.Errorf("%w: exec 需要非空 cmd", ErrParamInvalid)
		}
		if len(cmd) > 8192 {
			return nil, nil, fmt.Errorf("%w: cmd 超过 8192 字节", ErrParamInvalid)
		}
		form.Set("cmd", cmd)
	case "list", "read":
		p := argString(args, "path")
		if strings.TrimSpace(p) == "" || len(p) > 4096 || strings.ContainsRune(p, '\x00') {
			return nil, nil, fmt.Errorf("%w: %s 需要 1-4096 字节的 path", ErrParamInvalid, action)
		}
		form.Set("path", p)
	case "write":
		p := argString(args, "path")
		if strings.TrimSpace(p) == "" || len(p) > 4096 || strings.ContainsRune(p, '\x00') {
			return nil, nil, fmt.Errorf("%w: write 需要 1-4096 字节的 path", ErrParamInvalid)
		}
		encoded, present := args["data"].(string)
		if !present {
			return nil, nil, fmt.Errorf("%w: write 需要 Base64 字符串 data", ErrParamInvalid)
		}
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: write 的 data 不是合法标准 Base64", ErrParamInvalid)
		}
		if len(decoded) > webShellMaxTransferBytes {
			return nil, nil, fmt.Errorf("%w: write 数据超过 %d 字节", ErrParamInvalid, webShellMaxTransferBytes)
		}
		writeBytes = len(decoded)
		form.Set("path", p)
		form.Set("data", encoded)
	}

	scope, _ := scopeOrErr(ctx, "webshell_session")
	base := SafeHTTPClient(scope, 0, 0)
	transport := base.Transport
	if tr, ok := transport.(*http.Transport); ok {
		defer tr.CloseIdleConnections()
	}
	// 管理脚本的响应不应当把带认证的 POST 转到另一个位置；显式拒绝跟随。
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(runCtx, http.MethodPost, u.String(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, nil, fmt.Errorf("webshell_session: 构建请求失败: %s", webShellScrub(token, err.Error()))
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded; charset=UTF-8")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Cache-Control", "no-store")
	req.Header.Set("User-Agent", "ARTEX-NEXT-WebShell-Session/1.0")
	req.Header.Set("X-Artex-Key", token)

	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("webshell_session: 请求失败: %s", webShellScrub(token, err.Error()))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, webShellSessionMaxResponseBytes+1))
	if err != nil {
		return nil, nil, fmt.Errorf("webshell_session: 读取响应失败: %s", webShellScrub(token, err.Error()))
	}
	if len(body) > webShellSessionMaxResponseBytes {
		return nil, nil, fmt.Errorf("webshell_session: 响应超过 %d 字节的安全读取上限", webShellSessionMaxResponseBytes)
	}
	var remote map[string]any
	parseErr := json.Unmarshal(body, &remote)
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return nil, nil, fmt.Errorf("webshell_session: 远端返回 HTTP %d，未跟随重定向", resp.StatusCode)
		}
		code := ""
		if parseErr == nil {
			code = webShellRemoteError(remote["error"], token)
		}
		if code != "" {
			return nil, nil, fmt.Errorf("webshell_session: 远端返回 HTTP %d：%s", resp.StatusCode, code)
		}
		return nil, nil, fmt.Errorf("webshell_session: 远端返回 HTTP %d，认证失败或协议响应无效", resp.StatusCode)
	}
	if parseErr != nil || remote == nil {
		return nil, nil, fmt.Errorf("webshell_session: 远端 HTTP 200 响应不是合法 JSON 对象")
	}
	if ok, _ := remote["ok"].(bool); !ok {
		code := webShellRemoteError(remote["error"], token)
		if code == "" {
			code = "unknown_remote_error"
		}
		return nil, nil, fmt.Errorf("webshell_session: 远端拒绝 %s：%s", action, code)
	}

	endpoint := u.Scheme + "://" + u.Host + u.EscapedPath()
	result := map[string]any{
		"ok": true, "action": action, "endpoint": endpoint,
		"http_status": resp.StatusCode, "authenticated": true,
		"credential_source": credentialSource,
	}
	if artifactID != "" {
		result["artifact_id"] = artifactID
	}
	switch action {
	case "ping":
		for _, key := range []string{"os", "runtime", "user", "cwd"} {
			if value, ok := remote[key].(string); ok {
				result[key] = value
			}
		}
		if _, ok := result["runtime"]; !ok {
			return nil, nil, fmt.Errorf("webshell_session: ping 响应缺少 runtime 字段")
		}
		if challenge != "" {
			proof, proofOK := remote["proof"].(string)
			algorithm, _ := remote["proof_algorithm"].(string)
			if algorithm != "HMAC-SHA256" || !proofOK {
				return nil, nil, fmt.Errorf("webshell_session: 管理脚本未返回所要求的控制验证回执")
			}
			received, err := hex.DecodeString(proof)
			if err != nil || len(received) != sha256.Size {
				return nil, nil, fmt.Errorf("webshell_session: 管理脚本的控制验证回执格式无效")
			}
			digest := sha256.Sum256([]byte(token))
			key := []byte(hex.EncodeToString(digest[:]))
			mac := hmac.New(sha256.New, key)
			_, _ = mac.Write([]byte(challenge))
			expected := mac.Sum(nil)
			if !hmac.Equal(received, expected) {
				return nil, nil, fmt.Errorf("webshell_session: 管理脚本控制验证回执不匹配")
			}
			// A fresh client nonce plus a valid HMAC keyed by the deployment's
			// digest proves that this handler holds the key material and can
			// execute the management protocol. It is not an OS command receipt.
			evidenceID := "webshell-ping:hmac-sha256:" + hex.EncodeToString(expected[:12])
			result["control_verified"] = true
			result["proof_algorithm"] = algorithm
			result["evidence_refs"] = []any{evidenceID}
		}
	case "exec":
		rawExit, present := remote["exit_code"]
		if !present {
			return nil, nil, fmt.Errorf("webshell_session: exec 响应缺少 exit_code")
		}
		if rawExit == nil {
			result["exit_code"] = nil
		} else {
			code, ok := webShellInteger(rawExit)
			if !ok {
				return nil, nil, fmt.Errorf("webshell_session: exec 的 exit_code 不是整数")
			}
			result["exit_code"] = code
		}
		encoded, ok := remote["output_base64"].(string)
		if !ok {
			return nil, nil, fmt.Errorf("webshell_session: exec 响应缺少 output_base64")
		}
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(raw) > webShellMaxTransferBytes {
			return nil, nil, fmt.Errorf("webshell_session: exec 输出的 Base64 无效或超过传输上限")
		}
		result["output_base64"] = encoded
		result["output_bytes"] = len(raw)
		if fn, ok := remote["function"].(string); ok && fn != "" {
			result["function"] = fn
		}
		if text, truncated, ok := webShellTextPreview(raw); ok {
			result["output_text"] = text
			if truncated {
				result["output_text_truncated"] = true
			}
		}
	case "list":
		remotePath, ok := remote["path"].(string)
		if !ok {
			return nil, nil, fmt.Errorf("webshell_session: list 响应缺少 path")
		}
		rawEntries, ok := remote["entries"].([]any)
		if !ok {
			return nil, nil, fmt.Errorf("webshell_session: list 响应的 entries 不是数组")
		}
		entries := make([]any, 0, len(rawEntries))
		for _, rawEntry := range rawEntries {
			entry, ok := rawEntry.(map[string]any)
			if !ok {
				return nil, nil, fmt.Errorf("webshell_session: list 条目不是对象")
			}
			name, ok := entry["name"].(string)
			if !ok {
				return nil, nil, fmt.Errorf("webshell_session: list 条目缺少 name")
			}
			typ, ok := entry["type"].(string)
			if !ok {
				return nil, nil, fmt.Errorf("webshell_session: list 条目缺少 type")
			}
			clean := map[string]any{"name": name, "type": typ}
			if size, ok := webShellInteger(entry["size"]); ok && size >= 0 {
				clean["size"] = size
			}
			if writable, ok := entry["writable"].(bool); ok {
				clean["writable"] = writable
			}
			entries = append(entries, clean)
		}
		result["path"] = remotePath
		result["entries"] = entries
		result["entry_count"] = len(entries)
	case "read":
		encoded, ok := remote["data_base64"].(string)
		if !ok {
			return nil, nil, fmt.Errorf("webshell_session: read 响应缺少 data_base64")
		}
		raw, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil || len(raw) > webShellMaxTransferBytes {
			return nil, nil, fmt.Errorf("webshell_session: read 数据的 Base64 无效或超过传输上限")
		}
		size, ok := webShellInteger(remote["bytes"])
		if !ok || size != int64(len(raw)) {
			return nil, nil, fmt.Errorf("webshell_session: read 响应的 bytes 与解码长度不一致")
		}
		sum := sha256.Sum256(raw)
		result["data_base64"] = encoded
		result["bytes"] = len(raw)
		result["sha256"] = hex.EncodeToString(sum[:])
		if text, truncated, ok := webShellTextPreview(raw); ok {
			result["text"] = text
			if truncated {
				result["text_truncated"] = true
			}
		}
	case "write":
		n, ok := webShellInteger(remote["bytes_written"])
		if !ok || n != int64(writeBytes) {
			return nil, nil, fmt.Errorf("webshell_session: 远端回告写入 %d 字节，与发送的 %d 字节不一致", n, writeBytes)
		}
		result["bytes_written"] = n
	}

	return result, []any{map[string]any{
		"type": "webshell_session", "action": action, "endpoint": endpoint, "http_status": resp.StatusCode,
	}}, nil
}

func webShellScrub(token, value string) string {
	if token != "" {
		value = strings.ReplaceAll(value, token, "***")
	}
	return value
}

func webShellRemoteError(value any, token string) string {
	s, ok := value.(string)
	if !ok {
		return ""
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(webShellScrub(token, s))
	if len(s) > 256 {
		s = strings.ToValidUTF8(s[:256], "")
	}
	return s
}

func webShellInteger(value any) (int64, bool) {
	var f float64
	switch v := value.(type) {
	case float64:
		f = v
	case int:
		return int64(v), true
	case int64:
		return v, true
	case json.Number:
		n, err := v.Int64()
		return n, err == nil
	default:
		return 0, false
	}
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f || f < math.MinInt32 || f > math.MaxInt32 {
		return 0, false
	}
	return int64(f), true
}

// webShellTextPreview 只对人类可读的 UTF-8 文本给出预览；二进制只走 Base64 字段。
func webShellTextPreview(raw []byte) (string, bool, bool) {
	if len(raw) == 0 {
		return "", false, true
	}
	if bytes.IndexByte(raw, 0) >= 0 || !utf8.Valid(raw) {
		return "", false, false
	}
	if len(raw) <= webShellSessionTextPreviewBytes {
		return string(raw), false, true
	}
	trimmed := raw[:webShellSessionTextPreviewBytes]
	for len(trimmed) > 0 && !utf8.Valid(trimmed) {
		trimmed = trimmed[:len(trimmed)-1]
	}
	return string(trimmed), true, true
}
