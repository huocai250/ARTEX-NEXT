// 第十一轮低项：egress SNI 校验 + WAF 出站检查。
// 作者：火柴(huocai250)，AGPL-3.0。
//   - SNI：CONNECT 隧道首包若为 TLS ClientHello，解析 SNI 并
//     要求与 CONNECT authority 一致且在白名单内，防域前置
//     （CONNECT 白名单主机、SNI 实际连越界主机）。EnforceSNI
//     开启时 443 非 TLS/无 SNI 拒绝；窥探字节完整回放上游。
//   - WAF：可选出站 WAF（默认关，授权测试载荷不被误挡；
//     ARTEX_NEXT_EGRESS_WAF=on 开启）：拦截 TRACE、路径穿越、
//     空字节、超长 URL/头、经典注入签名出现在 URL 中。
package next

import (
	"bufio"
	"encoding/binary"
	"net/http"
	"strings"
	"time"
)

// parseClientHelloSNI 从 TLS 记录字节解析 ClientHello SNI。
// 返回 (sni, 是否 TLS ClientHello 形态)。
func parseClientHelloSNI(data []byte) (string, bool) {
	if len(data) < 5 || data[0] != 0x16 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(data[3:5]))
	body := data[5:]
	if recLen < len(body) {
		body = body[:recLen]
	}
	if len(body) < 4 || body[0] != 0x01 {
		return "", true
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	hs := body[4:]
	if hsLen < len(hs) {
		hs = hs[:hsLen]
	}
	// client_version(2)+random(32)+session_id(1+n)+cipher_suites(2+n)
	// +compression(1+n)+extensions(2+...)
	p := 0
	skip := func(n int) bool {
		p += n
		return p <= len(hs)
	}
	if !skip(2+32) || p >= len(hs) {
		return "", true
	}
	if !skip(1+int(hs[p])) || p+2 > len(hs) {
		return "", true
	}
	csLen := int(binary.BigEndian.Uint16(hs[p:]))
	if !skip(2+csLen) || p >= len(hs) {
		return "", true
	}
	if !skip(1+int(hs[p])) || p+2 > len(hs) {
		return "", true
	}
	extLen := int(binary.BigEndian.Uint16(hs[p:]))
	p += 2
	end := p + extLen
	if end > len(hs) {
		end = len(hs)
	}
	for p+4 <= end {
		typ := binary.BigEndian.Uint16(hs[p:])
		l := int(binary.BigEndian.Uint16(hs[p+2:]))
		p += 4
		if p+l > end {
			break
		}
		if typ == 0x0000 { // server_name
			ext := hs[p : p+l]
			if len(ext) < 5 {
				return "", true
			}
			// list_len(2)+type(1)+name_len(2)+name
			nameLen := int(binary.BigEndian.Uint16(ext[3:5]))
			if 5+nameLen <= len(ext) {
				return strings.ToLower(string(ext[5 : 5+nameLen])), true
			}
			return "", true
		}
		p += l
	}
	return "", true
}

// peekClientHello 窥探隧道首包（带短超时），返回已读字节
// （调用方须回放给上游）。读不到返回 nil（由调用方按配置判定）。
func peekClientHello(br *bufio.Reader) []byte {
	// 先窥探 TLS 记录头 5 字节定长，再按记录长窥探全记录。
	head, err := br.Peek(5)
	if err != nil || head[0] != 0x16 {
		return nil
	}
	recLen := int(binary.BigEndian.Uint16(head[3:5]))
	total := 5 + recLen
	if total > 64<<10 {
		total = 64 << 10
	}
	data, err := br.Peek(total)
	if err != nil {
		// 记录未到齐：返回已缓冲部分尽力解析。
		if n := br.Buffered(); n > 0 {
			data, _ = br.Peek(n)
			return append([]byte(nil), data...)
		}
		return nil
	}
	return append([]byte(nil), data...)
}

var wafURLSignatures = []struct {
	rule string
	sub  string
}{
	{"path-traversal", "../"}, {"path-traversal", "..%2f"},
	{"path-traversal", "%2e%2e/"}, {"null-byte", "%00"},
	{"sqli", "union select"}, {"sqli", "union%20select"},
	{"sqli", "' or '1'='1"}, {"sqli", "sleep("},
	{"xss", "<script"}, {"xss", "%3cscript"},
	{"cmd-injection", ";cat /etc/"}, {"cmd-injection", "$(cat"},
	{"ssrf-metadata", "169.254.169.254"},
	{"ssrf-metadata", "metadata.google.internal"},
}

// wafInspect 出站 WAF 检查：命中返回规则名，空=放行。
func wafInspect(r *http.Request, extra []string) string {
	if r.Method == http.MethodTrace {
		return "method-trace"
	}
	u := strings.ToLower(r.URL.RequestURI())
	if len(u) > 8192 {
		return "url-too-long"
	}
	for _, sig := range wafURLSignatures {
		if strings.Contains(u, sig.sub) {
			return sig.rule
		}
	}
	for _, pat := range extra {
		if pat != "" && strings.Contains(u, strings.ToLower(pat)) {
			return "custom:" + pat
		}
	}
	total := 0
	for k, vs := range r.Header {
		for _, v := range vs {
			total += len(k) + len(v)
			if strings.ContainsAny(v, "\r\n\x00") {
				return "header-injection"
			}
		}
	}
	if total > 64<<10 {
		return "headers-too-large"
	}
	return ""
}

// sniCheckDeadline 窥探超时（防慢速占用隧道槽位）。
const sniPeekTimeout = 3 * time.Second
