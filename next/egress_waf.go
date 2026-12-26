// 出站 WAF 检查。
// 作者：火柴(huocai250)，AGPL-3.0。
// 可选出站 WAF（默认关，授权测试载荷不被误挡；ARTEX_NEXT_EGRESS_WAF=on 开启）：
// 拦截 TRACE、路径穿越、空字节、超长 URL/头、经典注入签名出现在 URL 中。
package next

import (
	"net/http"
	"strings"
)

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
