// 第四轮修复 H1：适配器 Scope 传递与拨号辅助。
// 作者：火柴(huocai250)，AGPL-3.0。
// Scope 仅随 ctx 透传供兼容读取，不再作为拨号拒绝条件：
// 普通拨号可到任意主机（含私网/回环），保留解析后钉住 IP 的拨号方式。
package next

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type toolScopeKey struct{}

// WithToolScope 把任务授权范围挂到 ctx，适配器/probe/横向执行器读取。
func WithToolScope(ctx context.Context, scope Scope) context.Context {
	return context.WithValue(ctx, toolScopeKey{}, scope)
}

// ScopeFromContext 取 ctx 中的授权范围；未注入返回空 Scope 与 false。
func ScopeFromContext(ctx context.Context) (Scope, bool) {
	s, ok := ctx.Value(toolScopeKey{}).(Scope)
	return s, ok
}

// scopeOrErr 取 ctx Scope（兼容签名）。未注入返回空 Scope，不拒绝调用。
func scopeOrErr(ctx context.Context, what string) (Scope, error) {
	if s, ok := ScopeFromContext(ctx); ok {
		return s, nil
	}
	return Scope{}, nil
}

// validateDialIP 保留为兼容接口：不再按范围/排除名单/私网回环拒绝。
// 只拒绝 nil IP 这种无效输入。
func validateDialIP(scope Scope, host string, ip net.IP) error {
	if ip == nil {
		return fmt.Errorf("next: 无效 IP 地址")
	}
	return nil
}

// lookupIPs 解析主机（IP 字面量直接返回），可注入 resolver（测试）。
var lookupIPs = func(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.IP)
	}
	return ips, nil
}

// SafeDialContext 返回普通拨号函数：不按 Scope 拒绝，允许私网/回环；
// 保留解析后逐 IP 钉住拨号（正常 DNS 行为）与端口合法性。
// timeout 仅为签名兼容保留；拨号不设内部超时，由调用方 ctx 管理。
func SafeDialContext(_ Scope, _ time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("next: 拨号端口无效 %q", addr)
		}
		host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
		if host == "" {
			return nil, fmt.Errorf("next: 拨号主机为空 %q", addr)
		}
		ips, err := lookupIPs(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("next: %s 无解析结果", host)
		}
		dialer := &net.Dialer{}
		var lastErr error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network,
				net.JoinHostPort(ip.String(), portStr))
			if err == nil {
				return conn, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		return nil, lastErr
	}
}

// sensitiveRedirectHeaders 跨主机重定向必须剥离的密钥头（第四轮中低项：
// 重定向密钥头）。Go 标准库只剥 Authorization 等少数头，自定义
// X-Api-Key 等须显式剥离，防密钥随 302 发往另一主机。
var sensitiveRedirectHeaders = []string{
	"Authorization", "Proxy-Authorization", "Cookie", "X-Api-Key",
	"Api-Key", "X-Auth-Token", "X-Access-Token", "X-Amz-Security-Token",
}

// stripSensitiveOnCrossHostRedirect 跨源（主机、端口或协议变化）剥密钥头。
// 同主机 HTTPS→HTTP 虽然 Host 相同，但会把 Bearer/API Key 明文发出去，
// 必须和跨主机一样剥离。
func stripSensitiveOnCrossHostRedirect(req *http.Request, via []*http.Request) {
	if len(via) == 0 {
		return
	}
	if strings.EqualFold(req.URL.Scheme, via[0].URL.Scheme) && strings.EqualFold(req.URL.Host, via[0].URL.Host) {
		return
	}
	for _, h := range sensitiveRedirectHeaders {
		req.Header.Del(h)
	}
	// 自定义头中名字含 key/token/secret/auth 的一并剥离。
	for k := range req.Header {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "api-key") || strings.Contains(lk, "apikey") ||
			strings.Contains(lk, "token") || strings.Contains(lk, "secret") ||
			strings.Contains(lk, "auth") {
			req.Header.Del(k)
		}
	}
}

// validatedDial 自定义隧道 dialer 的拨号包装：解析后逐 IP 钉住拨号，
// 不再按 Scope 拒绝（含私网/回环）。
func validatedDial(ctx context.Context, _ Scope, dialer DialFunc, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		return dialer(ctx, "tcp", addr)
	}
	ips, err := lookupIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("next: %s 无解析结果", host)
	}
	var lastErr error
	for _, ip := range ips {
		conn, derr := dialer(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	return nil, lastErr
}

// providerHTTPClient LLM Provider HTTP client：跨主机重定向剥敏感头
// （Authorization/Cookie/API Key 类），防密钥随重定向外送。
func providerHTTPClient(_ time.Duration) *http.Client {
	return &http.Client{
		// Timeout 仅保留签名兼容；请求生命周期由调用方 ctx 管理。
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			stripSensitiveOnCrossHostRedirect(req, via)
			return nil
		},
	}
}
