// 第四轮修复 H1：适配器 Scope 传递与拨号 IP 校验。
// 作者：火柴(huocai250)，AGPL-3.0。
// 工具适配器/probe/横向/隧道拨号统一经 SafeDialContext：先查目标在
// Scope 内，解析后逐 IP 校验（排除名单、私网/回环须显式覆盖），
// 校验后钉住已校验 IP 拨号不二次解析，防 DNS rebinding 与重定向
// 跳出授权范围。无 Scope 上下文 fail-closed 拒绝拨号。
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

// ScopeFromContext 取 ctx 中的授权范围；未注入返回空 Scope。
func ScopeFromContext(ctx context.Context) (Scope, bool) {
	s, ok := ctx.Value(toolScopeKey{}).(Scope)
	return s, ok && !s.Empty()
}

// scopeOrErr 取 ctx Scope，缺失即 fail-closed。
func scopeOrErr(ctx context.Context, what string) (Scope, error) {
	if s, ok := ScopeFromContext(ctx); ok {
		return s, nil
	}
	return Scope{}, fmt.Errorf("%w: %s 无授权范围上下文，拒绝拨号（fail-closed）", ErrOutOfScope, what)
}

// validateDialIP 校验单个解析 IP 是否可拨：
//   - 命中排除名单一律拒；
//   - 目标本身是 IP 字面量：须被 Scope 覆盖（Allows 已查，此处复查）；
//   - 域名解析到私网/回环/链路本地/组播/未指定：须被 Scope 的
//     IP/CIDR/Hosts 显式覆盖，否则按 rebinding 拒绝；
//   - 公网 IP：域名已在 Scope 内时放行。
func validateDialIP(scope Scope, host string, ip net.IP) error {
	if matchHostLists(ip.String(), scope.ExcludedHosts, scope.ExcludedDomains, scope.ExcludedCIDRs) {
		return fmt.Errorf("%w: 解析 IP %s 在排除名单（疑似 DNS rebinding）", ErrOutOfScope, ip)
	}
	explicit := matchHostLists(ip.String(), scope.Hosts, nil, scope.CIDRs)
	// 第九轮 M2：单标签内网主机被 Scope 显式授权时，解析到
	// 私网即其本职地址，不按 rebinding 拒绝（排除名单已查）。
	if singleLabelAuthorized(scope, host) {
		explicit = true
	}
	if ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		if !explicit {
			return fmt.Errorf("%w: %s 解析 IP %s 为私网/回环/链路本地且未被授权 CIDR/Hosts 显式覆盖（疑似 DNS rebinding）", ErrOutOfScope, host, ip)
		}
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

// SafeDialContext 返回带 Scope 校验的拨号函数：目标查 Scope、
// 解析逐 IP 校验（任一不合规整单拒绝，混合解析是 rebinding 形态）、
// 钉住已校验 IP 拨号。
func SafeDialContext(scope Scope, timeout time.Duration) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, portStr, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return nil, fmt.Errorf("%w: 拨号端口无效 %q", ErrOutOfScope, addr)
		}
		host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
		if scope.Empty() {
			return nil, fmt.Errorf("%w: 空 Scope 拒绝拨号 %s", ErrOutOfScope, addr)
		}
		if !scope.Allows(host) {
			return nil, fmt.Errorf("%w: 拨号目标 %s 不在授权范围", ErrOutOfScope, host)
		}
		ips, err := lookupIPs(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("next: %s 无解析结果", host)
		}
		for _, ip := range ips {
			if err := validateDialIP(scope, host, ip); err != nil {
				return nil, err
			}
		}
		dialer := &net.Dialer{Timeout: timeout}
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

// stripSensitiveOnCrossHostRedirect 跨主机（含子域变化）剥密钥头。
func stripSensitiveOnCrossHostRedirect(req *http.Request, via []*http.Request) {
	if len(via) == 0 {
		return
	}
	if strings.EqualFold(req.URL.Host, via[0].URL.Host) {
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

// validatedDial 自定义隧道 dialer 的校验包装：先解析并逐 IP 校验，
// 再以钉住的已校验 IP 调用 dialer，防自定义 dialer 任意拨号/rebinding。
func validatedDial(ctx context.Context, scope Scope, dialer DialFunc, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil {
		if err := validateDialIP(scope, host, ip); err != nil {
			return nil, err
		}
		return dialer(ctx, "tcp", addr)
	}
	ips, err := lookupIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("next: %s 无解析结果", host)
	}
	for _, ip := range ips {
		if err := validateDialIP(scope, host, ip); err != nil {
			return nil, err
		}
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
func providerHTTPClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			stripSensitiveOnCrossHostRedirect(req, via)
			return nil
		},
	}
}
