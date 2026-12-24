// 出口代理（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
// 参考项目：ARTEX-Pro-wpsec agent/task_egress_proxy.go（思路：任务级出口
// 白名单门控、CONNECT 隧道、拒绝审计）；本实现独立重写，不复制其代码，
// 且把白名单校验提前到拨号/劫持之前，拒绝时不建立任何上游连接。
//
// 安全边界：默认关闭；AllowHosts 为空 = 全拒；只允许 http/https 目标；
// 白名单按 host[:port] 匹配（支持 *.example.com 后缀与 CIDR 条目）。
// DNS rebinding 防护（第三轮中5）：拨号前解析并逐 IP 校验——命中
// 排除名单、回环/链路本地/组播/未指定地址一律拒绝；私网地址在
// 域名被白名单域名条目明确授权（授权内网域名，第十二轮）或被
// IP/CIDR 显式覆盖/AllowPrivateResolved 开启时放行；校验后钉住
// 已校验 IP 拨号，不二次解析。
// 经上游代理时解析发生在上游，本代理先本地解析校验再转发（上游
// 二次解析的 TOCTOU 无法在本层消除，部署方应让上游同等校验）。
// 监听地址默认仅回环。
package next

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrEgressDisabled 出口代理未启用（默认关，须显式 Enabled=true）。
var ErrEgressDisabled = errors.New("next: 出口代理未启用（默认关闭）")

// EgressAuditEvent 单次出口请求审计（含被拒）。不记录请求体/凭据头。
type EgressAuditEvent struct {
	At         time.Time `json:"at"`
	Method     string    `json:"method"`
	Scheme     string    `json:"scheme"`
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	Allowed    bool      `json:"allowed"`
	StatusCode int       `json:"status_code,omitempty"`
	Reason     string    `json:"reason,omitempty"`
	RemoteAddr string    `json:"remote_addr,omitempty"`
}

// EgressConfig 出口代理配置。零值 = 关闭且全拒。
type EgressConfig struct {
	Enabled    bool     // 默认 false：Start 直接报错
	ListenAddr string   // 默认 127.0.0.1:0（仅回环，随机端口）
	AllowHosts []string // 授权白名单：host、host:port、*.domain[:port]、CIDR；空=全拒
	DenyHosts  []string // 排除目标（提示词 §7.1）：命中即拒，优先于白名单
	// UpstreamProxy 可选上游代理（wpsec 参考实现的上游转发思路）：
	// http/https URL，白名单校验仍在本代理先行，上游不改变放行判定。
	UpstreamProxy string
	Audit         func(EgressAuditEvent)

	// AllowPrivateResolved 显式允许白名单域名解析到私网 IP（授权
	// 内网域名目标场景）；回环/链路本地/排除名单仍拒绝。默认关。
	AllowPrivateResolved bool
	// LookupIP DNS 解析注入（测试用）；为空用系统解析器。
	LookupIP func(ctx context.Context, host string) ([]net.IP, error)

	// EnforceSNI 第十一轮低项：CONNECT 隧道校验 TLS SNI 与
	// authority 一致且在白名单（防域前置）；443 非 TLS/无 SNI 拒。
	EnforceSNI bool
	// WAFEnabled 出站 WAF（默认关，授权测试载荷不误挡）。
	WAFEnabled     bool
	WAFPatterns    []string      // 额外 URL 子串拦截规则
	RequestsPerSec int           // 限速（请求起始间隔）；0=默认 100，<0 不限
	MaxConcurrent  int           // 并发上限；0=默认 64，超出返回 429
	DialTimeout    time.Duration // 拨号超时，0=默认 10s
	RequestTimeout time.Duration // 普通请求总超时，0=默认 60s
	TunnelTimeout  time.Duration // CONNECT 隧道最长存活，0=不限（靠 Close 回收）
}

// allowEntry 解析后的白名单条目。
type allowEntry struct {
	host   string // 精确主机或 *.后缀（小写）
	port   int    // 0=任意端口
	cidr   *net.IPNet
	anyPrt bool
}

func parseAllowEntry(raw string) (allowEntry, error) {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" || strings.ContainsAny(s, " \t") {
		return allowEntry{}, errors.New("next: 白名单条目为空或含空白")
	}
	if i := strings.Index(s, "://"); i >= 0 { // 容忍误填 URL，只取 authority
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			return allowEntry{}, fmt.Errorf("next: 白名单条目无效 %q", raw)
		}
		s = u.Host
	}
	if strings.Contains(s, "/") { // CIDR（可带 :port 不支持，CIDR 视为任意端口）
		_, n, err := net.ParseCIDR(s)
		if err != nil {
			return allowEntry{}, fmt.Errorf("next: 白名单 CIDR 无效 %q", raw)
		}
		return allowEntry{cidr: n, anyPrt: true}, nil
	}
	e := allowEntry{anyPrt: true}
	if h, p, err := net.SplitHostPort(s); err == nil {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return allowEntry{}, fmt.Errorf("next: 白名单端口无效 %q", raw)
		}
		e.host, e.port, e.anyPrt = h, port, false
	} else {
		e.host = strings.Trim(s, "[]")
	}
	e.host = strings.TrimSuffix(e.host, ".")
	if e.host == "" {
		return allowEntry{}, fmt.Errorf("next: 白名单条目无效 %q", raw)
	}
	return e, nil
}

func (e allowEntry) matches(host string, port int) bool {
	if !e.anyPrt && e.port != port {
		return false
	}
	if e.cidr != nil {
		ip := net.ParseIP(host)
		return ip != nil && e.cidr.Contains(ip)
	}
	if strings.HasPrefix(e.host, "*.") {
		suffix := e.host[1:] // ".example.com"
		return strings.HasSuffix(host, suffix) && host != suffix[1:]
	}
	return host == e.host
}

// EgressProxy 白名单出口代理。经 NewEgressProxy 构造，Start 后监听。
type EgressProxy struct {
	cfg       EgressConfig
	allowMu   sync.RWMutex // 任务目标运行时动态加入白名单（AddAllowHosts）
	allow     []allowEntry
	denyList  []allowEntry
	upstream  *url.URL
	transport *http.Transport
	sem       chan struct{}

	mu       sync.Mutex
	listener net.Listener
	server   *http.Server
	conns    map[net.Conn]struct{}
	closed   bool

	rateMu   sync.Mutex
	nextSlot time.Time
}

// NewEgressProxy 校验配置并构造代理（不监听）。Enabled=false 也可构造，
// 但 Start 会拒绝，ServeHTTP 全拒——默认关不产生任何出口。
func NewEgressProxy(cfg EgressConfig) (*EgressProxy, error) {
	p := &EgressProxy{cfg: cfg, conns: map[net.Conn]struct{}{}}
	for _, raw := range cfg.AllowHosts {
		e, err := parseAllowEntry(raw)
		if err != nil {
			return nil, err
		}
		p.allow = append(p.allow, e)
	}
	for _, raw := range cfg.DenyHosts {
		e, err := parseAllowEntry(raw)
		if err != nil {
			return nil, err
		}
		p.denyList = append(p.denyList, e)
	}
	if cfg.UpstreamProxy != "" {
		u, err := url.Parse(cfg.UpstreamProxy)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return nil, errors.New("next: 上游代理 URL 无效（仅 http/https）")
		}
		p.upstream = u
	}
	maxConc := cfg.MaxConcurrent
	if maxConc <= 0 {
		maxConc = 64
	}
	p.sem = make(chan struct{}, maxConc)
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	p.transport = &http.Transport{
		Proxy: nil, // 默认直连，禁止经环境代理绕过白名单
		// 直连拨号经 rebinding 校验+IP 钉住；有上游代理时 DialContext
		// 拨的是上游地址，目标校验在 servePlain/serveConnect 先行。
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if p.upstream != nil {
				d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
				return d.DialContext(ctx, network, addr)
			}
			host, ps, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			port, err := strconv.Atoi(ps)
			if err != nil {
				return nil, err
			}
			return p.dialValidated(ctx, host, port, dialTimeout)
		},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: dialTimeout * 3,
		IdleConnTimeout:       90 * time.Second,
		MaxIdleConnsPerHost:   8,
	}
	if p.upstream != nil {
		p.transport.Proxy = http.ProxyURL(p.upstream)
	}
	return p, nil
}

// StartEgressProxy 构造并启动的便捷入口。
func StartEgressProxy(cfg EgressConfig) (*EgressProxy, error) {
	p, err := NewEgressProxy(cfg)
	if err != nil {
		return nil, err
	}
	if err := p.Start(); err != nil {
		return nil, err
	}
	return p, nil
}

// Start 开始监听。未启用直接报错，不监听任何端口。
func (p *EgressProxy) Start() error {
	if !p.cfg.Enabled {
		return ErrEgressDisabled
	}
	addr := p.cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("next: 出口代理监听失败: %w", err)
	}
	p.mu.Lock()
	if p.closed || p.listener != nil {
		p.mu.Unlock()
		_ = ln.Close()
		return errors.New("next: 出口代理已启动或已关闭")
	}
	p.listener = ln
	p.server = &http.Server{
		Handler:           p,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	srv := p.server
	p.mu.Unlock()
	go func() { _ = srv.Serve(ln) }()
	return nil
}

// Addr 实际监听地址（未启动为空）。
func (p *EgressProxy) Addr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.listener == nil {
		return ""
	}
	return p.listener.Addr().String()
}

// URL 代理 URL（供 http.Transport.ProxyURL 使用）。
func (p *EgressProxy) URL() string {
	if a := p.Addr(); a != "" {
		return "http://" + a
	}
	return ""
}

// Close 关闭监听、普通连接与全部 CONNECT 隧道，可重复调用。
func (p *EgressProxy) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	srv := p.server
	conns := make([]net.Conn, 0, len(p.conns))
	for c := range p.conns {
		conns = append(conns, c)
	}
	p.conns = map[net.Conn]struct{}{}
	p.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
	p.transport.CloseIdleConnections()
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			_ = srv.Close()
		}
	}
	return nil
}

func (p *EgressProxy) audit(ev EgressAuditEvent) {
	if p.cfg.Audit == nil {
		return
	}
	ev.At = time.Now()
	p.cfg.Audit(ev)
}

// Allowed 判断 host:port 是否放行：先查排除名单，再查白名单。
// 白名单为空恒 false。
func (p *EgressProxy) Allowed(host string, port int) bool {
	host = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if host == "" || port < 1 || port > 65535 {
		return false
	}
	p.allowMu.RLock()
	defer p.allowMu.RUnlock()
	for _, e := range p.denyList {
		if e.matches(host, port) {
			return false
		}
	}
	for _, e := range p.allow {
		if e.matches(host, port) {
			return true
		}
	}
	return false
}

// AddAllowHosts 运行时把任务目标加入白名单（任务创建/启动时自动授权，
// 不必重启或手填 .env）。重复条目忽略；无效条目跳过并返回个数。
func (p *EgressProxy) AddAllowHosts(hosts []string) int {
	p.allowMu.Lock()
	defer p.allowMu.Unlock()
	added := 0
	for _, raw := range hosts {
		e, err := parseAllowEntry(raw)
		if err != nil {
			continue
		}
		dup := false
		for _, old := range p.allow {
			if old.host == e.host && old.port == e.port && old.anyPrt == e.anyPrt &&
				(old.cidr == nil) == (e.cidr == nil) &&
				(old.cidr == nil || old.cidr.String() == e.cidr.String()) {
				dup = true
				break
			}
		}
		if !dup {
			p.allow = append(p.allow, e)
			added++
		}
	}
	return added
}

// AllowHostsSnapshot 当前白名单条目（日志/状态回显）。
func (p *EgressProxy) AllowHostsSnapshot() []string {
	p.allowMu.RLock()
	defer p.allowMu.RUnlock()
	out := make([]string, 0, len(p.allow))
	for _, e := range p.allow {
		if e.cidr != nil {
			out = append(out, e.cidr.String())
		} else if e.anyPrt {
			out = append(out, e.host)
		} else {
			out = append(out, fmt.Sprintf("%s:%d", e.host, e.port))
		}
	}
	return out
}

// waitRate 按 RequestsPerSec 预约起始槽位并等待（限速）。
func (p *EgressProxy) waitRate(ctx context.Context) error {
	rps := p.cfg.RequestsPerSec
	if rps == 0 {
		rps = 100
	}
	if rps < 0 {
		return nil
	}
	interval := time.Second / time.Duration(rps)
	p.rateMu.Lock()
	now := time.Now()
	slot := p.nextSlot
	if slot.Before(now) {
		slot = now
	}
	p.nextSlot = slot.Add(interval)
	p.rateMu.Unlock()
	if d := time.Until(slot); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
	return nil
}

func (p *EgressProxy) acquire() bool {
	select {
	case p.sem <- struct{}{}:
		return true
	default:
		return false
	}
}
func (p *EgressProxy) release() { <-p.sem }

var hopHeaders = []string{
	"Connection", "Proxy-Connection", "Proxy-Authenticate",
	"Proxy-Authorization", "Keep-Alive", "Te", "Trailer",
	"Transfer-Encoding", "Upgrade",
}

func stripHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, tok := range strings.Split(v, ",") {
			h.Del(http.CanonicalHeaderKey(strings.TrimSpace(tok)))
		}
	}
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

func targetPort(u *url.URL) int {
	if ps := u.Port(); ps != "" {
		n, _ := strconv.Atoi(ps)
		return n
	}
	if u.Scheme == "https" {
		return 443
	}
	return 80
}

// ServeHTTP 处理普通代理请求（绝对 URL）与 CONNECT 隧道。
func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.cfg.Enabled {
		p.audit(EgressAuditEvent{Method: r.Method, Host: r.Host, Allowed: false,
			StatusCode: http.StatusForbidden, Reason: "egress disabled", RemoteAddr: r.RemoteAddr})
		http.Error(w, "egress disabled", http.StatusForbidden)
		return
	}
	if !p.acquire() {
		p.audit(EgressAuditEvent{Method: r.Method, Host: r.Host, Allowed: false,
			StatusCode: http.StatusTooManyRequests, Reason: "concurrency limit", RemoteAddr: r.RemoteAddr})
		http.Error(w, "egress concurrency limit", http.StatusTooManyRequests)
		return
	}
	defer p.release()
	if r.Method == http.MethodConnect {
		p.serveConnect(w, r)
		return
	}
	p.servePlain(w, r)
}

func (p *EgressProxy) deny(w http.ResponseWriter, r *http.Request, scheme, host string, port int, reason string) {
	p.audit(EgressAuditEvent{Method: r.Method, Scheme: scheme, Host: host, Port: port,
		Allowed: false, StatusCode: http.StatusForbidden, Reason: reason, RemoteAddr: r.RemoteAddr})
	http.Error(w, "egress denied: "+reason, http.StatusForbidden)
}

func (p *EgressProxy) servePlain(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() || r.URL.Hostname() == "" {
		p.deny(w, r, r.URL.Scheme, r.URL.Hostname(), 0, "absolute proxy URL required")
		return
	}
	scheme := strings.ToLower(r.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		p.deny(w, r, scheme, r.URL.Hostname(), targetPort(r.URL), "only http/https targets allowed")
		return
	}
	host, port := strings.ToLower(r.URL.Hostname()), targetPort(r.URL)
	if !p.Allowed(host, port) {
		p.deny(w, r, scheme, host, port, "host not in allowlist")
		return
	}
	if p.cfg.WAFEnabled {
		if rule := wafInspect(r, p.cfg.WAFPatterns); rule != "" {
			p.deny(w, r, scheme, host, port, "waf blocked: "+rule)
			return
		}
	}
	// Host 头若指向另一 authority，同样必须在白名单内，防虚拟主机走私。
	if r.Host != "" {
		hh, hp, err := splitAuthority(r.Host, port)
		if err != nil || !p.Allowed(hh, hp) {
			p.deny(w, r, scheme, hh, hp, "Host header not in allowlist")
			return
		}
	}
	if p.upstream != nil {
		// 上游二次解析前先本地解析校验（rebinding 第一道门）。
		if err := p.validateHostResolution(r.Context(), host, port); err != nil {
			p.deny(w, r, scheme, host, port, "dns rebinding blocked: "+err.Error())
			return
		}
	}
	if err := p.waitRate(r.Context()); err != nil {
		http.Error(w, "egress request cancelled", http.StatusRequestTimeout)
		return
	}
	timeout := p.cfg.RequestTimeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	out := r.Clone(ctx)
	out.RequestURI = ""
	out.Header = r.Header.Clone()
	stripHopHeaders(out.Header)
	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		p.audit(EgressAuditEvent{Method: r.Method, Scheme: scheme, Host: host, Port: port,
			Allowed: true, StatusCode: http.StatusBadGateway, Reason: "upstream failed", RemoteAddr: r.RemoteAddr})
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	dst := w.Header()
	for k, vs := range resp.Header {
		for _, v := range vs {
			dst.Add(k, v)
		}
	}
	stripHopHeaders(dst)
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
	p.audit(EgressAuditEvent{Method: r.Method, Scheme: scheme, Host: host, Port: port,
		Allowed: true, StatusCode: resp.StatusCode, RemoteAddr: r.RemoteAddr})
}

func splitAuthority(authority string, defaultPort int) (string, int, error) {
	host, ps, err := net.SplitHostPort(authority)
	if err != nil {
		if !strings.Contains(err.Error(), "missing port") {
			return "", 0, err
		}
		host, ps = strings.Trim(authority, "[]"), strconv.Itoa(defaultPort)
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port < 1 || port > 65535 || strings.TrimSpace(host) == "" {
		return "", 0, errors.New("invalid authority")
	}
	return strings.TrimSuffix(strings.ToLower(host), "."), port, nil
}

func (p *EgressProxy) serveConnect(w http.ResponseWriter, r *http.Request) {
	authority := r.Host
	if authority == "" {
		authority = r.URL.Host
	}
	host, port, err := splitAuthority(authority, 443)
	if err != nil {
		p.deny(w, r, "https", authority, 0, "invalid CONNECT authority")
		return
	}
	// 先校验再拨号/劫持：非白名单不产生任何上游连接。
	if !p.Allowed(host, port) {
		p.deny(w, r, "https", host, port, "host not in allowlist")
		return
	}
	if p.upstream != nil {
		if err := p.validateHostResolution(r.Context(), host, port); err != nil {
			p.deny(w, r, "https", host, port, "dns rebinding blocked: "+err.Error())
			return
		}
	}
	if err := p.waitRate(r.Context()); err != nil {
		http.Error(w, "egress request cancelled", http.StatusRequestTimeout)
		return
	}
	dialTimeout := p.cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = 10 * time.Second
	}
	upstream, err := p.dialTunnel(r.Context(), host, port, dialTimeout)
	if err != nil {
		p.audit(EgressAuditEvent{Method: r.Method, Scheme: "https", Host: host, Port: port,
			Allowed: true, StatusCode: http.StatusBadGateway, Reason: "dial failed", RemoteAddr: r.RemoteAddr})
		http.Error(w, "upstream dial failed", http.StatusBadGateway)
		return
	}
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		_ = upstream.Close()
		http.Error(w, "hijacking unavailable", http.StatusInternalServerError)
		return
	}
	client, buffered, err := hijacker.Hijack()
	if err != nil {
		_ = upstream.Close()
		return
	}
	p.track(client)
	p.track(upstream)
	defer func() {
		p.untrack(client)
		p.untrack(upstream)
		_ = client.Close()
		_ = upstream.Close()
	}()
	if _, err := buffered.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := buffered.Flush(); err != nil {
		return
	}
	// 第十一轮低项 SNI 校验：窥探 ClientHello（不消费，
	// Peek 回放由后续 Copy 自然转发），SNI 须与 authority
	// 一致且在白名单；443 非 TLS/无 SNI 在 EnforceSNI 时拒。
	var helloReplay []byte
	if p.cfg.EnforceSNI {
		// 第十二轮 H1：完整读 ClientHello（分片/ECH/IP 字面
		// 按目标豁免），已读字节下方原样回放上游。
		_ = client.SetReadDeadline(time.Now().Add(sniPeekTimeout))
		var sni string
		var isTLS, ech bool
		helloReplay, sni, isTLS, ech = readClientHello(buffered.Reader)
		_ = client.SetReadDeadline(time.Time{})
		denySNI := sniDenyReason(host, port, sni, isTLS, ech,
			p.Allowed, func(h string, pt int) bool {
				for _, e := range p.denyList {
					if e.matches(h, pt) {
						return true
					}
				}
				return false
			})
		if denySNI != "" {
			p.audit(EgressAuditEvent{Method: r.Method, Scheme: "https", Host: host,
				Port: port, Allowed: false, StatusCode: http.StatusForbidden,
				Reason: "sni check failed: " + denySNI, RemoteAddr: r.RemoteAddr})
			return
		}
	}
	p.audit(EgressAuditEvent{Method: r.Method, Scheme: "https", Host: host, Port: port,
		Allowed: true, StatusCode: http.StatusOK, RemoteAddr: r.RemoteAddr})
	if p.cfg.TunnelTimeout > 0 {
		deadline := time.Now().Add(p.cfg.TunnelTimeout)
		_ = client.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
	}
	done := make(chan struct{}, 2)
	go func() {
		if len(helloReplay) > 0 {
			_, _ = io.Copy(upstream, io.MultiReader(bytes.NewReader(helloReplay), buffered))
		} else {
			_, _ = io.Copy(upstream, buffered)
		}
		closeWrite(upstream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(client, upstream)
		closeWrite(client)
		done <- struct{}{}
	}()
	<-done
	<-done
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

func (p *EgressProxy) track(c net.Conn) {
	p.mu.Lock()
	p.conns[c] = struct{}{}
	p.mu.Unlock()
}
func (p *EgressProxy) untrack(c net.Conn) {
	p.mu.Lock()
	delete(p.conns, c)
	p.mu.Unlock()
}

// dialTunnel 直连目标，或经上游代理 CONNECT 转发（白名单已在调用前校验）。
func (p *EgressProxy) dialTunnel(ctx context.Context, host string, port int, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if p.upstream == nil {
		return p.dialValidated(ctx, host, port, timeout)
	}
	upAddr := p.upstream.Host
	if p.upstream.Port() == "" {
		def := "80"
		if p.upstream.Scheme == "https" {
			def = "443"
		}
		upAddr = net.JoinHostPort(p.upstream.Hostname(), def)
	}
	conn, err := dialer.DialContext(ctx, "tcp", upAddr)
	if err != nil {
		return nil, err
	}
	if p.upstream.Scheme == "https" {
		tlsConn := tls.Client(conn, &tls.Config{ServerName: p.upstream.Hostname(), MinVersion: tls.VersionTLS12})
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			_ = conn.Close()
			return nil, err
		}
		conn = tlsConn
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", target, target); err != nil {
		_ = conn.Close()
		return nil, err
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = conn.Close()
		return nil, fmt.Errorf("next: 上游代理 CONNECT 返回 %s", resp.Status)
	}
	_ = conn.SetDeadline(time.Time{})
	return &bufferedEgressConn{Conn: conn, reader: br}, nil
}

type bufferedEgressConn struct {
	net.Conn
	reader *bufio.Reader
}

func (c *bufferedEgressConn) Read(b []byte) (int, error) { return c.reader.Read(b) }

// --- DNS rebinding 防护（第三轮中5） ---

func (p *EgressProxy) lookupIP(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	if p.cfg.LookupIP != nil {
		return p.cfg.LookupIP(ctx, host)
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

// ipExplicitlyAllowed IP 被白名单 IP/CIDR 条目显式覆盖（域名
// 条目不算）。第十三轮 M2：带端口条目只覆盖该实际端口
// （10.0.0.1:8443 不证明 10.0.0.1:443 已授权）。
func (p *EgressProxy) ipExplicitlyAllowed(ip net.IP, port int) bool {
	p.allowMu.RLock()
	defer p.allowMu.RUnlock()
	for _, e := range p.allow {
		if e.cidr != nil && e.cidr.Contains(ip) {
			return true
		}
		if e.cidr == nil && e.host == ip.String() &&
			(e.anyPrt || e.port == port) {
			return true
		}
	}
	return false
}

func (p *EgressProxy) ipDenied(ip net.IP, port int) bool {
	p.allowMu.RLock()
	defer p.allowMu.RUnlock()
	for _, e := range p.denyList {
		if e.matches(ip.String(), port) {
			return true
		}
	}
	return false
}

// validateResolvedIPs 逐 IP 校验解析结果：任一 IP 不合规即整单拒绝
// （混合解析结果是 rebinding 典型形态，不挑好的那个用）。
func (p *EgressProxy) validateResolvedIPs(host string, port int, ips []net.IP) error {
	if len(ips) == 0 {
		return fmt.Errorf("next: %s 无解析结果", host)
	}
	for _, ip := range ips {
		// 第十三轮 M2：排除名单查实际拨号端口（此前写死
		// 443/80，排除条目带其它端口如 10.0.0.1:8443 时
		// 拨 8443 漏拒、拨 443 又误拒）。
		if p.ipDenied(ip, port) {
			return fmt.Errorf("next: %s 解析 IP %s 在排除名单（疑似 DNS rebinding）", host, ip)
		}
		explicit := p.ipExplicitlyAllowed(ip, port)
		switch {
		case ip.IsLoopback() || ip.IsLinkLocalUnicast() ||
			ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified():
			if !explicit {
				return fmt.Errorf("next: %s 解析 IP %s 为回环/链路本地/组播且未被白名单 IP/CIDR 显式覆盖（疑似 DNS rebinding）", host, ip)
			}
		case ip.IsPrivate():
			// 第十二轮：白名单域名条目明确授权的域名解析到
			// 私网放行（授权内网域名目标）；未授权域名仍拒。
			if !explicit && !p.cfg.AllowPrivateResolved &&
				!p.domainExplicitlyAllowed(host, port) {
				return fmt.Errorf("next: %s 解析 IP %s 为私网且域名未被白名单明确授权（疑似 DNS rebinding；授权内网域名请把域名加入白名单）", host, ip)
			}
		}
	}
	return nil
}

// validateHostResolution 解析并校验（上游代理模式先行校验用）。
func (p *EgressProxy) validateHostResolution(ctx context.Context, host string, port int) error {
	ips, err := p.lookupIP(ctx, host)
	if err != nil {
		return err
	}
	return p.validateResolvedIPs(host, port, ips)
}

// dialValidated 解析→逐 IP 校验→钉住已校验 IP 拨号（不二次解析，
// 消除校验与拨号之间的 rebinding 窗口）。
func (p *EgressProxy) dialValidated(ctx context.Context, host string, port int, timeout time.Duration) (net.Conn, error) {
	ips, err := p.lookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	if err := p.validateResolvedIPs(host, port, ips); err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	var lastErr error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, "tcp",
			net.JoinHostPort(ip.String(), strconv.Itoa(port)))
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
