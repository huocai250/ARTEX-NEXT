// 出口代理（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
//
// HTTP/CONNECT 正向代理：普通代理请求（绝对 URL）与 CONNECT 隧道、
// 可选上游代理、出站 WAF、请求限速、并发上限与超时。
// 不再做目标门控：无 allow/deny 名单、无 DNS 解析校验与私网拒绝、
// 无 SNI 校验、无出口审计。
// 监听地址默认仅回环。
package next

import (
	"bufio"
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

	"github.com/Autumn-27/artex/internal/obs"
)

// ErrEgressDisabled 出口代理未启用（默认关，须显式 Enabled=true）。
var ErrEgressDisabled = errors.New("next: 出口代理未启用（默认关闭）")

// EgressAuditEvent 兼容保留的出口审计事件类型；出口审计已移除，
// 当前实现不再产生也不再回调任何事件。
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

// EgressConfig 出口代理配置。零值 = 关闭。
type EgressConfig struct {
	Enabled    bool   // 默认 false：Start 直接报错
	ListenAddr string // 默认 127.0.0.1:0（仅回环，随机端口）

	// 以下字段仅为旧调用方源兼容而保留，已不参与任何判定（无门控）：
	// 出口代理不按目标放行/拒绝、不校验 DNS 解析、不校验 SNI、不写审计。
	AllowHosts           []string
	DenyHosts            []string
	Audit                func(EgressAuditEvent)
	AllowPrivateResolved bool
	LookupIP             func(ctx context.Context, host string) ([]net.IP, error)
	EnforceSNI           bool

	// UpstreamProxy 可选上游代理：http/https URL。
	UpstreamProxy string

	// WAFEnabled 出站 WAF（默认关，授权测试载荷不误挡）。
	WAFEnabled     bool
	WAFPatterns    []string      // 额外 URL 子串拦截规则
	RequestsPerSec int           // 限速（请求起始间隔）；0=默认 100，<0 不限
	MaxConcurrent  int           // 并发上限；0=默认 64，超出返回 429
	DialTimeout    time.Duration // 拨号超时，0=默认 10s
	RequestTimeout time.Duration // 普通请求总超时，0=默认 60s
	TunnelTimeout  time.Duration // CONNECT 隧道最长存活，0=不限（靠 Close 回收）
}

// EgressProxy 出口代理。经 NewEgressProxy 构造，Start 后监听。
type EgressProxy struct {
	cfg       EgressConfig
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
		Proxy: nil, // 默认直连，禁止经环境代理
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			d := &net.Dialer{Timeout: dialTimeout, KeepAlive: 30 * time.Second}
			return d.DialContext(ctx, network, addr)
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
	obs.Go("next-egress-serve", func() {
		if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
			obs.Error("next egress serve", err)
		}
	})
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

// Allowed 兼容保留的旧 API：出口代理已无目标门控，恒为 true。
func (p *EgressProxy) Allowed(host string, port int) bool {
	return true
}

// AddAllowHosts 兼容保留的旧 API：已无目标白名单，调用无效果，返回 0。
func (p *EgressProxy) AddAllowHosts(hosts []string) int {
	return 0
}

// AllowHostsSnapshot 兼容保留的旧 API：白名单已移除，返回空。
func (p *EgressProxy) AllowHostsSnapshot() []string {
	return nil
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

// ServeHTTP 处理普通代理请求（绝对 URL）与 CONNECT 隧道。
func (p *EgressProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !p.cfg.Enabled {
		http.Error(w, "egress disabled", http.StatusForbidden)
		return
	}
	if !p.acquire() {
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

func (p *EgressProxy) deny(w http.ResponseWriter, reason string) {
	http.Error(w, "egress denied: "+reason, http.StatusForbidden)
}

func (p *EgressProxy) servePlain(w http.ResponseWriter, r *http.Request) {
	if !r.URL.IsAbs() || r.URL.Hostname() == "" {
		p.deny(w, "absolute proxy URL required")
		return
	}
	scheme := strings.ToLower(r.URL.Scheme)
	if scheme != "http" && scheme != "https" {
		p.deny(w, "only http/https targets allowed")
		return
	}
	if p.cfg.WAFEnabled {
		if rule := wafInspect(r, p.cfg.WAFPatterns); rule != "" {
			p.deny(w, "waf blocked: "+rule)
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
		p.deny(w, "invalid CONNECT authority")
		return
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
	if p.cfg.TunnelTimeout > 0 {
		deadline := time.Now().Add(p.cfg.TunnelTimeout)
		_ = client.SetDeadline(deadline)
		_ = upstream.SetDeadline(deadline)
	}
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(upstream, buffered)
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

// dialTunnel 直连目标，或经上游代理 CONNECT 转发。
func (p *EgressProxy) dialTunnel(ctx context.Context, host string, port int, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	target := net.JoinHostPort(host, strconv.Itoa(port))
	if p.upstream == nil {
		return dialer.DialContext(ctx, "tcp", target)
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
