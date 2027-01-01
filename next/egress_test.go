// 出口代理测试（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
// 全部使用本地 httptest 目标，不连真实外网。
package next

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type egressAuditLog struct {
	mu     sync.Mutex
	events []EgressAuditEvent
}

func (a *egressAuditLog) record(ev EgressAuditEvent) {
	a.mu.Lock()
	a.events = append(a.events, ev)
	a.mu.Unlock()
}
func (a *egressAuditLog) all() []EgressAuditEvent {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]EgressAuditEvent{}, a.events...)
}

func proxyClient(t *testing.T, p *EgressProxy) *http.Client {
	t.Helper()
	u, err := url.Parse(p.URL())
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(u)},
		Timeout:   5 * time.Second,
	}
}

func hostPortOf(t *testing.T, rawurl string) string {
	t.Helper()
	u, err := url.Parse(rawurl)
	if err != nil {
		t.Fatal(err)
	}
	return u.Host
}

func TestEgressStartsEnabledWithZeroConfig(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "always-on")
	}))
	defer target.Close()
	p, err := StartEgressProxy(EgressConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	resp, err := proxyClient(t, p).Get(target.URL)
	if err != nil {
		t.Fatalf("零配置代理应默认可用: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "always-on" {
		t.Fatalf("零配置代理应正常转发，得 %d %q", resp.StatusCode, body)
	}
}

// 出口不再按目标 allow/deny：没有白名单也能访问任意目标。
func TestEgressAllowsAnyTargetPlainHTTP(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello-egress")
	}))
	defer target.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "also-reachable")
	}))
	defer other.Close()

	log := &egressAuditLog{}
	// 旧 AllowHosts/DenyHosts 字段仅为源兼容保留，不再参与判定。
	p, err := StartEgressProxy(EgressConfig{
		Enabled:   true,
		DenyHosts: []string{hostPortOf(t, target.URL)},
		Audit:     log.record,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	client := proxyClient(t, p)

	for _, tt := range []struct{ url, want string }{
		{target.URL + "/x", "hello-egress"},
		{other.URL + "/x", "also-reachable"},
	} {
		resp, err := client.Get(tt.url)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != tt.want {
			t.Fatalf("应无门控放行 %s: %d %q", tt.url, resp.StatusCode, body)
		}
	}
	if ev := log.all(); len(ev) != 0 {
		t.Fatalf("出口审计已移除，不应有事件, got %+v", ev)
	}
}

// 旧白名单 API 兼容保留但不产生任何门控。
func TestEgressNoTargetGate(t *testing.T) {
	p, err := NewEgressProxy(EgressConfig{
		Enabled:    true,
		AllowHosts: []string{"only.example.com"},
		DenyHosts:  []string{"blocked.example.com"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allowed("any-target.test", 12345) {
		t.Fatal("无门控时 Allowed 应恒真")
	}
	if n := p.AddAllowHosts([]string{"a.example.com", "b.example.com"}); n != 0 {
		t.Fatalf("AddAllowHosts 应无效果返回 0, got %d", n)
	}
	if got := p.AllowHostsSnapshot(); len(got) != 0 {
		t.Fatalf("无白名单快照应为空, got %v", got)
	}
}

func TestEgressRejectsNonHTTPScheme(t *testing.T) {
	p, err := NewEgressProxy(EgressConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "ftp://127.0.0.1/file", nil)
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非 http/https 应 403, got %d", rec.Code)
	}
}

func TestEgressConnectTunnel(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "via-connect")
	}))
	defer target.Close()
	authority := hostPortOf(t, target.URL)
	p, err := StartEgressProxy(EgressConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	conn, err := net.DialTimeout("tcp", p.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("CONNECT 应 200, got %q err=%v", status, err)
	}
	for { // 读完响应头
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", authority)
	respBody, err := io.ReadAll(br)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(respBody), "via-connect") {
		t.Fatalf("隧道内响应不对: %q", respBody)
	}
}

func TestEgressIgnoresLegacyRateLimit(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	p, err := StartEgressProxy(EgressConfig{
		RequestsPerSec: 1, // 旧限速会产生约 2s 间隔；现在仅为兼容字段
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	client := proxyClient(t, p)
	start := time.Now()
	for i := 0; i < 3; i++ {
		resp, err := client.Get(target.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("第 %d 个请求状态异常: %d", i, resp.StatusCode)
		}
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("旧 RequestsPerSec 仍在限速: 3 请求耗时 %v", elapsed)
	}
}

func TestEgressUpstreamChain(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "chained")
	}))
	defer target.Close()
	hp := hostPortOf(t, target.URL)
	upstream, err := StartEgressProxy(EgressConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	p, err := StartEgressProxy(EgressConfig{
		Enabled: true, UpstreamProxy: upstream.URL(),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	// 普通请求经上游转发。
	resp, err := proxyClient(t, p).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "chained" {
		t.Fatalf("上游转发普通请求失败: %d %q", resp.StatusCode, body)
	}
	// CONNECT 经上游隧道。
	conn, err := net.DialTimeout("tcp", p.Addr(), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", hp, hp)
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil || !strings.Contains(status, "200") {
		t.Fatalf("上游 CONNECT 应 200, got %q err=%v", status, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", hp)
	respBody, err := io.ReadAll(br)
	if err != nil || !strings.Contains(string(respBody), "chained") {
		t.Fatalf("上游隧道响应不对: %q err=%v", respBody, err)
	}
	if _, err := NewEgressProxy(EgressConfig{UpstreamProxy: "socks5://127.0.0.1:1080"}); err == nil {
		t.Fatal("非 http/https 上游应报错")
	}
}

// 默认监听仅回环。
func TestEgressDefaultListenLoopback(t *testing.T) {
	p, err := StartEgressProxy(EgressConfig{Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	if !strings.HasPrefix(p.Addr(), "127.0.0.1:") {
		t.Fatalf("默认应仅监听回环, got %q", p.Addr())
	}
}
