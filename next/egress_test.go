// 出口代理测试（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
// 全部使用本地 httptest 目标，不连真实外网。
package next

import (
	"bufio"
	"errors"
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

func TestEgressDisabledByDefault(t *testing.T) {
	if _, err := StartEgressProxy(EgressConfig{}); !errors.Is(err, ErrEgressDisabled) {
		t.Fatalf("默认关应拒绝启动, got %v", err)
	}
	// 未启用时 ServeHTTP 也全拒。
	p, err := NewEgressProxy(EgressConfig{AllowHosts: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/", nil)
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("未启用应 403, got %d", rec.Code)
	}
}

func TestEgressAllowAndDenyPlainHTTP(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "hello-egress")
	}))
	defer target.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "should-not-reach")
	}))
	defer other.Close()

	log := &egressAuditLog{}
	p, err := StartEgressProxy(EgressConfig{
		Enabled:    true,
		AllowHosts: []string{hostPortOf(t, target.URL)}, // 仅放行 target 的 host:port
		Audit:      log.record,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	client := proxyClient(t, p)

	resp, err := client.Get(target.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "hello-egress" {
		t.Fatalf("白名单应放行: %d %q", resp.StatusCode, body)
	}

	resp, err = client.Get(other.URL + "/x")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("非白名单应 403, got %d %q", resp.StatusCode, body)
	}

	events := log.all()
	var allowed, denied int
	for _, ev := range events {
		if ev.Allowed {
			allowed++
		} else {
			denied++
			if ev.Reason == "" || ev.Host == "" {
				t.Fatalf("拒绝审计缺字段: %+v", ev)
			}
		}
	}
	if allowed != 1 || denied != 1 {
		t.Fatalf("审计应 1 放行 1 拒绝, got %+v", events)
	}
}

func TestEgressEmptyAllowlistDeniesAll(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "no")
	}))
	defer target.Close()
	p, err := StartEgressProxy(EgressConfig{Enabled: true}) // 空名单=全拒
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	resp, err := proxyClient(t, p).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("空名单应全拒 403, got %d", resp.StatusCode)
	}
}

func TestEgressRejectsNonHTTPScheme(t *testing.T) {
	log := &egressAuditLog{}
	p, err := NewEgressProxy(EgressConfig{
		Enabled: true, AllowHosts: []string{"127.0.0.1"}, Audit: log.record,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "ftp://127.0.0.1/file", nil)
	p.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("非 http/https 应 403, got %d", rec.Code)
	}
	if ev := log.all(); len(ev) != 1 || ev[0].Allowed || ev[0].Scheme != "ftp" {
		t.Fatalf("应记录拒绝审计, got %+v", ev)
	}
}

func TestEgressConnectTunnel(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "via-connect")
	}))
	defer target.Close()
	authority := hostPortOf(t, target.URL)
	log := &egressAuditLog{}
	p, err := StartEgressProxy(EgressConfig{
		Enabled: true, AllowHosts: []string{authority}, Audit: log.record,
	})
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
	if ev := log.all(); len(ev) != 1 || !ev[0].Allowed || ev[0].Method != http.MethodConnect {
		t.Fatalf("CONNECT 应记放行审计, got %+v", ev)
	}
}

func TestEgressConnectDenied(t *testing.T) {
	log := &egressAuditLog{}
	p, err := StartEgressProxy(EgressConfig{
		Enabled: true, AllowHosts: []string{"127.0.0.1:1"}, Audit: log.record,
	})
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
	fmt.Fprintf(conn, "CONNECT 127.0.0.1:2 HTTP/1.1\r\nHost: 127.0.0.1:2\r\n\r\n")
	status, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(status, "403") {
		t.Fatalf("非白名单 CONNECT 应 403, got %q err=%v", status, err)
	}
	if ev := log.all(); len(ev) != 1 || ev[0].Allowed || ev[0].Port != 2 {
		t.Fatalf("应记拒绝审计, got %+v", ev)
	}
}

func TestEgressAllowlistMatching(t *testing.T) {
	p, err := NewEgressProxy(EgressConfig{
		Enabled:    true,
		AllowHosts: []string{"*.example.com:443", "10.0.0.0/8", "Exact.COM"},
	})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host string
		port int
		want bool
	}{
		{"a.example.com", 443, true},
		{"a.b.example.com", 443, true},
		{"example.com", 443, false},  // 通配不含裸域
		{"a.example.com", 80, false}, // 端口不符
		{"10.1.2.3", 8080, true},     // CIDR
		{"11.1.2.3", 8080, false},    //
		{"exact.com", 12345, true},   // 无端口=任意端口，大小写不敏感
		{"badexample.com", 443, false},
	}
	for _, c := range cases {
		if got := p.Allowed(c.host, c.port); got != c.want {
			t.Errorf("Allowed(%s,%d)=%v want %v", c.host, c.port, got, c.want)
		}
	}
	if _, err := NewEgressProxy(EgressConfig{AllowHosts: []string{"10.0.0.0/99"}}); err == nil {
		t.Fatal("无效 CIDR 应报错")
	}
}

func TestEgressRateLimit(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer target.Close()
	p, err := StartEgressProxy(EgressConfig{
		Enabled: true, AllowHosts: []string{hostPortOf(t, target.URL)},
		RequestsPerSec: 20, // 间隔 50ms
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
	}
	if elapsed := time.Since(start); elapsed < 80*time.Millisecond {
		t.Fatalf("限速未生效: 3 请求仅 %v", elapsed)
	}
}

func TestEgressDenyHostsOverrideAllow(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "no")
	}))
	defer target.Close()
	hp := hostPortOf(t, target.URL)
	p, err := StartEgressProxy(EgressConfig{
		Enabled: true, AllowHosts: []string{hp}, DenyHosts: []string{hp},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	resp, err := proxyClient(t, p).Get(target.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("排除名单应优先于白名单 403, got %d", resp.StatusCode)
	}
}

func TestEgressUpstreamChain(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "chained")
	}))
	defer target.Close()
	hp := hostPortOf(t, target.URL)
	upstream, err := StartEgressProxy(EgressConfig{Enabled: true, AllowHosts: []string{hp}})
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	p, err := StartEgressProxy(EgressConfig{
		Enabled: true, AllowHosts: []string{hp}, UpstreamProxy: upstream.URL(),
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
