package webfetch

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Autumn-27/artex/internal/toolguard"
	actool "github.com/Autumn-27/norma/tool"
)

func callFetch(t *testing.T, tool actool.CoreTool, target string, extract bool) actool.Result {
	t.Helper()
	input, err := json.Marshal(map[string]any{"url": target, "extract": extract})
	if err != nil {
		t.Fatal(err)
	}
	result, err := tool.Call(context.Background(), input, nil)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func TestIdentityAcrossRoutes(t *testing.T) {
	for _, ua := range []string{"", "Captured-UA/1.0"} {
		for _, route := range []string{"direct", "proxy", "fallback"} {
			t.Run(route+"/"+ua, func(t *testing.T) {
				t.Setenv("ARTEX_HTTP_USER_AGENT", ua)
				var targetCalls, proxyCalls atomic.Int32
				var mu sync.Mutex
				var selected string
				checkUA := func(r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					got := r.UserAgent()
					if ua == "" && !strings.HasPrefix(got, "Mozilla/5.0 ") {
						t.Errorf("random UA missing: %q", got)
					} else if ua != "" && got != ua {
						t.Errorf("User-Agent = %q, want %q", got, ua)
					}
					if selected != "" && selected != got {
						t.Errorf("redirect/retry UA changed from %q to %q", selected, got)
					}
					selected = got
				}
				target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					targetCalls.Add(1)
					checkUA(r)
					if r.URL.Path == "/start" {
						http.Redirect(w, r, "/page", http.StatusFound)
						return
					}
					w.Header().Set("Content-Type", "text/html")
					fmt.Fprint(w, `<h1>Page</h1><!--keep--><script src="/app.js"></script><form action="/submit"><input name="csrf" type="hidden" value="token"></form>`)
				}))
				defer target.Close()
				proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					proxyCalls.Add(1)
					checkUA(r)
					if route == "fallback" {
						conn, _, err := w.(http.Hijacker).Hijack()
						if err != nil {
							t.Error(err)
							return
						}
						conn.Close() // Deterministic EOF, causing the SDK-compatible retry.
						return
					}
					req := r.Clone(r.Context())
					req.RequestURI = ""
					// A forwarding proxy must preserve absence, like ARTEX's sink.
					if _, present := req.Header["User-Agent"]; !present {
						req.Header.Set("User-Agent", "")
					}
					resp, err := target.Client().Do(req)
					if err != nil {
						t.Error(err)
						w.WriteHeader(http.StatusBadGateway)
						return
					}
					defer resp.Body.Close()
					for key, values := range resp.Header {
						w.Header()[key] = values
					}
					w.WriteHeader(resp.StatusCode)
					io.Copy(w, resp.Body)
				}))
				defer proxy.Close()
				cfg := actool.WebFetchConfig{}
				if route != "direct" {
					cfg.Proxy = proxy.URL
				}
				result := callFetch(t, New(cfg), target.URL+"/start", true)
				for _, want := range []string{"[200 OK]", "# Page", "=== RECON ===", "keep", "/app.js", "csrf(hidden=token)"} {
					if result.IsError || !strings.Contains(result.Flatten(), want) {
						t.Fatalf("missing %q in result: %+v", want, result)
					}
				}
				if targetCalls.Load() != 2 {
					t.Errorf("target calls = %d, want 2", targetCalls.Load())
				}
				if route != "direct" && proxyCalls.Load() == 0 {
					t.Error("configured proxy was bypassed")
				}
			})
		}
	}
}

func TestTLSAndStaticAssetGuard(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "Captured-UA/1.0")
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.UserAgent() != "Captured-UA/1.0" {
			t.Errorf("User-Agent = %q", r.UserAgent())
		}
		fmt.Fprint(w, "verified")
	}))
	defer server.Close()
	certPath := filepath.Join(t.TempDir(), "ca.pem")
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(certPath, cert, 0600); err != nil {
		t.Fatal(err)
	}
	tool := New(actool.WebFetchConfig{CACert: certPath})
	if result := callFetch(t, tool, server.URL, false); result.IsError || !strings.Contains(result.Flatten(), "verified") {
		t.Fatalf("CA trust lost: %+v", result)
	}
	if result := callFetch(t, tool, server.URL+"/app.js?v=1", false); !result.IsError {
		t.Fatalf("static asset guard lost: %+v", result)
	}
	if calls.Load() != 1 {
		t.Errorf("static asset triggered network request: calls = %d", calls.Load())
	}
}

func TestIdentitySelectedForEachCall(t *testing.T) {
	t.Setenv("ARTEX_HTTP_USER_AGENT", "Before-Tool-Creation")
	tool := New(actool.WebFetchConfig{})
	seen := make(chan string, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen <- r.UserAgent()
		fmt.Fprint(w, "ok")
	}))
	defer server.Close()
	for _, want := range []string{"First-Call", "Second-Call"} {
		t.Setenv("ARTEX_HTTP_USER_AGENT", want)
		if result := callFetch(t, tool, server.URL, false); result.IsError {
			t.Fatal(result.Flatten())
		}
		if got := <-seen; got != want {
			t.Fatalf("identity cached across calls: got %q, want %q", got, want)
		}
	}
}

func TestSDKMetadataPreserved(t *testing.T) {
	base := actool.NewWebFetch(actool.WebFetchConfig{})
	local := New(actool.WebFetchConfig{})
	if local.Name() != base.Name() || local.Description() != base.Description() || !reflect.DeepEqual(local.InputSchema(), base.InputSchema()) {
		t.Fatal("SDK tool contract changed")
	}
}

// 第三轮 H2: WebFetch 接 LegacyGate，目标与每跳重定向复查。
func TestWebFetchLegacyGate(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/start" {
			http.Redirect(w, r, "/final", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("final-page"))
	}))
	defer target.Close()
	tool := New(actool.WebFetchConfig{})
	// 门拒绝一切：请求不发出。
	toolguard.SetGate(func(_ context.Context, kind, detail string) error {
		if kind != "webfetch" {
			t.Errorf("gate kind=%s", kind)
		}
		return fmt.Errorf("gate denied %s", detail)
	})
	defer toolguard.SetGate(nil)
	result := callFetch(t, tool, target.URL+"/start", false)
	if hits.Load() != 0 || !strings.Contains(resultText(result), "gate denied") {
		t.Fatalf("门拒绝时不应发出请求: hits=%d result=%v", hits.Load(), result)
	}
	// 门只拒重定向目标：首跳放行、302 复查拒绝。
	toolguard.SetGate(func(_ context.Context, _, detail string) error {
		if strings.Contains(detail, "/final") {
			return fmt.Errorf("redirect out of scope")
		}
		return nil
	})
	result = callFetch(t, tool, target.URL+"/start", false)
	if !strings.Contains(resultText(result), "redirect out of scope") {
		t.Fatalf("重定向应复查门: %v", result)
	}
	// 门放行：正常抓取。
	toolguard.SetGate(func(context.Context, string, string) error { return nil })
	result = callFetch(t, tool, target.URL+"/final", false)
	if !strings.Contains(resultText(result), "final-page") {
		t.Fatalf("门放行应正常抓取: %v", result)
	}
}

func resultText(r actool.Result) string {
	raw, _ := json.Marshal(r)
	return string(raw)
}

// 第一批修复：配置错误不静默——坏代理不静默直连、坏 CA 可见，且不发出请求。
func TestConfigErrorsAreVisibleAndBlockFetch(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprint(w, "should-not-be-fetched")
	}))
	defer target.Close()
	badCA := filepath.Join(t.TempDir(), "bad.pem")
	if err := os.WriteFile(badCA, []byte("not a pem"), 0600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		cfg  actool.WebFetchConfig
		want string
	}{
		{"proxy unparseable", actool.WebFetchConfig{Proxy: "http://[::1"}, "代理"},
		{"proxy no scheme", actool.WebFetchConfig{Proxy: "127.0.0.1:8080"}, "代理"},
		{"proxy bad scheme", actool.WebFetchConfig{Proxy: "ftp://127.0.0.1:21"}, "代理"},
		{"ca missing", actool.WebFetchConfig{CACert: filepath.Join(t.TempDir(), "nope.pem")}, "CA"},
		{"ca invalid pem", actool.WebFetchConfig{CACert: badCA}, "CA"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := callFetch(t, New(tc.cfg), target.URL, false)
			text := result.Flatten()
			if !result.IsError || !strings.Contains(text, "配置错误") || !strings.Contains(text, tc.want) {
				t.Fatalf("config error not surfaced: %+v", result)
			}
			if strings.Contains(text, "should-not-be-fetched") {
				t.Fatalf("misconfigured fetch silently went direct: %s", text)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("misconfigured client issued %d requests, want 0", hits.Load())
	}
}

// 第一批修复：body 读取中断不吞——残缺内容带明确标注。
func TestBodyReadErrorAnnotated(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hj := w.(http.Hijacker)
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 100\r\n\r\npartial-body")
		buf.Flush()
		// close mid-body: declared 100 bytes, sent 12
	}))
	defer server.Close()
	result := callFetch(t, New(actool.WebFetchConfig{}), server.URL, false)
	text := result.Flatten()
	if !strings.Contains(text, "partial-body") || !strings.Contains(text, "读取不完整") {
		t.Fatalf("partial body not annotated: %s", text)
	}
}

// 第一批修复：超上限截断有标注；恰好上限不误报（+1 哨兵）。
func TestBodyTruncationAnnotated(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		chunk := strings.Repeat("a", 64<<10)
		for i := 0; i < (maxFetchBytes/(64<<10))+1; i++ {
			fmt.Fprint(w, chunk)
		}
	}))
	defer server.Close()
	result := callFetch(t, New(actool.WebFetchConfig{}), server.URL, false)
	if !strings.Contains(result.Flatten(), "已截断") {
		t.Fatalf("over-limit body not annotated as truncated: %.200s", result.Flatten())
	}
}

// 第一批修复：代理返回 502/504（HTTP 层失败）触发直连回退并标注。
func TestProxy502And504Fallback(t *testing.T) {
	for _, status := range []int{http.StatusBadGateway, http.StatusGatewayTimeout} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprint(w, "direct-ok")
			}))
			defer target.Close()
			proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(status)
				fmt.Fprint(w, "proxy tunnel failed")
			}))
			defer proxy.Close()
			result := callFetch(t, New(actool.WebFetchConfig{Proxy: proxy.URL}), target.URL, false)
			text := result.Flatten()
			if result.IsError || !strings.Contains(text, "direct-ok") || !strings.Contains(text, "直连回退") {
				t.Fatalf("proxy %d did not fall back: %+v", status, result)
			}
		})
	}
}

// 第一批修复：回退有独立预算——代理挂死吃掉首试预算后，直连仍有完整预算成功。
func TestFallbackHasIndependentBudget(t *testing.T) {
	old := fetchAttemptTimeout
	fetchAttemptTimeout = 300 * time.Millisecond
	defer func() { fetchAttemptTimeout = old }()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond) // needs most of a fresh budget
		fmt.Fprint(w, "direct-ok")
	}))
	defer target.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(2 * time.Second) // hanging proxy: eats the whole first budget
	}))
	defer proxy.Close()
	start := time.Now()
	result := callFetch(t, New(actool.WebFetchConfig{Proxy: proxy.URL}), target.URL, false)
	text := result.Flatten()
	if result.IsError || !strings.Contains(text, "direct-ok") {
		t.Fatalf("fallback starved by shared budget: %+v (elapsed %v)", result, time.Since(start))
	}
}

// 第二批：Transport 不再零值——空闲连接有过期、HTTP/2 显式尝试。
func TestTransportIdleTimeoutAndHTTP2(t *testing.T) {
	client, err := newFetchClient(actool.WebFetchConfig{})
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type %T", client.Transport)
	}
	if tr.IdleConnTimeout != 90*time.Second {
		t.Errorf("IdleConnTimeout = %s, want 90s", tr.IdleConnTimeout)
	}
	if !tr.ForceAttemptHTTP2 {
		t.Error("ForceAttemptHTTP2 = false, want true (custom dial/TLS otherwise disables h2)")
	}
	if tr.DialContext == nil {
		t.Error("direct client lost the SSRF dial guard")
	}
	proxied, err := newFetchClient(actool.WebFetchConfig{Proxy: "http://127.0.0.1:8080"})
	if err != nil {
		t.Fatal(err)
	}
	ptr := proxied.Transport.(*http.Transport)
	if ptr.IdleConnTimeout == 0 || !ptr.ForceAttemptHTTP2 || ptr.Proxy == nil {
		t.Errorf("proxied transport = idle %s h2 %v proxy %v", ptr.IdleConnTimeout, ptr.ForceAttemptHTTP2, ptr.Proxy != nil)
	}
}

// 第二批：session 结束关空闲连接——closeIdle 后下一次抓取必须新建连接，
// 且工具在关闭后仍可用（新 session 复用同一工具对象时不坏）。
func TestCloseIdleConnections(t *testing.T) {
	var newConns atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	server.Start()
	defer server.Close()

	tool, closeIdle := NewSessionTool(actool.WebFetchConfig{})
	if result := callFetch(t, tool, server.URL, false); result.IsError {
		t.Fatal(result.Flatten())
	}
	if result := callFetch(t, tool, server.URL, false); result.IsError {
		t.Fatal(result.Flatten())
	}
	if got := newConns.Load(); got != 1 {
		t.Fatalf("keep-alive reuse: new conns = %d, want 1", got)
	}
	closeIdle()
	closeIdle() // idempotent
	if result := callFetch(t, tool, server.URL, false); result.IsError {
		t.Fatal(result.Flatten())
	}
	if got := newConns.Load(); got != 2 {
		t.Fatalf("after closeIdle: new conns = %d, want 2 (idle conn was closed)", got)
	}
}

// 第二批：日志脱敏——只记 host，错误剥掉带完整 URL 的 url.Error 包装。
func TestLogSanitization(t *testing.T) {
	if got := logHost("https://example.com:8443/path?token=secret"); got != "example.com:8443" {
		t.Errorf("logHost = %q", got)
	}
	err := &url.Error{Op: "Get", URL: "https://example.com/?token=secret", Err: errors.New("connection refused")}
	if got := loggableErr(err).Error(); strings.Contains(got, "secret") || !strings.Contains(got, "connection refused") {
		t.Errorf("loggableErr = %q, want cause without URL/token", got)
	}
}
