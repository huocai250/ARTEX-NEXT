package next

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type replayObservation struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Query  string `json:"query"`
	Host   string `json:"host"`
	Probe  string `json:"probe"`
	Body   string `json:"body"`
}

func newReplayTestServer(t *testing.T) (*httptest.Server, chan replayObservation) {
	t.Helper()
	seen := make(chan replayObservation, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		obs := replayObservation{
			Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery,
			Host: r.Host, Probe: r.Header.Get("X-Probe"), Body: string(body),
		}
		seen <- obs
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "/other")
			w.WriteHeader(http.StatusFound)
			_, _ = io.WriteString(w, "redirect-body")
			return
		}
		if r.URL.Path == "/large" {
			_, _ = io.WriteString(w, strings.Repeat("A", maxReplayResponse)+r.URL.Query().Get("tail"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Reply", "replay-test")
		_ = json.NewEncoder(w).Encode(obs)
	}))
	t.Cleanup(srv.Close)
	return srv, seen
}

func TestHTTPReplayRawPreservesRequest(t *testing.T) {
	srv, seen := newReplayTestServer(t)
	raw := "POST /echo?a=1&b=two HTTP/1.1\r\nHost: virtual.example\r\nX-Probe: raw-marker\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\n\r\na=12345"
	out, findings, err := httpReplayAdapter(context.Background(), map[string]any{
		"target": srv.URL, "mode": "raw", "request": raw,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 0 {
		t.Fatalf("重放不应伪造 findings: %v", findings)
	}
	obs := <-seen
	if obs.Method != http.MethodPost || obs.Path != "/echo" || obs.Query != "a=1&b=two" ||
		obs.Host != "virtual.example" || obs.Probe != "raw-marker" || obs.Body != "a=12345" {
		t.Fatalf("服务端收到的重放请求不对: %+v", obs)
	}
	result := out.(map[string]any)
	if result["mode"] != "raw" || result["count"] != 1 {
		t.Fatalf("重放元数据不对: %+v", result)
	}
	response := result["replays"].([]map[string]any)[0]["response"].(map[string]any)
	if response["status"] != http.StatusOK || response["body_truncated"] != false {
		t.Fatalf("响应元数据不对: %+v", response)
	}
	var echoed replayObservation
	if err := json.Unmarshal([]byte(response["body"].(string)), &echoed); err != nil {
		t.Fatalf("响应正文不是服务端回显 JSON: %v", err)
	}
	if echoed.Probe != "raw-marker" || echoed.Body != "a=12345" {
		t.Fatalf("响应正文没有保留实发请求证据: %+v", echoed)
	}
	if _, hasComparison := result["comparisons"]; hasComparison {
		t.Fatal("单请求没有可比较的后续响应")
	}
}

func TestHTTPReplayDoesNotFollowRedirect(t *testing.T) {
	srv, seen := newReplayTestServer(t)
	raw := "GET /redirect HTTP/1.1\r\nHost: virtual.example\r\nX-Probe: no-follow\r\n\r\n"
	out, _, err := httpReplayAdapter(context.Background(), map[string]any{
		"target": srv.URL, "mode": "raw", "request": raw,
	})
	if err != nil {
		t.Fatal(err)
	}
	<-seen
	if len(seen) != 0 {
		t.Fatalf("客户端不应自动跟随重定向，额外请求数=%d", len(seen))
	}
	response := out.(map[string]any)["replays"].([]map[string]any)[0]["response"].(map[string]any)
	if response["status"] != http.StatusFound || response["body"] != "redirect-body" {
		t.Fatalf("应返回原始 302 与首跳正文: %+v", response)
	}
}

func TestHTTPReplayJSONComparisons(t *testing.T) {
	srv, seen := newReplayTestServer(t)
	requests := `[
		{"method":"POST","url":"/echo?case=1","headers":{"X-Probe":"first","Content-Type":"text/plain"},"body":"alpha"},
		{"method":"POST","url":"/echo?case=1","headers":{"X-Probe":"changed","Content-Type":"text/plain"},"body":"beta!"}
	]`
	out, _, err := httpReplayAdapter(context.Background(), map[string]any{
		"target": srv.URL, "mode": "json", "request": requests,
	})
	if err != nil {
		t.Fatal(err)
	}
	first, second := <-seen, <-seen
	if first.Probe != "first" || first.Body != "alpha" || second.Probe != "changed" || second.Body != "beta!" {
		t.Fatalf("修改后的请求头/正文没有实际发送: first=%+v second=%+v", first, second)
	}
	result := out.(map[string]any)
	if result["count"] != 2 || result["changed_responses"] != 1 || result["identical_responses"] != 0 {
		t.Fatalf("两次修改的响应应识别为有变化: %+v", result)
	}
	comparison := result["comparisons"].([]map[string]any)[0]
	if comparison["identical"] != false || comparison["status_changed"] != false || comparison["body_changed"] != true {
		t.Fatalf("响应正文差异未正确识别: %+v", comparison)
	}
	// "changed" 比 "first" 长 2 个字节，服务端回显整个观察结果。
	if comparison["body_length_delta"].(int64) != 2 {
		t.Fatalf("正文长度差应为 +2: %+v", comparison)
	}

	identical, _, err := httpReplayAdapter(context.Background(), map[string]any{
		"target": srv.URL, "mode": "json", "request": `{"method":"GET","url":"/same"}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	// 单对象语法也必须可用；没有后续响应就没有比较。
	if identical.(map[string]any)["count"] != 1 {
		t.Fatalf("单对象 JSON 未执行: %+v", identical)
	}
	<-seen

	again, _, err := httpReplayAdapter(context.Background(), map[string]any{
		"target": srv.URL, "mode": "json", "request": `[{"url":"/same"},{"url":"/same?same"}]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	<-seen
	<-seen
	// query 不同会改变回显内容；同 URL 才完全相同。
	if again.(map[string]any)["changed_responses"] != 1 {
		t.Fatalf("不同 query 的回显应有差异: %+v", again)
	}
	exact, _, err := httpReplayAdapter(context.Background(), map[string]any{
		"target": srv.URL, "mode": "json", "request": `[{"url":"/same"},{"url":"/same"}]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	<-seen
	<-seen
	if exact.(map[string]any)["identical_responses"] != 1 {
		t.Fatalf("相同状态/头/正文应判为相同: %+v", exact)
	}
}

func TestHTTPReplayComparesResponseBytesBeyondPreviewCap(t *testing.T) {
	srv, seen := newReplayTestServer(t)
	out, _, err := httpReplayAdapter(context.Background(), map[string]any{
		"target": srv.URL, "mode": "json",
		"request": `[{"url":"/large?tail=first-tail"},{"url":"/large?tail=other-tail"}]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	<-seen
	<-seen
	replays := out.(map[string]any)["replays"].([]map[string]any)
	first := replays[0]["response"].(map[string]any)
	if first["body_truncated"] != true || first["body_returned_bytes"] != maxReplayResponse ||
		first["body_bytes"].(int64) <= int64(maxReplayResponse) {
		t.Fatalf("完整响应长度/预览上限未区分: %+v", first)
	}
	comparison := out.(map[string]any)["comparisons"].([]map[string]any)[0]
	if comparison["body_changed"] != true || comparison["identical"] != false {
		t.Fatalf("截断预览之外的正文差异被漏报: %+v", comparison)
	}
}

func TestHTTPReplayValidation(t *testing.T) {
	srv, _ := newReplayTestServer(t)
	cases := []map[string]any{
		{"target": srv.URL, "mode": "json", "request": `[{"url":"http://example.invalid/escape"}]`},
		{"target": srv.URL, "mode": "json", "request": `[{"url":"//example.invalid/escape"}]`},
		{"target": srv.URL, "mode": "json", "request": `{"url":"/ok","unknown":true}`},
		{"target": srv.URL, "mode": "json", "request": `[{"url":"/ok"}] trailing`},
		{"target": srv.URL, "mode": "json", "request": `{"url":"/ok","headers":{"X-Test":"a\r\nb"}}`},
		{"target": srv.URL, "mode": "raw", "request": "GET / HTTP/1.1\r\nHost: x\r\n\r\n"},
		{"target": "ftp://example.invalid", "mode": "raw", "request": "GET / HTTP/1.1\r\nHost: x\r\n\r\n"},
		{"target": srv.URL, "mode": "other", "request": "GET / HTTP/1.1\r\nHost: x\r\n\r\n"},
	}
	// 第 6 个用例应是合法 raw GET，先验证其成功；其余都必须先拒绝。
	if _, _, err := httpReplayAdapter(context.Background(), cases[5]); err != nil {
		t.Fatalf("合法 raw GET 被拒: %v", err)
	}
	for i, args := range cases {
		if i == 5 {
			continue
		}
		_, _, err := httpReplayAdapter(context.Background(), args)
		if !errors.Is(err, ErrParamInvalid) {
			t.Errorf("非法用例 %d 应为 ErrParamInvalid，得到 %v", i, err)
		}
	}
}

func TestHTTPReplayThroughToolSystem(t *testing.T) {
	srv, seen := newReplayTestServer(t)
	ts := NewToolSystem(nil)
	if err := ts.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	res, err := ts.ExecuteSuggestion(context.Background(), nil, ToolSuggestion{
		Source: "test", Tool: "http_replay", Target: srv.URL,
		Args: map[string]any{
			"mode":    "raw",
			"request": "GET /via-tool?ok=1 HTTP/1.1\r\nHost: through-system\r\nX-Probe: wired\r\n\r\n",
		},
	})
	if err != nil {
		t.Fatalf("内置 http_replay 经 ToolSystem 执行失败: %v (%+v)", err, res)
	}
	if res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("工具执行状态不对: %+v", res)
	}
	obs := <-seen
	if obs.Path != "/via-tool" || obs.Query != "ok=1" || obs.Host != "through-system" || obs.Probe != "wired" {
		t.Fatalf("经注册表执行时请求被改变: %+v", obs)
	}
	parsed, ok := res.ParsedOutput.(map[string]any)
	if !ok || parsed["count"] != 1 {
		t.Fatalf("ToolSystem 未保留结构化解析结果: %#v", res.ParsedOutput)
	}
	if !strings.Contains(res.RawOutput, `"status":200`) {
		t.Fatalf("raw_output 应为真实响应: %s", res.RawOutput)
	}
}
