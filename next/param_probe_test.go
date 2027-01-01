package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestParamProbeReportsReflectionAndDifferentialSignals(t *testing.T) {
	var leakedHeaders atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			leakedHeaders.Store(true)
		}
		q := r.URL.Query()
		switch {
		case q.Get("q") != "":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<html><body>results for %s</body></html>", q.Get("q"))
		case q.Get("safe") != "":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<html><body>results for %s</body></html>", html.EscapeString(q.Get("safe")))
		case q.Get("id") != "":
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, "missing")
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "home")
		}
	}))
	defer srv.Close()

	res, err := runParamProbe(context.Background(), Scope{}, srv.URL+"/search?campaign=top-secret-value", "q,safe,id", 5)
	if err != nil {
		t.Fatal(err)
	}
	if res.RequestCount != 4 || len(res.Observations) != 3 {
		t.Fatalf("应发送 1 次基线 + 3 次探测，实际 requests=%d observations=%d", res.RequestCount, len(res.Observations))
	}
	if res.BaselineStatus != 200 || res.BaselineContentKind != "html" || res.BaselineBodyBytes != 4 || res.BaselineTruncated {
		t.Fatalf("基线记录不符: %+v", res)
	}
	if leakedHeaders.Load() {
		t.Fatal("探测不应携带 Cookie 或 Authorization")
	}
	byName := map[string]paramProbeObservation{}
	for _, obs := range res.Observations {
		byName[obs.Name] = obs
	}
	q := byName["q"]
	if !q.MarkerReflected || !q.RawSpecialCharsReflected || q.StatusChanged || !q.BodyLengthChanged || q.BodyBytesDelta <= 0 {
		t.Fatalf("原始回显参数信号不符: %+v", q)
	}
	safe := byName["safe"]
	if !safe.MarkerReflected || safe.RawSpecialCharsReflected || safe.StatusChanged || !safe.BodyLengthChanged {
		t.Fatalf("HTML 转义回显不应标记为特殊字符原样回显: %+v", safe)
	}
	id := byName["id"]
	if id.MarkerReflected || id.RawSpecialCharsReflected || !id.StatusChanged || id.ProbeStatus != 404 || !id.BodyLengthChanged || id.BodyBytesDelta != 3 {
		t.Fatalf("状态码差异参数信号不符: %+v", id)
	}
	if len(res.NextActions) != 1 {
		t.Fatalf("只有特殊字符原样回显的参数应产生一条上下文复核建议: %+v", res.NextActions)
	}
	next := res.NextActions[0]
	if next.SkillID != "xss" || next.Priority != "medium" || !strings.Contains(next.Reason, "参数 q ") || strings.Contains(next.Reason, "safe") || strings.Contains(next.Reason, "id") {
		t.Fatalf("回显建议应只指向原始回显参数: %+v", next)
	}
	if len(next.SuggestedTools) != 2 || next.SuggestedTools[0] != "http_replay" || next.SuggestedTools[1] != "manual_only" || !strings.Contains(next.Boundary, "不能据此宣称 XSS") {
		t.Fatalf("回显建议不应重复探针或宣称已确认 XSS: %+v", next)
	}

	if res.Target != srv.URL+"/search" {
		t.Fatalf("target 应只保留去除查询值的 URL，实际 %q", res.Target)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	for _, secret := range []string{"top-secret-value", "campaign=", "artex", "<html>", "missing"} {
		if strings.Contains(text, secret) {
			t.Fatalf("结果不应回显原始查询值、随机标记或响应正文，发现 %q: %s", secret, text)
		}
	}
}

func TestParamProbeDerivesSortedNamesAndDoesNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/redirect" {
			w.Header().Set("Location", "http://example.invalid/elsewhere")
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}))
	defer srv.Close()

	res, err := runParamProbe(context.Background(), Scope{}, srv.URL+"/api?b=2&a=1", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if res.RequestCount != 3 || len(res.Observations) != 2 {
		t.Fatalf("应从 URL 推导两个参数并发送三次请求: %+v", res)
	}
	if res.Observations[0].Name != "a" || res.Observations[1].Name != "b" {
		t.Fatalf("推导出的参数名应按字典序稳定排列: %+v", res.Observations)
	}
	if res.BaselineContentKind != "json" || hits.Load() != 3 {
		t.Fatalf("基线类型或请求次数不符: kind=%s hits=%d", res.BaselineContentKind, hits.Load())
	}

	hits.Store(0)
	redirected, err := runParamProbe(context.Background(), Scope{}, srv.URL+"/redirect?next=1", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if redirected.BaselineStatus != http.StatusFound || len(redirected.Observations) != 1 || redirected.Observations[0].ProbeStatus != http.StatusFound {
		t.Fatalf("3xx 应作为最终响应记录而不跟随: %+v", redirected)
	}
	if hits.Load() != 2 {
		t.Fatalf("只应发出基线 + 一次探测，实际命中 %d", hits.Load())
	}
}

func TestParamProbeRejectsInvalidInputAndBoundsParameterCount(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, "ok")
	}))
	defer srv.Close()

	many := make([]string, 0, 33)
	for i := 0; i < 33; i++ {
		many = append(many, fmt.Sprintf("p%d=1", i))
	}
	manyNames := make([]string, 0, 33)
	for i := 0; i < 33; i++ {
		manyNames = append(manyNames, fmt.Sprintf("p%d", i))
	}
	cases := []struct {
		name  string
		url   string
		names string
	}{
		{"non-http scheme", "ftp://example.com/?a=1", "a"},
		{"userinfo", "http://user:pass@example.com/?a=1", "a"},
		{"no query and no names", srv.URL + "/api", ""},
		{"unsafe explicit name", srv.URL + "/api?a=1", "a;id"},
		{"leading dash name", srv.URL + "/api?a=1", "a,-flag"},
		{"too many explicit names", srv.URL + "/api?a=1", strings.Join(manyNames, ",")},
		{"too many derived names", srv.URL + "/api?" + strings.Join(many, "&"), ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := runParamProbe(context.Background(), Scope{}, tc.url, tc.names, 5)
			if !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应返回 ErrParamInvalid，实际 %v", err)
			}
		})
	}
	if _, err := runParamProbe(context.Background(), Scope{}, srv.URL+"/api?a=1", "a", 0); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("非法超时应被拒绝: %v", err)
	}
}

func TestParamProbeToolSchemaAcceptsURLQueryAndRejectsUnsafeNames(t *testing.T) {
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("param_probe")
	if !ok {
		t.Fatal("param_probe 未注册")
	}
	args := map[string]any{
		"url":         "https://example.com/search?q=public&page=1",
		"params":      "q,user.id",
		"timeout_sec": 5,
	}
	validated, err := ValidateArgs(def, args)
	if err != nil {
		t.Fatalf("包含查询串的 URL 和合法参数名应通过校验: %v", err)
	}
	if validated["url"] != args["url"] {
		t.Fatalf("URL 参数被意外改写: %v", validated["url"])
	}
	args["params"] = "q;id"
	if _, err := ValidateArgs(def, args); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("非法参数名应被 Schema 拒绝，实际 %v", err)
	}
}

func TestParamProbeExecutesThroughToolSystemWithoutEchoingQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprintf(w, "<p>hello %s</p>", html.EscapeString(r.URL.Query().Get("q")))
	}))
	defer srv.Close()
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	res, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "param-probe-task", State: TaskRunning}, ToolSuggestion{
		Source: "test", Tool: "param_probe",
		Args:         map[string]any{"url": srv.URL + "/search?token=do-not-echo-this", "params": "q", "timeout_sec": 5},
		EvidenceRefs: []string{"param-probe-fixture"},
	})
	if err != nil || res.Error != "" || res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("registered param_probe execution failed: %v %+v", err, res)
	}
	if !strings.Contains(res.RawOutput, `"marker_reflected":true`) || !strings.Contains(res.RawOutput, `"raw_special_chars_reflected":false`) {
		t.Fatalf("转义回显应通过真实适配器返回正确信号: %s", res.RawOutput)
	}
	if strings.Contains(res.RawOutput, `"next_actions"`) {
		t.Fatalf("仅转义回显不应通过真实适配器产生 XSS 复核建议: %s", res.RawOutput)
	}
	for _, secret := range []string{"do-not-echo-this", "token=", "artex", "<p>hello"} {
		if strings.Contains(res.RawOutput, secret) || strings.Contains(res.Target, secret) {
			t.Fatalf("工具结果不应包含原始查询值、随机标记或响应正文，发现 %q", secret)
		}
	}
}
