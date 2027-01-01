package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestXssProbeDetectsRawInertMarkerWithoutLeaking(t *testing.T) {
	var requests atomic.Int32
	var unsafe atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			unsafe.Store(true)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		value := r.URL.Query().Get("q")
		if strings.HasPrefix(value, "artx") {
			_, _ = io.WriteString(w, "<div>"+value+"</div>")
			return
		}
		_, _ = io.WriteString(w, "<p>hello</p>TOP-SECRET-XSS-BODY")
	}))
	defer srv.Close()

	res, err := runXssProbe(context.Background(), Scope{}, srv.URL+"/search?q=hello&token=do-not-echo-this&lang=en", "q,lang", 5)
	if err != nil {
		t.Fatal(err)
	}
	if unsafe.Load() {
		t.Fatal("探针只能发送不带 Cookie、Authorization 的匿名 GET")
	}
	if requests.Load() != 4 || res.RequestCount != 4 || res.BaselineStatus != 200 || res.BaselineTruncated || res.PerRequestTimeoutSeconds != 5 {
		t.Fatalf("应发送基线、q 两次及未反射的 lang 一次: requests=%d res=%+v", requests.Load(), res)
	}
	if res.Target != srv.URL+"/search" || len(res.Observations) != 2 {
		t.Fatalf("目标或观测数量不符: %+v", res)
	}
	q := res.Observations[0]
	lang := res.Observations[1]
	if q.Name != "q" || !q.MarkerReflected || !q.Signal || q.ContentKind != "html" {
		t.Fatalf("q 先反射纯标记再反射完整惰性标记，应给出信号: %+v", q)
	}
	if lang.Name != "lang" || lang.MarkerReflected || lang.Signal || lang.ContentKind != "" {
		t.Fatalf("未反射的 lang 不应产生信号: %+v", lang)
	}
	if len(res.NextActions) != 1 {
		t.Fatalf("应产生一条 XSS 复核建议: %+v", res.NextActions)
	}
	next := res.NextActions[0]
	if next.SkillID != "xss" || next.Priority != "medium" || len(next.SuggestedTools) != 2 || next.SuggestedTools[0] != "http_replay" || next.SuggestedTools[1] != "manual_only" {
		t.Fatalf("XSS 复核建议不符: %+v", next)
	}
	if !strings.Contains(next.Reason, "参数 q ") || strings.Contains(next.Reason, "lang") || !strings.Contains(next.Boundary, "不证明脚本执行") {
		t.Fatalf("建议只能点名信号参数并说明边界: %+v", next)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"TOP-SECRET-XSS-BODY", "do-not-echo-this", "token=", `"artx`, "<div>"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("结果不应泄露原始查询、正文、随机标记或惰性标记，发现 %q: %s", secret, raw)
		}
	}
}

func TestXssProbeRequiresRawMarkerInSuccessfulHtml(t *testing.T) {
	for _, tc := range []struct {
		name             string
		mode             string
		baselineStatus   int
		wantReflected    bool
		wantSignal       bool
		wantRequestCount int32
	}{
		{name: "raw inert marker in html", mode: "eval", baselineStatus: 200, wantReflected: true, wantSignal: true, wantRequestCount: 3},
		{name: "html encoded output", mode: "encoded", baselineStatus: 200, wantReflected: true, wantRequestCount: 3},
		{name: "dangerous characters stripped", mode: "strip", baselineStatus: 200, wantReflected: true, wantRequestCount: 3},
		{name: "json reflection is not html", mode: "json", baselineStatus: 200, wantRequestCount: 2},
		{name: "plain text does not contain marker", mode: "nonreflect", baselineStatus: 200, wantRequestCount: 2},
		{name: "baseline fails", mode: "baseline500", baselineStatus: 500, wantReflected: true, wantRequestCount: 3},
		{name: "harmless probe is redirected", mode: "status302", baselineStatus: 200, wantRequestCount: 2},
		{name: "special marker only in server error", mode: "special500", baselineStatus: 200, wantReflected: true, wantRequestCount: 3},
		{name: "special marker after body limit", mode: "truncated", baselineStatus: 200, wantReflected: true, wantRequestCount: 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				value := r.URL.Query().Get("q")
				if value == "hello" {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					if tc.mode == "baseline500" {
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = io.WriteString(w, "baseline failed")
						return
					}
					_, _ = io.WriteString(w, "<p>ordinary baseline</p>")
					return
				}
				if !strings.HasPrefix(value, "artx") {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(w, "no marker")
					return
				}
				isSpecial := strings.ContainsAny(value, `"'<>/=`)
				if tc.mode == "nonreflect" {
					w.Header().Set("Content-Type", "text/html; charset=utf-8")
					_, _ = io.WriteString(w, "<p>not reflected</p>")
					return
				}
				if tc.mode == "json" {
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"echo":`+fmt.Sprintf("%q", value)+`}`)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				if tc.mode == "status302" {
					w.Header().Set("Location", "/elsewhere")
					w.WriteHeader(http.StatusFound)
					_, _ = io.WriteString(w, "<div>"+value+"</div>")
					return
				}
				if !isSpecial {
					_, _ = io.WriteString(w, "<div>"+value+"</div>")
					return
				}
				switch tc.mode {
				case "encoded":
					_, _ = io.WriteString(w, "<div>"+html.EscapeString(value)+"</div>")
				case "strip":
					cleaned := strings.Map(func(r rune) rune {
						if strings.ContainsRune(`"'<>/=`, r) {
							return -1
						}
						return r
					}, value)
					_, _ = io.WriteString(w, "<div>"+cleaned+"</div>")
				case "special500":
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, value)
				case "truncated":
					_, _ = io.WriteString(w, strings.Repeat("x", int(paramProbeBodyLimit))+"marker:"+value)
				default:
					_, _ = io.WriteString(w, "<div>"+value+"</div>")
				}
			}))
			defer srv.Close()

			res, err := runXssProbe(context.Background(), Scope{}, srv.URL+"/search?q=hello&token=keep-private", "q", 5)
			if err != nil {
				t.Fatal(err)
			}
			if res.BaselineStatus != tc.baselineStatus || res.RequestCount != int(tc.wantRequestCount) || requests.Load() != tc.wantRequestCount || len(res.Observations) != 1 {
				t.Fatalf("请求次数或基线不符: requests=%d res=%+v", requests.Load(), res)
			}
			obs := res.Observations[0]
			if obs.MarkerReflected != tc.wantReflected || obs.Signal != tc.wantSignal {
				t.Fatalf("反射或信号不符，want reflected=%v signal=%v: %+v", tc.wantReflected, tc.wantSignal, obs)
			}
			if tc.wantReflected && obs.ContentKind != "html" {
				t.Fatalf("纯标记已反射时内容类型应为 html: %+v", obs)
			}
			if tc.wantSignal {
				if len(res.NextActions) != 1 || res.NextActions[0].SkillID != "xss" {
					t.Fatalf("只有完整原样标记应产生复核路由: %+v", res)
				}
			} else if len(res.NextActions) != 0 {
				t.Fatalf("编码、过滤、非 HTML 或失败响应不应产生路由: %+v", res)
			}
			raw, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"keep-private", "token=", `"artx`, `\"artx`, "ordinary baseline", "<div>"} {
				if strings.Contains(string(raw), secret) {
					t.Fatalf("结果不应包含随机标记、原始查询或正文，发现 %q: %s", secret, raw)
				}
			}
		})
	}
}

func TestXssProbeRejectsInvalidInputAndBuildsInertMarkers(t *testing.T) {
	many := make([]string, 0, xssProbeMaxParams+1)
	for i := 0; i <= xssProbeMaxParams; i++ {
		many = append(many, fmt.Sprintf("p%d", i))
	}
	for _, tc := range []struct {
		name    string
		url     string
		params  string
		timeout int
	}{
		{"ftp scheme", "ftp://example.test/", "q", 5},
		{"userinfo", "http://user:pass@example.test/", "q", 5},
		{"missing host", "https:///path", "q", 5},
		{"too long", "https://example.test/" + strings.Repeat("a", 2100), "q", 5},
		{"timeout zero", "https://example.test/?q=1", "q", 0},
		{"timeout high", "https://example.test/?q=1", "q", paramProbeMaxTimeout + 1},
		{"too many params", "https://example.test/?q=1", strings.Join(many, ","), 5},
		{"invalid name", "https://example.test/?q=1", "q,bad name", 5},
		{"flag-like name", "https://example.test/?q=1", "-q", 5},
		{"empty name", "https://example.test/?q=1", ",", 5},
		{"invalid query", "https://example.test/?bad=%zz", "q", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := runXssProbe(context.Background(), Scope{}, tc.url, tc.params, tc.timeout); !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应拒绝非法输入，得到 %v", err)
			}
		})
	}
	defaults, err := xssProbeSelectNames("")
	if err != nil || len(defaults) != xssProbeMaxParams || defaults[0] != "q" {
		t.Fatalf("省略 params 应使用受控默认列表: %v %v", defaults, err)
	}
	for _, name := range defaults {
		if !paramProbeValidName(name) {
			t.Fatalf("默认参数名不合法: %q", name)
		}
	}
	names, err := xssProbeSelectNames("q,q,lang")
	if err != nil || len(names) != 2 || names[0] != "q" || names[1] != "lang" {
		t.Fatalf("重复参数名应去重: %v %v", names, err)
	}
	harmless, special, err := xssProbeMarkers()
	if err != nil {
		t.Fatal(err)
	}
	if len(harmless) != 20 || !strings.HasPrefix(harmless, "artx") || special != harmless+`"'<>/=` {
		t.Fatalf("标记格式不符: harmless=%q special=%q", harmless, special)
	}
	if strings.Contains(strings.ToLower(special), "script") || strings.Contains(strings.ToLower(special), "onerror") || strings.Contains(special, "javascript") {
		t.Fatalf("探针标记必须保持惰性且不含可执行语法: %q", special)
	}
	harmless2, special2, err := xssProbeMarkers()
	if err != nil {
		t.Fatal(err)
	}
	if harmless2 == harmless || special2 == special {
		t.Fatalf("每次探测应使用新的随机标记: %q %q", harmless, harmless2)
	}
}

func TestXssProbeSchemaAndToolSystemIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		value := r.URL.Query().Get("q")
		if strings.HasPrefix(value, "artx") {
			_, _ = io.WriteString(w, "<div>"+value+"</div>")
			return
		}
		_, _ = io.WriteString(w, "<p>ordinary</p>TOP-SECRET-XSS-BODY")
	}))
	defer srv.Close()
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("xss_probe")
	if !ok {
		t.Fatal("xss_probe 未注册")
	}
	if _, err := ValidateArgs(def, map[string]any{"url": "https://example.com/search?q=hello", "params": "q,search"}); err != nil {
		t.Fatalf("合法 XSS 探测参数应通过 Schema: %v", err)
	}
	for _, args := range []map[string]any{
		{"url": "https://example.com/search", "timeout_sec": paramProbeMaxTimeout + 1},
		{"url": "https://example.com/search", "params": "q,bad name"},
	} {
		if _, err := ValidateArgs(def, args); !errors.Is(err, ErrParamInvalid) {
			t.Fatalf("非法参数应被 Schema 拒绝 %v: %v", args, err)
		}
	}
	res, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "xss-probe-task", State: TaskRunning}, ToolSuggestion{
		Source: "test", Tool: "xss_probe",
		Args:         map[string]any{"url": srv.URL + "/search?q=hello&token=do-not-echo-this", "params": "q", "timeout_sec": 5},
		EvidenceRefs: []string{"xss-probe-fixture"},
	})
	if err != nil || res.Error != "" || res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("registered xss_probe execution failed: %v %+v", err, res)
	}
	for _, expected := range []string{`{"name":"q","marker_reflected":true,"signal":true,"content_kind":"html"}`, `"next_actions":[{"skill_id":"xss"`, `"suggested_tools":["http_replay","manual_only"]`} {
		if !strings.Contains(res.RawOutput, expected) {
			t.Fatalf("真实适配器输出缺少 %s: %s", expected, res.RawOutput)
		}
	}
	for _, secret := range []string{"do-not-echo-this", "token=", "TOP-SECRET-XSS-BODY", `"artx`, `\"artx`, "<div>"} {
		if strings.Contains(res.RawOutput, secret) || strings.Contains(res.Target, secret) {
			t.Fatalf("工具结果不应包含原始查询、标记或正文，发现 %q", secret)
		}
	}
}
