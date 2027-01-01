package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

var sstiFixtureArithmetic = regexp.MustCompile(`(\d+)\s*\*\s*(\d+)`)

func sstiFixtureProduct(raw string) (string, bool) {
	match := sstiFixtureArithmetic.FindStringSubmatch(raw)
	if len(match) != 3 {
		return "", false
	}
	a, errA := strconv.ParseInt(match[1], 10, 64)
	b, errB := strconv.ParseInt(match[2], 10, 64)
	if errA != nil || errB != nil {
		return "", false
	}
	return strconv.FormatInt(a*b, 10), true
}

func TestSstiProbeDetectsTwoControlledProductsWithoutLeaking(t *testing.T) {
	var requests atomic.Int32
	var unsafe atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			unsafe.Store(true)
		}
		if product, ok := sstiFixtureProduct(r.URL.Query().Get("q")); ok {
			_, _ = w.Write([]byte("<p>Rendered:" + product + "</p>"))
			return
		}
		_, _ = w.Write([]byte("<p>hello</p>TOP-SECRET-SSTI-BODY"))
	}))
	defer srv.Close()

	res, err := runSstiProbe(context.Background(), Scope{}, srv.URL+"/render?q=hello&token=do-not-echo-this&lang=en", "q,lang", 5)
	if err != nil {
		t.Fatal(err)
	}
	if unsafe.Load() {
		t.Fatal("探针不应携带 Cookie 或 Authorization")
	}
	if requests.Load() != 13 || res.RequestCount != 13 || res.BaselineStatus != 200 || res.BaselineTruncated || res.PerRequestTimeoutSeconds != 5 {
		t.Fatalf("应发送基线及两个候选各六次匿名 GET: requests=%d res=%+v", requests.Load(), res)
	}
	if res.Target != srv.URL+"/render" || len(res.Observations) != 2 {
		t.Fatalf("目标或观测数量不符: %+v", res)
	}
	q := res.Observations[0]
	lang := res.Observations[1]
	if q.Name != "q" || !q.Signal || strings.Join(q.TriggeringFamilies, ",") != strings.Join(sstiProbeFamilyOrder, ",") {
		t.Fatalf("双独立乘积应对三个无害表达式族给出初筛信号: %+v", q)
	}
	if lang.Name != "lang" || lang.Signal || len(lang.TriggeringFamilies) != 0 {
		t.Fatalf("未参与算术求值的参数不应路由: %+v", lang)
	}
	if len(res.NextActions) != 1 {
		t.Fatalf("应产生一条模板注入复核建议: %+v", res.NextActions)
	}
	next := res.NextActions[0]
	if next.SkillID != "ssti" || next.Priority != "medium" || len(next.SuggestedTools) != 2 || next.SuggestedTools[0] != "http_replay" || next.SuggestedTools[1] != "manual_only" {
		t.Fatalf("SSTI 复核建议不符: %+v", next)
	}
	if !strings.Contains(next.Boundary, "不等于已确认 SSTI") || strings.Contains(next.Reason, "Rendered:") || strings.Contains(next.Boundary, "Rendered:") {
		t.Fatalf("建议必须保留信号边界且不回显正文或乘积: %+v", next)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"TOP-SECRET-SSTI-BODY", "do-not-echo-this", "token=", "Rendered:", "{{", "${", "<%="} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("结果不应泄露正文、原始查询、表达式或乘积，发现 %q: %s", secret, raw)
		}
	}
}

func TestSstiProbeRequiresBothIndependentProductsAndSuccessfulBaseline(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       string
		wantSignal bool
	}{
		{name: "both random products evaluated", mode: "eval", wantSignal: true},
		{name: "literal reflection only", mode: "echo"},
		{name: "only first expression evaluated", mode: "once"},
		{name: "product only in error responses", mode: "error500"},
		{name: "baseline itself fails", mode: "baseline500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var templateRequests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				value := r.URL.Query().Get("q")
				product, ok := sstiFixtureProduct(value)
				if !ok {
					if tc.mode == "baseline500" {
						w.WriteHeader(http.StatusInternalServerError)
					}
					_, _ = w.Write([]byte("<p>ordinary baseline</p>"))
					return
				}
				n := templateRequests.Add(1)
				switch tc.mode {
				case "echo":
					_, _ = w.Write([]byte("<p>" + value + "</p>"))
				case "once":
					if n%2 == 0 {
						_, _ = w.Write([]byte("<p>" + value + "</p>"))
						return
					}
					_, _ = w.Write([]byte("<p>Rendered:" + product + "</p>"))
				case "error500":
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = w.Write([]byte("Rendered:" + product))
				default:
					_, _ = w.Write([]byte("<p>Rendered:" + product + "</p>"))
				}
			}))
			defer srv.Close()

			res, err := runSstiProbe(context.Background(), Scope{}, srv.URL+"/render?q=hello&token=keep-private", "q", 5)
			if err != nil {
				t.Fatal(err)
			}
			if res.RequestCount != 7 || len(res.Observations) != 1 {
				t.Fatalf("应完成基线及一个参数的六个表达式探测: %+v", res)
			}
			obs := res.Observations[0]
			if obs.Signal != tc.wantSignal {
				t.Fatalf("信号不符，want %v: %+v", tc.wantSignal, obs)
			}
			if tc.wantSignal {
				if strings.Join(obs.TriggeringFamilies, ",") != strings.Join(sstiProbeFamilyOrder, ",") || len(res.NextActions) != 1 || res.NextActions[0].SkillID != "ssti" {
					t.Fatalf("仅完整双对照应产生复核路由: %+v", res)
				}
			} else if len(obs.TriggeringFamilies) != 0 || len(res.NextActions) != 0 {
				t.Fatalf("弱信号不应产生表达式族或漏洞路由: %+v", res)
			}
			raw, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"keep-private", "Rendered:", "{{", "${", "<%="} {
				if strings.Contains(string(raw), secret) {
					t.Fatalf("结果不应泄露查询、正文或表达式，发现 %q: %s", secret, raw)
				}
			}
		})
	}
}

func TestSstiProbeRejectsInvalidInputAndMatchesWholeNumbers(t *testing.T) {
	many := make([]string, 0, sstiProbeMaxParams+1)
	for i := 0; i <= sstiProbeMaxParams; i++ {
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
		{"too many url params when omitted", "https://example.test/?a=1&b=2&c=3&d=4&e=5", "", 5},
		{"no query parameters", "https://example.test/", "", 5},
		{"invalid name", "https://example.test/?q=1", "q,bad name", 5},
		{"flag-like name", "https://example.test/?q=1", "-q", 5},
		{"empty name", "https://example.test/?q=1", ",", 5},
		{"invalid query", "https://example.test/?bad=%zz", "", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := runSstiProbe(context.Background(), Scope{}, tc.url, tc.params, tc.timeout); !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应拒绝非法输入，得到 %v", err)
			}
		})
	}
	names, err := sstiProbeSelectNames(url.Values{"b": {"1"}, "a": {"2"}}, "")
	if err != nil || len(names) != 2 || names[0] != "a" || names[1] != "b" {
		t.Fatalf("省略 params 应从 URL 排序推导: %v %v", names, err)
	}
	names, err = sstiProbeSelectNames(nil, "q,q,lang")
	if err != nil || len(names) != 2 || names[0] != "q" || names[1] != "lang" {
		t.Fatalf("重复参数名应去重: %v %v", names, err)
	}
	if !sstiProbeContainsNumber([]byte(`<p>Rendered: 8369910</p>`), "8369910") {
		t.Fatal("应匹配 HTML 文本中的完整乘积")
	}
	if sstiProbeContainsNumber([]byte(`<p>timestamp=183699101234</p>`), "8369910") {
		t.Fatal("较长数字串中的子串不应被当作完整乘积")
	}
	if sstiProbeContainsNumber([]byte(`<p>83699101</p>`), "8369910") {
		t.Fatal("带相邻数字的较长整数不应被当作完整乘积")
	}
}

func TestSstiProbeSchemaAndToolSystemIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if product, ok := sstiFixtureProduct(r.URL.Query().Get("q")); ok {
			_, _ = w.Write([]byte("<p>Rendered:" + product + "</p>"))
			return
		}
		_, _ = w.Write([]byte("<p>ordinary</p>TOP-SECRET-SSTI-BODY"))
	}))
	defer srv.Close()
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("ssti_probe")
	if !ok {
		t.Fatal("ssti_probe 未注册")
	}
	if _, err := ValidateArgs(def, map[string]any{"url": "https://example.com/render", "params": "q"}); err != nil {
		t.Fatalf("合法 SSTI 探测参数应通过 Schema: %v", err)
	}
	for _, args := range []map[string]any{
		{"url": "https://example.com/render", "timeout_sec": paramProbeMaxTimeout + 1},
		{"url": "https://example.com/render", "params": "q,bad name"},
	} {
		if _, err := ValidateArgs(def, args); !errors.Is(err, ErrParamInvalid) {
			t.Fatalf("非法参数应被 Schema 拒绝 %v: %v", args, err)
		}
	}
	res, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "ssti-probe-task", State: TaskRunning}, ToolSuggestion{
		Source: "test", Tool: "ssti_probe",
		Args:         map[string]any{"url": srv.URL + "/render?q=hello&token=do-not-echo-this", "params": "q", "timeout_sec": 5},
		EvidenceRefs: []string{"ssti-probe-fixture"},
	})
	if err != nil || res.Error != "" || res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("registered ssti_probe execution failed: %v %+v", err, res)
	}
	for _, expected := range []string{`"name":"q","signal":true,"triggering_families":["brace_expression","dollar_expression","scriptlet_expression"]`, `"next_actions":[{"skill_id":"ssti"`, `"suggested_tools":["http_replay","manual_only"]`} {
		if !strings.Contains(res.RawOutput, expected) {
			t.Fatalf("真实适配器输出缺少 %s: %s", expected, res.RawOutput)
		}
	}
	for _, secret := range []string{"do-not-echo-this", "token=", "TOP-SECRET-SSTI-BODY", "Rendered:", "{{", "${", "<%="} {
		if strings.Contains(res.RawOutput, secret) || strings.Contains(res.Target, secret) {
			t.Fatalf("工具结果不应包含原始查询、表达式、乘积或正文，发现 %q", secret)
		}
	}
}
