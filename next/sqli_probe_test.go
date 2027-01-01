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

func newSqliProbeFixture(t *testing.T) (*httptest.Server, *atomic.Bool, *atomic.Int64) {
	t.Helper()
	var leakedHeaders atomic.Bool
	var ticks atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			leakedHeaders.Store(true)
		}
		q := r.URL.Query()
		switch r.URL.Path {
		case "/item":
			id := q.Get("id")
			switch {
			case strings.Contains(id, "'"):
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version")
			case strings.Contains(id, "AND 1=1"):
				fmt.Fprint(w, "item-one")
			case strings.Contains(id, "AND 1=2"):
				fmt.Fprint(w, "missing")
			default:
				fmt.Fprint(w, "item-one")
			}
		case "/search":
			value := q.Get("q")
			switch {
			case strings.Contains(value, "'1'='1"):
				fmt.Fprint(w, "results for sample")
			case strings.Contains(value, "'1'='2"):
				fmt.Fprint(w, "no results")
			case strings.Contains(value, "'"):
				w.WriteHeader(http.StatusInternalServerError)
				fmt.Fprint(w, "sqlite3::error unrecognized token")
			default:
				fmt.Fprint(w, "results for sample")
			}
		case "/reflect":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(q.Get("q")))
		case "/dynamic":
			fmt.Fprintf(w, "tick-%d", ticks.Add(1))
		case "/blocked":
			fmt.Fprint(w, "request blocked by edge policy")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &leakedHeaders, &ticks
}

func TestSqliProbeFindsNumericErrorAndBooleanSignalsWithoutLeaking(t *testing.T) {
	srv, leakedHeaders, _ := newSqliProbeFixture(t)
	res, err := runSqliProbe(context.Background(), Scope{}, srv.URL+"/item?campaign=top-secret-value&id=1", "id", 5)
	if err != nil {
		t.Fatal(err)
	}
	if res.RequestCount != 10 || len(res.Observations) != 1 || res.BooleanRoundsPerCondition != 2 {
		t.Fatalf("应发送 1 次基线 + 每个参数 9 次探测，实际 %+v", res)
	}
	if leakedHeaders.Load() {
		t.Fatal("SQL 注入信号探测不应携带 Cookie 或 Authorization")
	}
	obs := res.Observations[0]
	if obs.Name != "id" || !obs.ErrorSignal || obs.ErrorFamily != "mysql" || !obs.BooleanSignal || obs.BooleanFamily != "numeric" || obs.ReflectionObserved {
		t.Fatalf("数值参数信号不符: %+v", obs)
	}
	if len(res.NextActions) != 1 {
		t.Fatalf("SQL 探针信号应产生一条独立复核建议: %+v", res.NextActions)
	}
	next := res.NextActions[0]
	if next.SkillID != "sql_injection" || next.Priority != "medium" || !strings.Contains(next.Reason, "参数 id ") || !strings.Contains(next.Boundary, "不等于 SQL 注入") {
		t.Fatalf("SQL 探针建议应保持信号边界: %+v", next)
	}
	if len(next.SuggestedTools) != 2 || next.SuggestedTools[0] != "http_replay" || next.SuggestedTools[1] != "manual_only" {
		t.Fatalf("SQL 探针建议应从独立重放开始而不是重复 sqli_probe: %+v", next)
	}
	if len(obs.BooleanChecks) != 2 {
		t.Fatalf("应报告数值和单引号两类布尔对照: %+v", obs.BooleanChecks)
	}
	numeric := obs.BooleanChecks[0]
	if numeric.Family != "numeric" || !numeric.Stable || !numeric.Differs || numeric.Reflected || len(numeric.TrueStatuses) != 2 || len(numeric.FalseStatuses) != 2 {
		t.Fatalf("数值布尔对照不符: %+v", numeric)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	output := string(raw)
	if res.Target != srv.URL+"/item" {
		t.Fatalf("目标应去除查询串: %s", res.Target)
	}
	for _, secret := range []string{"top-secret-value", "campaign=", "id=1", "item-one", "missing", "You have an error", "MySQL server", "AND 1=", "artex"} {
		if strings.Contains(output, secret) {
			t.Fatalf("结果不应回显原始查询值、响应正文、载荷或随机标记，发现 %q: %s", secret, output)
		}
	}
}

func TestSqliProbeFindsQuotedStringSignals(t *testing.T) {
	srv, _, _ := newSqliProbeFixture(t)
	res, err := runSqliProbe(context.Background(), Scope{}, srv.URL+"/search?q=sample", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Observations) != 1 {
		t.Fatalf("应自动推导一个查询参数: %+v", res.Observations)
	}
	obs := res.Observations[0]
	if obs.Name != "q" || !obs.ErrorSignal || obs.ErrorFamily != "sqlite" || !obs.BooleanSignal || obs.BooleanFamily != "quoted_single" || obs.ReflectionObserved {
		t.Fatalf("字符串参数信号不符: %+v", obs)
	}
	if len(res.NextActions) != 1 || res.NextActions[0].SkillID != "sql_injection" || !strings.Contains(res.NextActions[0].Reason, "参数 q ") {
		t.Fatalf("字符串参数信号也应路由到 SQL 注入复核: %+v", res.NextActions)
	}
}

func TestSqliProbeSuppressesReflectionDynamicAndUniformResponses(t *testing.T) {
	srv, _, _ := newSqliProbeFixture(t)
	cases := []struct {
		name           string
		path           string
		param          string
		wantReflection bool
	}{
		{"reflected payload is not a boolean oracle", "/reflect?q=hello", "q", true},
		{"dynamic responses are unstable", "/dynamic?id=1", "id", false},
		{"uniform edge block does not differ", "/blocked?id=1", "id", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := runSqliProbe(context.Background(), Scope{}, srv.URL+tc.path, tc.param, 5)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Observations) != 1 {
				t.Fatalf("应有一个参数观察: %+v", res.Observations)
			}
			obs := res.Observations[0]
			if obs.ErrorSignal || obs.BooleanSignal || obs.ReflectionObserved != tc.wantReflection {
				t.Fatalf("不应把回显、动态响应或统一拦截当作注入信号: %+v", obs)
			}
			if len(res.NextActions) != 0 {
				t.Fatalf("没有注入信号时不应推荐 SQL 注入复核: %+v", res.NextActions)
			}
		})
	}
}

func TestSqliProbeRejectsInvalidInputAndBoundsParameters(t *testing.T) {
	cases := []struct {
		name  string
		url   string
		names string
	}{
		{"non-http scheme", "file:///etc/passwd?id=1", "id"},
		{"userinfo", "http://user:pass@example.com/item?id=1", "id"},
		{"no query or names", "http://example.com/item", ""},
		{"unsafe explicit name", "http://example.com/item?id=1", "id;drop"},
		{"leading dash", "http://example.com/item?id=1", "-id"},
		{"too many explicit names", "http://example.com/item?id=1", "a,b,c,d,e"},
		{"too many derived names", "http://example.com/item?a=1&b=2&c=3&d=4&e=5", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := runSqliProbe(context.Background(), Scope{}, tc.url, tc.names, 5); !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("非法输入应返回 ErrParamInvalid，实际 %v", err)
			}
		})
	}
	if _, err := runSqliProbe(context.Background(), Scope{}, "http://example.com/item?id=1", "id", 0); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("非法超时应被拒绝: %v", err)
	}
	if _, err := runSqliProbe(context.Background(), Scope{}, "http://example.com/item?id=1", "id", sqliProbeMaxTimeout+1); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("超时超过上限应被拒绝: %v", err)
	}
}

func TestSqliProbeSchemaAndToolSystemIntegration(t *testing.T) {
	srv, _, _ := newSqliProbeFixture(t)
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("sqli_probe")
	if !ok {
		t.Fatal("sqli_probe 未注册")
	}
	args := map[string]any{"url": "https://example.com/item?id=1", "params": "id", "timeout_sec": 5}
	if _, err := ValidateArgs(def, args); err != nil {
		t.Fatalf("合法参数应通过 Schema: %v", err)
	}
	args["params"] = "id;drop"
	if _, err := ValidateArgs(def, args); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("非法参数名应被 Schema 拒绝: %v", err)
	}
	args["params"] = "a,b,c,d,e"
	if _, err := ValidateArgs(def, args); err != nil {
		t.Fatalf("Schema 只做形状校验，数量边界由运行期检查: %v", err)
	}
	res, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "sqli-probe-task", State: TaskRunning}, ToolSuggestion{
		Source: "test", Tool: "sqli_probe",
		Args:         map[string]any{"url": srv.URL + "/item?token=do-not-echo-this&id=1", "params": "id", "timeout_sec": 5},
		EvidenceRefs: []string{"sqli-probe-fixture"},
	})
	if err != nil || res.Error != "" || res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("registered sqli_probe execution failed: %v %+v", err, res)
	}
	for _, expected := range []string{`"error_signal":true`, `"error_family":"mysql"`, `"boolean_signal":true`, `"boolean_family":"numeric"`, `"next_actions":[{"skill_id":"sql_injection"`, `"suggested_tools":["http_replay","manual_only"]`} {
		if !strings.Contains(res.RawOutput, expected) {
			t.Fatalf("真实适配器输出缺少 %s: %s", expected, res.RawOutput)
		}
	}
	for _, secret := range []string{"do-not-echo-this", "token=", "artex", "item-one", "missing", "SQL syntax"} {
		if strings.Contains(res.RawOutput, secret) || strings.Contains(res.Target, secret) {
			t.Fatalf("工具结果不应包含原始查询值、随机标记或响应正文，发现 %q", secret)
		}
	}
}
