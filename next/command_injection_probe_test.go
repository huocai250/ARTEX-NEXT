package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

var commandProbeFixtureArithmetic = regexp.MustCompile(`(\d+)\*(\d+)`)

func commandProbeFixtureProduct(raw string) (string, bool) {
	match := commandProbeFixtureArithmetic.FindStringSubmatch(raw)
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

func TestCommandInjectionProbeDetectsIndependentArithmeticEchoWithoutLeaking(t *testing.T) {
	var requests atomic.Int32
	var unsafe atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			unsafe.Store(true)
		}
		if product, ok := commandProbeFixtureProduct(r.URL.Query().Get("host")); ok {
			_, _ = io.WriteString(w, "<pre>result:"+product+"</pre>")
			return
		}
		_, _ = io.WriteString(w, "<p>hello</p>SECRET-COMMAND-BODY")
	}))
	defer srv.Close()

	res, err := runCommandInjectionProbe(context.Background(), Scope{}, srv.URL+"/ping?host=hello&token=do-not-echo-this&other=en", "host,other", 5)
	if err != nil {
		t.Fatal(err)
	}
	if unsafe.Load() {
		t.Fatal("探针只能发送不带 Cookie、Authorization 的匿名 GET")
	}
	if requests.Load() != 17 || res.RequestCount != 17 || res.BaselineStatus != 200 || res.BaselineTruncated || res.PerRequestTimeoutSeconds != 5 {
		t.Fatalf("应发送基线、host 四族各两次及未求值的 other 四族各两次: requests=%d res=%+v", requests.Load(), res)
	}
	if res.Target != srv.URL+"/ping" || len(res.Observations) != 2 {
		t.Fatalf("目标或观测数量不符: %+v", res)
	}
	host := res.Observations[0]
	other := res.Observations[1]
	if host.Name != "host" || !host.Signal || strings.Join(host.TriggeringFamilies, ",") != strings.Join(commandProbeFamilyOrder, ",") {
		t.Fatalf("四类独立算术 echo 回显均应记录: %+v", host)
	}
	if other.Name != "other" || other.Signal || len(other.TriggeringFamilies) != 0 {
		t.Fatalf("未被服务端求值的参数不应路由: %+v", other)
	}
	if len(res.NextActions) != 1 {
		t.Fatalf("应产生一条命令注入复核建议: %+v", res.NextActions)
	}
	next := res.NextActions[0]
	if next.SkillID != "command_injection" || next.Priority != "high" || len(next.SuggestedTools) != 2 || next.SuggestedTools[0] != "http_replay" || next.SuggestedTools[1] != "manual_only" {
		t.Fatalf("命令注入复核建议不符: %+v", next)
	}
	if !strings.Contains(next.Reason, "参数 host ") || strings.Contains(next.Reason, "other") || !strings.Contains(next.Boundary, "不等于已确认命令注入或 RCE") {
		t.Fatalf("建议应只点名信号参数并保留边界: %+v", next)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET-COMMAND-BODY", "do-not-echo-this", "token=", "echo $", "`echo"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("结果不应泄露正文、原始查询或探测表达式，发现 %q: %s", secret, raw)
		}
	}
	if commandProbeFixtureArithmetic.Match(raw) {
		t.Fatalf("结果不应回显原始算术表达式: %s", raw)
	}
}

func TestCommandInjectionProbeRequiresTwoControlledOutputsAndValidResponses(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       string
		wantSignal bool
	}{
		{name: "both independent products echoed", mode: "eval", wantSignal: true},
		{name: "raw expression reflected literally", mode: "literal"},
		{name: "only first expression evaluated", mode: "once"},
		{name: "product only in server error", mode: "error500"},
		{name: "baseline itself fails", mode: "baseline500"},
		{name: "product only after body limit", mode: "truncated"},
		{name: "product embedded in longer digits", mode: "digits_adjacent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			var expressions atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				value := r.URL.Query().Get("host")
				if value == "hello" {
					if tc.mode == "baseline500" {
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = io.WriteString(w, "ordinary baseline failure")
						return
					}
					_, _ = io.WriteString(w, "<p>ordinary baseline</p>")
					return
				}
				product, ok := commandProbeFixtureProduct(value)
				if !ok {
					_, _ = io.WriteString(w, "<p>ordinary response</p>")
					return
				}
				n := expressions.Add(1)
				switch tc.mode {
				case "literal":
					_, _ = io.WriteString(w, "<pre>"+value+"</pre>")
				case "once":
					if n%2 == 0 {
						_, _ = io.WriteString(w, "<pre>"+value+"</pre>")
						return
					}
					_, _ = io.WriteString(w, "<pre>"+product+"</pre>")
				case "error500":
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, product)
				case "truncated":
					_, _ = io.WriteString(w, strings.Repeat("x", int(paramProbeBodyLimit))+"result:"+product)
				case "digits_adjacent":
					_, _ = io.WriteString(w, "<pre>9"+product+"9</pre>")
				default:
					_, _ = io.WriteString(w, "<pre>"+product+"</pre>")
				}
			}))
			defer srv.Close()

			res, err := runCommandInjectionProbe(context.Background(), Scope{}, srv.URL+"/ping?host=hello&token=keep-private", "host", 5)
			if err != nil {
				t.Fatal(err)
			}
			if res.RequestCount != 9 || requests.Load() != 9 || len(res.Observations) != 1 {
				t.Fatalf("应完成基线及四族各两次探测: requests=%d res=%+v", requests.Load(), res)
			}
			obs := res.Observations[0]
			if obs.Signal != tc.wantSignal {
				t.Fatalf("信号不符，want %v: %+v", tc.wantSignal, obs)
			}
			if tc.wantSignal {
				if strings.Join(obs.TriggeringFamilies, ",") != strings.Join(commandProbeFamilyOrder, ",") || len(res.NextActions) != 1 || res.NextActions[0].SkillID != "command_injection" {
					t.Fatalf("仅完整双对照应产生复核路由: %+v", res)
				}
			} else if len(obs.TriggeringFamilies) != 0 || len(res.NextActions) != 0 {
				t.Fatalf("弱信号不应产生表达式族或漏洞路由: %+v", res)
			}
			raw, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"keep-private", "token=", "ordinary baseline", "echo $", "`echo"} {
				if strings.Contains(string(raw), secret) {
					t.Fatalf("结果不应泄露查询、正文或表达式，发现 %q: %s", secret, raw)
				}
			}
			if commandProbeFixtureArithmetic.Match(raw) {
				t.Fatalf("结果不应回显原始算术表达式: %s", raw)
			}
		})
	}
}

func TestCommandInjectionProbeRejectsInvalidInputAndBuildsHarmlessPayloads(t *testing.T) {
	many := make([]string, 0, commandProbeMaxParams+1)
	for i := 0; i <= commandProbeMaxParams; i++ {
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
			if _, err := runCommandInjectionProbe(context.Background(), Scope{}, tc.url, tc.params, tc.timeout); !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应拒绝非法输入，得到 %v", err)
			}
		})
	}
	names, err := commandProbeSelectNames(url.Values{"b": {"1"}, "a": {"2"}}, "")
	if err != nil || len(names) != 2 || names[0] != "a" || names[1] != "b" {
		t.Fatalf("省略 params 应从 URL 查询排序推导: %v %v", names, err)
	}
	names, err = commandProbeSelectNames(nil, "q,q,lang")
	if err != nil || len(names) != 2 || names[0] != "q" || names[1] != "lang" {
		t.Fatalf("重复参数名应去重: %v %v", names, err)
	}
	for _, family := range commandProbeFamilyOrder {
		payload, product, err := commandProbeExpression(family)
		if err != nil {
			t.Fatal(err)
		}
		expected, ok := commandProbeFixtureProduct(payload)
		if !ok || expected != product {
			t.Fatalf("族 %s 的载荷与乘积不符: %q %q %v", family, payload, product, ok)
		}
		lower := strings.ToLower(payload)
		for _, forbidden := range []string{"curl", "wget", "nc ", "sleep", "cat ", "rm ", "chmod", "whoami", " id", "powershell", "cmd.exe", "http://", "https://"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("探测表达式不应包含读取、写入、网络、延时或权限命令 %q: %q", forbidden, payload)
			}
		}
	}
	payload1, product1, err := commandProbeExpression("semicolon_echo")
	if err != nil {
		t.Fatal(err)
	}
	payload2, product2, err := commandProbeExpression("semicolon_echo")
	if err != nil {
		t.Fatal(err)
	}
	if payload1 == payload2 || product1 == product2 {
		t.Fatalf("每次探测应使用新的随机操作数: %q %q", payload1, payload2)
	}
}

func TestCommandInjectionProbeSchemaAndToolSystemIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if product, ok := commandProbeFixtureProduct(r.URL.Query().Get("host")); ok {
			_, _ = io.WriteString(w, "<pre>"+product+"</pre>")
			return
		}
		_, _ = io.WriteString(w, "<p>ordinary</p>SECRET-COMMAND-BODY")
	}))
	defer srv.Close()
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("command_injection_probe")
	if !ok {
		t.Fatal("command_injection_probe 未注册")
	}
	if _, err := ValidateArgs(def, map[string]any{"url": "https://example.com/ping?host=127.0.0.1", "params": "host"}); err != nil {
		t.Fatalf("合法命令注入探测参数应通过 Schema: %v", err)
	}
	for _, args := range []map[string]any{
		{"url": "https://example.com/ping?host=127.0.0.1", "timeout_sec": paramProbeMaxTimeout + 1},
		{"url": "https://example.com/ping?host=127.0.0.1", "params": "host,bad name"},
	} {
		if _, err := ValidateArgs(def, args); !errors.Is(err, ErrParamInvalid) {
			t.Fatalf("非法参数应被 Schema 拒绝 %v: %v", args, err)
		}
	}
	res, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "command-probe-task", State: TaskRunning}, ToolSuggestion{
		Source: "test", Tool: "command_injection_probe",
		Args:         map[string]any{"url": srv.URL + "/ping?host=hello&token=do-not-echo-this", "params": "host", "timeout_sec": 5},
		EvidenceRefs: []string{"command-probe-fixture"},
	})
	if err != nil || res.Error != "" || res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("registered command_injection_probe execution failed: %v %+v", err, res)
	}
	for _, expected := range []string{`{"name":"host","signal":true,"triggering_families":["semicolon_echo","pipe_echo","dollar_substitution","backtick_substitution"]}`, `"next_actions":[{"skill_id":"command_injection"`, `"suggested_tools":["http_replay","manual_only"]`} {
		if !strings.Contains(res.RawOutput, expected) {
			t.Fatalf("真实适配器输出缺少 %s: %s", expected, res.RawOutput)
		}
	}
	for _, secret := range []string{"do-not-echo-this", "token=", "SECRET-COMMAND-BODY", "echo $", "`echo"} {
		if strings.Contains(res.RawOutput, secret) || strings.Contains(res.Target, secret) {
			t.Fatalf("工具结果不应包含原始查询、表达式或正文，发现 %q", secret)
		}
	}
	if commandProbeFixtureArithmetic.MatchString(res.RawOutput) {
		t.Fatalf("工具结果不应包含原始算术表达式: %s", res.RawOutput)
	}
}
