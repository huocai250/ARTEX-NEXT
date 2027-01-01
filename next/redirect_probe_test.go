package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

func TestRedirectProbeDetectsControlledLocationWithoutLeaking(t *testing.T) {
	var requests atomic.Int32
	var unsafe atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			unsafe.Store(true)
		}
		if value := r.URL.Query().Get("next"); value != "" {
			w.Header().Set("Location", value)
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte("TOP-SECRET-REDIRECT-BODY"))
			return
		}
		_, _ = w.Write([]byte("TOP-SECRET-REDIRECT-BODY"))
	}))
	defer srv.Close()

	res, err := runRedirectProbe(context.Background(), Scope{}, srv.URL+"/jump?token=do-not-echo-this", "next,return", 5)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 3 || unsafe.Load() {
		t.Fatalf("应仅发送基线和两个匿名候选请求: requests=%d unsafe=%v", requests.Load(), unsafe.Load())
	}
	if res.Target != srv.URL+"/jump" || res.BaselineStatus != 200 || res.RequestCount != 3 || res.PerRequestTimeoutSeconds != 5 {
		t.Fatalf("目标或请求元数据不符: %+v", res)
	}
	if len(res.Observations) != 2 || res.Observations[0].Name != "next" || !res.Observations[0].ControlledExternalTarget || res.Observations[0].Classification != "controlled_external_redirect" || res.Observations[1].ControlledExternalTarget {
		t.Fatalf("候选观测不符: %+v", res.Observations)
	}
	if len(res.MatchedParams) != 1 || res.MatchedParams[0] != "next" || len(res.NextActions) != 1 {
		t.Fatalf("应仅路由受控外部跳转参数: %+v", res)
	}
	next := res.NextActions[0]
	if next.SkillID != "open_redirect" || next.Priority != "medium" || len(next.SuggestedTools) != 2 || next.SuggestedTools[0] != "http_replay" || next.SuggestedTools[1] != "manual_only" {
		t.Fatalf("开放重定向复核建议不符: %+v", next)
	}
	if !strings.Contains(next.Boundary, "不等于可利用的开放重定向") || strings.Contains(next.Reason, "artex-") || strings.Contains(next.Boundary, "artex-") {
		t.Fatalf("建议必须保留信号边界且不回显受控目标: %+v", next)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"TOP-SECRET-REDIRECT-BODY", "do-not-echo-this", "token=", "artex-", "https://", "/redirect-probe"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("结果不应泄露正文、原始查询或受控目标，发现 %q: %s", secret, raw)
		}
	}
}

func TestRedirectProbeClassifiesOnlyControlledExternalLocation(t *testing.T) {
	cases := []struct {
		name           string
		mode           string
		classification string
		signal         bool
	}{
		{name: "not a redirect status", mode: "ok", classification: "not_redirect"},
		{name: "redirect without location", mode: "missing", classification: "redirect_without_location"},
		{name: "same origin relative location", mode: "relative", classification: "other_location"},
		{name: "fixed other external destination", mode: "fixed", classification: "other_location"},
		{name: "multiple location values are ambiguous", mode: "multiple", classification: "ambiguous_location"},
		{name: "lookalike suffix host is not controlled", mode: "lookalike", classification: "other_location"},
		{name: "controlled host embedded in query is not a redirect", mode: "embedded", classification: "other_location"},
		{name: "absolute controlled location", mode: "absolute", classification: "controlled_external_redirect", signal: true},
		{name: "protocol relative controlled location", mode: "network_path", classification: "controlled_external_redirect", signal: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				canary := r.URL.Query().Get("next")
				if canary == "" {
					_, _ = w.Write([]byte("baseline"))
					return
				}
				status := http.StatusFound
				location := ""
				switch tc.mode {
				case "ok":
					status = http.StatusOK
					location = canary
				case "missing":
				case "relative":
					location = "/dashboard"
				case "fixed":
					location = "https://login.example.invalid/sso"
				case "multiple":
					w.Header().Add("Location", canary)
					w.Header().Add("Location", "/other")
				case "lookalike":
					location = strings.Replace(canary, ".invalid/", ".invalid.attacker.example/", 1)
				case "embedded":
					location = "/login?next=" + url.QueryEscape(canary)
				case "absolute":
					location = canary
				case "network_path":
					location = strings.TrimPrefix(canary, "https:")
				}
				if location != "" && tc.mode != "multiple" {
					w.Header().Set("Location", location)
				}
				w.WriteHeader(status)
			}))
			defer srv.Close()

			res, err := runRedirectProbe(context.Background(), Scope{}, srv.URL+"/entry", "next", 5)
			if err != nil {
				t.Fatal(err)
			}
			if res.RequestCount != 2 || len(res.Observations) != 1 {
				t.Fatalf("应仅发送基线和一个候选请求: %+v", res)
			}
			obs := res.Observations[0]
			if obs.Classification != tc.classification || obs.ControlledExternalTarget != tc.signal {
				t.Fatalf("分类不符，want %s/%v: %+v", tc.classification, tc.signal, obs)
			}
			if tc.signal {
				if len(res.MatchedParams) != 1 || res.MatchedParams[0] != "next" || len(res.NextActions) != 1 || res.NextActions[0].SkillID != "open_redirect" {
					t.Fatalf("仅受控外部目标参数应产生复核路由: %+v", res)
				}
			} else if len(res.MatchedParams) != 0 || len(res.NextActions) != 0 {
				t.Fatalf("非受控外部目标不应产生复核路由: %+v", res)
			}
			raw, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"artex-", "/redirect-probe", ".attacker.example"} {
				if tc.mode == "lookalike" && secret == ".attacker.example" {
					continue
				}
				if strings.Contains(string(raw), secret) {
					t.Fatalf("结果不应包含受控 Location 或载荷，发现 %q: %s", secret, raw)
				}
			}
		})
	}
}

func TestRedirectProbeRejectsInvalidInputAndDoesNotFollowReachableRedirect(t *testing.T) {
	many := make([]string, 0, redirectProbeMaxParams+1)
	for i := 0; i <= redirectProbeMaxParams; i++ {
		many = append(many, fmt.Sprintf("p%d", i))
	}
	for _, tc := range []struct {
		name    string
		url     string
		params  string
		timeout int
	}{
		{"ftp scheme", "ftp://example.test/", "", 5},
		{"userinfo", "http://user:pass@example.test/", "", 5},
		{"missing host", "https:///path", "", 5},
		{"too long", "https://example.test/" + strings.Repeat("a", 2100), "", 5},
		{"timeout zero", "https://example.test/", "", 0},
		{"timeout high", "https://example.test/", "", paramProbeMaxTimeout + 1},
		{"too many params", "https://example.test/", strings.Join(many, ","), 5},
		{"invalid name", "https://example.test/", "next,bad name", 5},
		{"flag-like name", "https://example.test/", "-next", 5},
		{"empty name", "https://example.test/", ",", 5},
		{"invalid query", "https://example.test/?bad=%zz", "", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := runRedirectProbe(context.Background(), Scope{}, tc.url, tc.params, tc.timeout); !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应拒绝非法输入，得到 %v", err)
			}
		})
	}

	defaults, err := redirectProbeSelectNames("")
	if err != nil || len(defaults) != len(redirectProbeDefaultParams) || defaults[0] != "next" {
		t.Fatalf("默认候选参数不符: %v %v", defaults, err)
	}
	deduped, err := redirectProbeSelectNames("next,next,return")
	if err != nil || len(deduped) != 2 || deduped[0] != "next" || deduped[1] != "return" {
		t.Fatalf("重复候选应去重: %v %v", deduped, err)
	}

	var requests, followed atomic.Int32
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/followed" {
			followed.Add(1)
			_, _ = w.Write([]byte("followed"))
			return
		}
		if r.URL.Query().Get("next") != "" {
			w.Header().Set("Location", srv.URL+"/followed")
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = w.Write([]byte("baseline"))
	}))
	defer srv.Close()
	res, err := runRedirectProbe(context.Background(), Scope{}, srv.URL+"/start?keep=1", "next", 5)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 || followed.Load() != 0 || res.Observations[0].Classification != "other_location" || len(res.MatchedParams) != 0 {
		t.Fatalf("探针不应跟随重定向或把普通站内目标当成受控信号: requests=%d followed=%d res=%+v", requests.Load(), followed.Load(), res)
	}
}

func TestRedirectProbeSchemaAndToolSystemIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if value := r.URL.Query().Get("next"); value != "" {
			w.Header().Set("Location", value)
			w.WriteHeader(http.StatusSeeOther)
			_, _ = w.Write([]byte("TOP-SECRET-REDIRECT-BODY"))
			return
		}
		_, _ = w.Write([]byte("TOP-SECRET-REDIRECT-BODY"))
	}))
	defer srv.Close()
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("redirect_probe")
	if !ok {
		t.Fatal("redirect_probe 未注册")
	}
	if _, err := ValidateArgs(def, map[string]any{"url": "https://example.com/jump"}); err != nil {
		t.Fatalf("默认候选参数应通过 Schema: %v", err)
	}
	for _, args := range []map[string]any{
		{"url": "https://example.com/jump", "timeout_sec": paramProbeMaxTimeout + 1},
		{"url": "https://example.com/jump", "params": "next,bad name"},
	} {
		if _, err := ValidateArgs(def, args); !errors.Is(err, ErrParamInvalid) {
			t.Fatalf("非法参数应被 Schema 拒绝 %v: %v", args, err)
		}
	}
	res, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "redirect-probe-task", State: TaskRunning}, ToolSuggestion{
		Source: "test", Tool: "redirect_probe",
		Args:         map[string]any{"url": srv.URL + "/jump?token=do-not-echo-this", "params": "next", "timeout_sec": 5},
		EvidenceRefs: []string{"redirect-probe-fixture"},
	})
	if err != nil || res.Error != "" || res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("registered redirect_probe execution failed: %v %+v", err, res)
	}
	for _, expected := range []string{`"classification":"controlled_external_redirect"`, `"controlled_external_redirect":true`, `"next_actions":[{"skill_id":"open_redirect"`, `"suggested_tools":["http_replay","manual_only"]`} {
		if !strings.Contains(res.RawOutput, expected) {
			t.Fatalf("真实适配器输出缺少 %s: %s", expected, res.RawOutput)
		}
	}
	for _, secret := range []string{"do-not-echo-this", "token=", "artex-", "TOP-SECRET-REDIRECT-BODY", "/redirect-probe"} {
		if strings.Contains(res.RawOutput, secret) || strings.Contains(res.Target, secret) {
			t.Fatalf("工具结果不应包含原始查询、受控目标、响应头或正文，发现 %q", secret)
		}
	}
}
