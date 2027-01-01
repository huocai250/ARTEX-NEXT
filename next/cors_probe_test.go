package next

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCorsProbeClassifiesCredentialedReflectionWithoutLeaking(t *testing.T) {
	var requests atomic.Int32
	var sawUnsafeHeaders atomic.Bool
	var sawControlledOrigin atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			sawUnsafeHeaders.Store(true)
		}
		origin := r.Header.Get("Origin")
		if strings.HasPrefix(origin, "https://artex-") && strings.HasSuffix(origin, ".invalid") {
			sawControlledOrigin.Store(true)
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Vary", "Accept-Encoding, Origin")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("TOP-SECRET-CORS-BODY"))
	}))
	defer srv.Close()

	res, err := runCorsProbe(context.Background(), Scope{}, srv.URL+"/account?token=do-not-echo-this", 5)
	if err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 2 || !sawControlledOrigin.Load() || sawUnsafeHeaders.Load() {
		t.Fatalf("应仅发送基线与受控 Origin 两次匿名 GET: requests=%d origin=%v unsafe=%v", requests.Load(), sawControlledOrigin.Load(), sawUnsafeHeaders.Load())
	}
	if res.Target != srv.URL+"/account" || res.RequestCount != 2 || res.BaselineStatus != 200 || res.ProbeStatus != 200 {
		t.Fatalf("目标或请求元数据不符: %+v", res)
	}
	if !res.AllowOriginPresent || res.AllowOriginMultiple || res.AllowOriginWildcard || !res.AllowOriginReflectsControlledOrigin || !res.CredentialsAllowed || !res.VaryIncludesOrigin || res.VaryStar {
		t.Fatalf("反射和凭据标志不符: %+v", res)
	}
	if res.Classification != "reflected_origin_with_credentials" || len(res.NextActions) != 1 {
		t.Fatalf("应分类为带凭据来源反射并产生复核建议: %+v", res)
	}
	next := res.NextActions[0]
	if next.SkillID != "cors_misconfig" || next.Priority != "medium" || len(next.SuggestedTools) != 2 || next.SuggestedTools[0] != "http_replay" || next.SuggestedTools[1] != "manual_only" {
		t.Fatalf("CORS 复核建议不符: %+v", next)
	}
	if !strings.Contains(next.Boundary, "不等于敏感数据可被跨域读取") || strings.Contains(next.Reason, "https://") || strings.Contains(next.Boundary, "https://") {
		t.Fatalf("建议必须保留匿名信号边界且不回显受控 Origin: %+v", next)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"TOP-SECRET-CORS-BODY", "do-not-echo-this", "token=", "artex-", "https://"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("结果不应泄露正文、原始查询、Origin 或响应头原值，发现 %q: %s", secret, raw)
		}
	}
}

func TestCorsProbeClassifiesOnlyActionablePolicySignals(t *testing.T) {
	cases := []struct {
		name           string
		mode           string
		classification string
		present        bool
		multiple       bool
		wildcard       bool
		reflected      bool
		credentials    bool
		varyOrigin     bool
		varyStar       bool
		wantSkill      string
		wantPriority   string
	}{
		{name: "no allow origin", mode: "none", classification: "no_allow_origin"},
		{name: "public wildcard", mode: "wildcard", classification: "wildcard", present: true, wildcard: true},
		{name: "wildcard with credentials is browser invalid", mode: "wildcard_credentials", classification: "wildcard_with_credentials_invalid", present: true, wildcard: true, credentials: true, varyStar: true},
		{name: "reflected without credentials is limited", mode: "reflected", classification: "reflected_origin_no_credentials", present: true, reflected: true, varyOrigin: true, wantSkill: "cors_misconfig", wantPriority: "low"},
		{name: "fixed allowlist is not reflection", mode: "fixed", classification: "fixed_origin", present: true},
		{name: "multiple allow origin values are ambiguous", mode: "multiple", classification: "ambiguous_allow_origin", present: true, multiple: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				origin := r.Header.Get("Origin")
				if origin != "" {
					switch tc.mode {
					case "wildcard", "wildcard_credentials":
						w.Header().Set("Access-Control-Allow-Origin", " * ")
						if tc.mode == "wildcard_credentials" {
							w.Header().Set("Access-Control-Allow-Credentials", "TRUE")
							w.Header().Set("Vary", "Accept-Encoding, *")
						}
					case "reflected":
						w.Header().Set("Access-Control-Allow-Origin", origin)
						w.Header().Add("Vary", "Accept-Encoding")
						w.Header().Add("Vary", "origin")
					case "fixed":
						w.Header().Set("Access-Control-Allow-Origin", "https://console.internal.invalid")
					case "multiple":
						w.Header().Add("Access-Control-Allow-Origin", origin)
						w.Header().Add("Access-Control-Allow-Origin", "*")
					}
				}
				_, _ = w.Write([]byte("ok"))
			}))
			defer srv.Close()
			res, err := runCorsProbe(context.Background(), Scope{}, srv.URL+"/resource", 5)
			if err != nil {
				t.Fatal(err)
			}
			if res.Classification != tc.classification || res.AllowOriginPresent != tc.present || res.AllowOriginMultiple != tc.multiple || res.AllowOriginWildcard != tc.wildcard || res.AllowOriginReflectsControlledOrigin != tc.reflected || res.CredentialsAllowed != tc.credentials || res.VaryIncludesOrigin != tc.varyOrigin || res.VaryStar != tc.varyStar {
				t.Fatalf("分类或标志不符: %+v", res)
			}
			if tc.wantSkill == "" {
				if len(res.NextActions) != 0 {
					t.Fatalf("非可操作组合不应给出漏洞复核建议: %+v", res.NextActions)
				}
				return
			}
			if len(res.NextActions) != 1 || res.NextActions[0].SkillID != tc.wantSkill || res.NextActions[0].Priority != tc.wantPriority {
				t.Fatalf("可操作组合应产生对应建议: %+v", res.NextActions)
			}
		})
	}
}

func TestCorsProbeRejectsInvalidInputAndDoesNotFollowRedirects(t *testing.T) {
	for _, tc := range []struct {
		name    string
		url     string
		timeout int
	}{
		{"ftp scheme", "ftp://example.test/", 5},
		{"userinfo", "http://user:pass@example.test/", 5},
		{"missing host", "https:///path", 5},
		{"too long", "https://example.test/" + strings.Repeat("a", 2100), 5},
		{"timeout zero", "https://example.test/", 0},
		{"timeout high", "https://example.test/", paramProbeMaxTimeout + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := runCorsProbe(context.Background(), Scope{}, tc.url, tc.timeout); !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应拒绝非法输入，得到 %v", err)
			}
		})
	}

	var requests atomic.Int32
	var reachedOther atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == "/other" {
			reachedOther.Store(true)
			_, _ = w.Write([]byte("other"))
			return
		}
		w.Header().Set("Location", "/other")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	res, err := runCorsProbe(context.Background(), Scope{}, srv.URL+"/start", 5)
	if err != nil {
		t.Fatal(err)
	}
	if reachedOther.Load() || requests.Load() != 2 || res.BaselineStatus != http.StatusFound || res.ProbeStatus != http.StatusFound || res.Classification != "no_allow_origin" {
		t.Fatalf("不应跟随重定向: requests=%d other=%v res=%+v", requests.Load(), reachedOther.Load(), res)
	}
}

func TestCorsProbeSchemaAndToolSystemIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		_, _ = w.Write([]byte("TOP-SECRET-CORS-BODY"))
	}))
	defer srv.Close()
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("cors_probe")
	if !ok {
		t.Fatal("cors_probe 未注册")
	}
	if _, err := ValidateArgs(def, map[string]any{"url": "https://example.com/account"}); err != nil {
		t.Fatalf("合法 CORS 探测参数应通过 Schema: %v", err)
	}
	if _, err := ValidateArgs(def, map[string]any{"url": "https://example.com/account", "timeout_sec": paramProbeMaxTimeout + 1}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("超限 timeout_sec 应被 Schema 拒绝: %v", err)
	}
	res, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "cors-probe-task", State: TaskRunning}, ToolSuggestion{
		Source: "test", Tool: "cors_probe",
		Args:         map[string]any{"url": srv.URL + "/account?token=do-not-echo-this", "timeout_sec": 5},
		EvidenceRefs: []string{"cors-probe-fixture"},
	})
	if err != nil || res.Error != "" || res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("registered cors_probe execution failed: %v %+v", err, res)
	}
	for _, expected := range []string{`"classification":"reflected_origin_with_credentials"`, `"next_actions":[{"skill_id":"cors_misconfig"`, `"suggested_tools":["http_replay","manual_only"]`, `"credentials_allowed":true`} {
		if !strings.Contains(res.RawOutput, expected) {
			t.Fatalf("真实适配器输出缺少 %s: %s", expected, res.RawOutput)
		}
	}
	for _, secret := range []string{"do-not-echo-this", "token=", "artex-", "TOP-SECRET-CORS-BODY"} {
		if strings.Contains(res.RawOutput, secret) || strings.Contains(res.Target, secret) {
			t.Fatalf("工具结果不应包含原始查询、受控 Origin、响应头或正文，发现 %q", secret)
		}
	}
}
