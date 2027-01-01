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

func crlfTestValueHasControl(value string) bool {
	decoded, _ := url.QueryUnescape(value)
	for _, candidate := range []string{value, decoded} {
		if strings.Contains(candidate, "\r\n"+crlfProbeMarkerHeader+": 1") ||
			strings.Contains(candidate, "\n"+crlfProbeMarkerHeader+": 1") {
			return true
		}
	}
	return false
}

func crlfTestHasControlSequence(r *http.Request) bool {
	for _, values := range r.URL.Query() {
		for _, value := range values {
			if crlfTestValueHasControl(value) {
				return true
			}
		}
	}
	return false
}

func crlfTestVulnerableHandler(requests *atomic.Int32) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		// 模拟只有 next 参数被薄弱应用写入响应的场景，state 等无关参数不能触发同一模拟缺陷。
		nextHasControl := false
		for _, value := range r.URL.Query()["next"] {
			nextHasControl = nextHasControl || crlfTestValueHasControl(value)
		}
		if nextHasControl {
			hijacker, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "hijacking unavailable", http.StatusInternalServerError)
				return
			}
			conn, rw, err := hijacker.Hijack()
			if err != nil {
				return
			}
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n%s: 1\r\n\r\nok", crlfProbeMarkerHeader)
			_ = rw.Flush()
			_ = conn.Close()
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprintf(w, "normal response for %s", r.URL.Query().Get("next"))
	}
}

func TestCrlfProbeDetectsOnlyNewMarkerHeaderAndRoutesForIndependentReview(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(crlfTestVulnerableHandler(&requests))
	defer srv.Close()

	res, err := runCrlfProbe(context.Background(), Scope{}, srv.URL+"/login?next=https%3A%2F%2Fexample.test%2Fhome&state=secret-state", 5)
	if err != nil {
		t.Fatal(err)
	}
	// 两个合法参数各三次变体，再加一次带内基线。
	if requests.Load() != 7 || res.RequestCount != 7 || res.ParametersChecked != 2 || res.MaxParameters != 4 || res.BaselineStatus != 200 {
		t.Fatalf("请求计数或参数范围不符: requests=%d res=%+v", requests.Load(), res)
	}
	if len(res.Findings) != 3 {
		t.Fatalf("next 参数的三个换行变体均被受控目标模拟为注入响应头，state 不应命中: %+v", res.Findings)
	}
	for i, want := range []string{"encoded-crlf", "encoded-lf", "double-encoded-crlf"} {
		hit := res.Findings[i]
		if hit.Parameter != "next" || hit.Technique != want || hit.Status != 200 || hit.Evidence != crlfProbeEvidence {
			t.Fatalf("第 %d 个命中不符: %+v", i, hit)
		}
	}
	if len(res.NextActions) != 1 || res.NextActions[0].SkillID != "http_response_splitting" || res.NextActions[0].Priority != "medium" ||
		strings.Join(res.NextActions[0].SuggestedTools, ",") != "http_replay,manual_only" {
		t.Fatalf("新响应头仅应路由到独立复核: %+v", res.NextActions)
	}
	if !strings.Contains(res.NextActions[0].Reason, "参数 next 的") || strings.Contains(res.NextActions[0].Reason, "next, next") {
		t.Fatalf("同一参数的多个技术族命中不应在复核建议中重复列举参数: %s", res.NextActions[0].Reason)
	}
	rawBytes, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	raw := string(rawBytes)
	for _, forbidden := range []string{"secret-state", "secret-state2", "https://example.test", "login?", "%0d", "%0D", "%0a", "%0A", "Aratex-Crlf-Marker: 1\r", "response for"} {
		if strings.Contains(raw, forbidden) {
			t.Fatalf("结果不应回显原始查询、载荷或响应正文/头原文 %q: %s", forbidden, raw)
		}
	}
	if strings.Contains(res.NextActions[0].Boundary, "确认") || !strings.Contains(res.NextActions[0].Boundary, "不证明") {
		t.Fatalf("后续建议不得把信号表述为已确认漏洞: %+v", res.NextActions[0])
	}
	if fed := buildCrlfProbeFollowUps(&crlfProbeResult{Findings: []crlfProbeHit{{Parameter: "next", Evidence: "body reflection"}}}); len(fed) != 0 {
		t.Fatalf("只有证据不符的命中不能触发路由: %+v", fed)
	}
	if got := buildCrlfProbeFollowUps(nil); len(got) != 0 {
		t.Fatalf("nil 结果不应产生建议: %+v", got)
	}
}

func TestCrlfProbeIgnoresBodyReflectionAndFailsClosedWhenBaselineAlreadyHasMarker(t *testing.T) {
	for _, tc := range []struct {
		name         string
		alwaysMarker bool
	}{
		{"body and status reflection only", false},
		{"baseline already contains marker", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				if tc.alwaysMarker {
					w.Header().Set(crlfProbeMarkerHeader, "1")
				}
				// 正文中出现控制序列、响应头名甚至完整“头行”都不能作为命中。
				w.WriteHeader(http.StatusCreated)
				_, _ = fmt.Fprintf(w, "reflected value: %s\r\n%s: 1", r.URL.Query().Get("next"), crlfProbeMarkerHeader)
			}))
			defer srv.Close()
			res, err := runCrlfProbe(context.Background(), Scope{}, srv.URL+"/?next=home", 5)
			if err != nil {
				t.Fatal(err)
			}
			if len(res.Findings) != 0 || len(res.NextActions) != 0 {
				t.Fatalf("正文反射、状态码变化或基线已有头不能产生信号: %+v", res)
			}
			if tc.alwaysMarker {
				if requests.Load() != 1 || res.RequestCount != 1 || res.ParametersChecked != 0 || !strings.Contains(strings.Join(res.Notes, " "), "基线响应已包含") {
					t.Fatalf("基线已有同名头时应停止发送变体: requests=%d res=%+v", requests.Load(), res)
				}
			} else if requests.Load() != 4 || res.RequestCount != 4 || res.ParametersChecked != 1 {
				t.Fatalf("无信号时应恰好发送基线加三次变体: requests=%d res=%+v", requests.Load(), res)
			}
		})
	}
}

func TestCrlfProbeContinuesAfterMalformedResponseWithoutClaimingHit(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if !crlfTestHasControlSequence(r) {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("baseline"))
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		// 非法的响应头行会使客户端解析失败；这可能是链路行为，不能据此宣称注入成功。
		_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nMalformed-Header-Without-Colon\r\nConnection: close\r\n\r\n")
		_ = rw.Flush()
		_ = conn.Close()
	}))
	defer srv.Close()
	res, err := runCrlfProbe(context.Background(), Scope{}, srv.URL+"/?next=home", 5)
	if err != nil {
		t.Fatalf("单个变体无可解析响应不应使整次探测错误: %v", err)
	}
	if requests.Load() != 4 || res.RequestCount != 4 || len(res.Findings) != 0 || len(res.NextActions) != 0 {
		t.Fatalf("传输解析失败不能算命中，且应继续其余变体: requests=%d res=%+v", requests.Load(), res)
	}
	if got := strings.Count(strings.Join(res.Notes, " "), "未获得可解析响应"); got != 3 {
		t.Fatalf("应对三次不可解析响应留下安全说明，得到 %d: %v", got, res.Notes)
	}
}

func TestCrlfProbeInputBoundsAndRegisteredToolExecution(t *testing.T) {
	for _, tc := range []struct {
		name    string
		target  string
		timeout int
	}{
		{"timeout low", "https://example.test/?next=home", 0},
		{"timeout high", "https://example.test/?next=home", paramProbeMaxTimeout + 1},
		{"ftp", "ftp://example.test/?next=home", 5},
		{"userinfo", "http://user:pass@example.test/?next=home", 5},
		{"too long", "https://example.test/?next=" + strings.Repeat("a", 2100), 5},
		{"no query", "https://example.test/login", 5},
		{"malformed query", "https://example.test/?next=%zz", 5},
		{"too many parameters", "https://example.test/?a=1&b=2&c=3&d=4&e=5", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := runCrlfProbe(context.Background(), Scope{}, tc.target, tc.timeout); !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应拒绝越界或不可探测输入，得到 %v", err)
			}
		})
	}

	var requests atomic.Int32
	srv := httptest.NewServer(crlfTestVulnerableHandler(&requests))
	defer srv.Close()
	// 非法参数名被忽略，四个合法参数全部受检。
	target := srv.URL + "/?p0=a&p1=b&p2=c&p3=d&bad%20name=x"
	res, err := runCrlfProbe(context.Background(), Scope{}, target, 5)
	if err != nil {
		t.Fatal(err)
	}
	if res.ParametersChecked != 4 || res.RequestCount != 13 || len(res.Findings) != 0 {
		t.Fatalf("最多检查四个合法参数，每个三个变体: %+v", res)
	}

	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("crlf_probe")
	if !ok {
		t.Fatal("crlf_probe 未注册")
	}
	if _, err := ValidateArgs(def, map[string]any{"url": srv.URL + "/?next=home", "timeout_sec": 5}); err != nil {
		t.Fatalf("合法参数应通过 Schema: %v", err)
	}
	for _, args := range []map[string]any{
		{"url": srv.URL + "/?next=home", "timeout_sec": 0},
		{"url": srv.URL + "/?next=home", "timeout_sec": paramProbeMaxTimeout + 1},
	} {
		if _, err := ValidateArgs(def, args); !errors.Is(err, ErrParamInvalid) {
			t.Fatalf("非法参数应被 Schema 拒绝 %v: %v", args, err)
		}
	}
	exec, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "crlf-task", State: TaskRunning}, ToolSuggestion{
		Source: "test", Tool: "crlf_probe",
		Args:         map[string]any{"url": srv.URL + "/?next=home&state=secret-state", "timeout_sec": 5},
		EvidenceRefs: []string{"crlf-fixture"},
	})
	if err != nil || exec.Error != "" || exec.ExecutionStatus != "ok" || exec.ExitCode != 0 {
		t.Fatalf("registered crlf_probe execution failed: %v %+v", err, exec)
	}
	for _, expected := range []string{`"parameter":"next"`, `"technique":"encoded-crlf"`, `"technique":"encoded-lf"`, `"technique":"double-encoded-crlf"`, `"skill_id":"http_response_splitting"`, `"evidence":"` + crlfProbeEvidence + `"`} {
		if !strings.Contains(exec.RawOutput, expected) {
			t.Fatalf("真实适配器输出缺少 %s: %s", expected, exec.RawOutput)
		}
	}
	for _, forbidden := range []string{"secret-state", "next=home"} {
		if strings.Contains(exec.RawOutput, forbidden) || strings.Contains(exec.Target, forbidden) {
			t.Fatalf("工具输出或目标摘要不应回显原始查询 %q: %s", forbidden, exec.RawOutput)
		}
	}
}
