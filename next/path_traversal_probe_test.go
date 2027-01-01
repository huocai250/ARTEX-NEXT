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
	"strings"
	"sync/atomic"
	"testing"
)

const (
	traversalFixturePasswd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
	traversalFixtureWinIni = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
)

func traversalFixtureKind(raw string) string {
	lower := strings.ToLower(raw)
	if strings.Contains(lower, "etc/passwd") || strings.Contains(lower, "etc%2fpasswd") {
		return "unix"
	}
	if strings.Contains(lower, `windows\win.ini`) || strings.Contains(strings.ReplaceAll(lower, `\`, "/"), "windows/win.ini") {
		return "windows"
	}
	return ""
}

func TestPathTraversalProbeDetectsProofSignaturesWithoutLeakingContent(t *testing.T) {
	var requests atomic.Int32
	var unsafe atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Method != http.MethodGet || r.Header.Get("Cookie") != "" || r.Header.Get("Authorization") != "" {
			unsafe.Store(true)
		}
		value := r.URL.Query().Get("file")
		switch traversalFixtureKind(value) {
		case "unix":
			_, _ = io.WriteString(w, "<pre>"+traversalFixturePasswd+"</pre>")
		case "windows":
			_, _ = io.WriteString(w, "<pre>"+traversalFixtureWinIni+"</pre>")
		default:
			_, _ = io.WriteString(w, "<p>hello</p>SECRET-TRAVERSAL-BODY")
		}
	}))
	defer srv.Close()

	res, err := runPathTraversalProbe(context.Background(), Scope{}, srv.URL+"/read?file=hello&token=do-not-echo-this&other=en", "file,other", 5)
	if err != nil {
		t.Fatal(err)
	}
	if unsafe.Load() {
		t.Fatal("探针只能发送不带 Cookie、Authorization 的匿名 GET")
	}
	if requests.Load() != 15 || res.RequestCount != 15 || res.BaselineStatus != 200 || res.BaselineTruncated || res.PerRequestTimeoutSeconds != 5 {
		t.Fatalf("应发送基线、file 七个向量及 other 七个向量: requests=%d res=%+v", requests.Load(), res)
	}
	if res.Target != srv.URL+"/read" || len(res.Observations) != 2 {
		t.Fatalf("目标或观测数量不符: %+v", res)
	}
	file := res.Observations[0]
	other := res.Observations[1]
	wantFamilies := "unix_passwd,windows_winini"
	wantVectors := "absolute_unix,dotdot_unix,double_slash_dotdot_unix,nested_dotdot_unix,encoded_dotdot_unix,backslash_windows,absolute_windows"
	if file.Name != "file" || !file.Signal || strings.Join(file.Families, ",") != wantFamilies || strings.Join(file.Vectors, ",") != wantVectors {
		t.Fatalf("两个系统族及其向量命中不符: %+v", file)
	}
	if other.Name != "other" || other.Signal || len(other.Families) != 0 || len(other.Vectors) != 0 {
		t.Fatalf("未被服务端读取的参数不应路由: %+v", other)
	}
	if len(res.NextActions) != 1 {
		t.Fatalf("应产生一条路径遍历复核建议: %+v", res.NextActions)
	}
	next := res.NextActions[0]
	if next.SkillID != "path_traversal" || next.Priority != "high" || len(next.SuggestedTools) != 2 || next.SuggestedTools[0] != "http_replay" || next.SuggestedTools[1] != "manual_only" {
		t.Fatalf("路径遍历复核建议不符: %+v", next)
	}
	if !strings.Contains(next.Reason, "参数 file ") || strings.Contains(next.Reason, "other") || !strings.Contains(next.Boundary, "不等于已确认任意文件读取") {
		t.Fatalf("建议只应点名信号参数并保留边界: %+v", next)
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"SECRET-TRAVERSAL-BODY", "do-not-echo-this", "token=", "/etc/passwd", `windows\win.ini`, "root:x:0:0", "[fonts]", "[extensions]", "daemon:x:1:1"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("结果不应泄露路径载荷、正文或响应头，发现 %q: %s", secret, raw)
		}
	}
}

func TestPathTraversalProbeRequiresBaselineControlAndUntruncatedSuccessfulResponse(t *testing.T) {
	for _, tc := range []struct {
		name       string
		mode       string
		wantSignal bool
	}{
		{name: "both proof structures in successful response", mode: "eval", wantSignal: true},
		{name: "payload reflected literally only", mode: "literal"},
		{name: "proof only in server error", mode: "error500"},
		{name: "baseline already contains proof", mode: "baselineLeak"},
		{name: "baseline itself fails", mode: "baseline500"},
		{name: "proof after response body limit", mode: "truncated"},
		{name: "incomplete proof structures", mode: "partial"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				value := r.URL.Query().Get("file")
				if value == "hello" {
					switch tc.mode {
					case "baselineLeak":
						_, _ = io.WriteString(w, "<pre>"+traversalFixturePasswd+"</pre>")
					case "baseline500":
						w.WriteHeader(http.StatusInternalServerError)
						_, _ = io.WriteString(w, "ordinary baseline failure")
					default:
						_, _ = io.WriteString(w, "<p>ordinary baseline</p>")
					}
					return
				}
				content := ""
				switch traversalFixtureKind(value) {
				case "unix":
					content = traversalFixturePasswd
				case "windows":
					content = traversalFixtureWinIni
				default:
					_, _ = io.WriteString(w, "<p>ordinary response</p>")
					return
				}
				switch tc.mode {
				case "literal":
					_, _ = io.WriteString(w, "<pre>"+value+"</pre>")
				case "error500":
					w.WriteHeader(http.StatusInternalServerError)
					_, _ = io.WriteString(w, content)
				case "truncated":
					_, _ = io.WriteString(w, strings.Repeat("x", int(paramProbeBodyLimit))+"prefix:"+content)
				case "partial":
					_, _ = io.WriteString(w, "root:x without uid, [fonts] without extensions")
				default:
					_, _ = io.WriteString(w, "<pre>"+content+"</pre>")
				}
			}))
			defer srv.Close()

			res, err := runPathTraversalProbe(context.Background(), Scope{}, srv.URL+"/read?file=hello&token=keep-private", "file", 5)
			if err != nil {
				t.Fatal(err)
			}
			if res.RequestCount != 8 || requests.Load() != 8 || len(res.Observations) != 1 {
				t.Fatalf("应完成基线及七个向量探测: requests=%d res=%+v", requests.Load(), res)
			}
			obs := res.Observations[0]
			if obs.Signal != tc.wantSignal {
				t.Fatalf("信号不符，want %v: %+v", tc.wantSignal, obs)
			}
			if tc.wantSignal {
				if len(obs.Families) != 2 || len(obs.Vectors) != len(traversalProbeVectors) || len(res.NextActions) != 1 || res.NextActions[0].SkillID != "path_traversal" {
					t.Fatalf("完整证明结构应产生复核路由: %+v", res)
				}
			} else if len(obs.Families) != 0 || len(obs.Vectors) != 0 || len(res.NextActions) != 0 {
				t.Fatalf("弱信号、失败响应、截断或基线泄漏不应产生路由: %+v", res)
			}
			raw, err := json.Marshal(res)
			if err != nil {
				t.Fatal(err)
			}
			for _, secret := range []string{"keep-private", "token=", "ordinary baseline", "root:x:0:0", "[fonts]", "/etc/passwd", `windows\win.ini`} {
				if strings.Contains(string(raw), secret) {
					t.Fatalf("结果不应包含原始查询、路径或正文，发现 %q: %s", secret, raw)
				}
			}
		})
	}
}

func TestPathTraversalProbeRejectsInvalidInputAndRecognizesStableSignatures(t *testing.T) {
	many := make([]string, 0, traversalProbeMaxParams+1)
	for i := 0; i <= traversalProbeMaxParams; i++ {
		many = append(many, fmt.Sprintf("p%d", i))
	}
	for _, tc := range []struct {
		name    string
		url     string
		params  string
		timeout int
	}{
		{"ftp scheme", "ftp://example.test/?file=hello", "file", 5},
		{"userinfo", "http://user:pass@example.test/?file=hello", "file", 5},
		{"missing host", "https:///path?file=hello", "file", 5},
		{"too long", "https://example.test/" + strings.Repeat("a", 2100), "file", 5},
		{"timeout zero", "https://example.test/?file=hello", "file", 0},
		{"timeout high", "https://example.test/?file=hello", "file", paramProbeMaxTimeout + 1},
		{"too many params", "https://example.test/?file=hello", strings.Join(many, ","), 5},
		{"too many url params when omitted", "https://example.test/?a=1&b=2&c=3", "", 5},
		{"no query parameters", "https://example.test/", "", 5},
		{"invalid name", "https://example.test/?file=hello", "file,bad name", 5},
		{"flag-like name", "https://example.test/?file=hello", "-file", 5},
		{"empty name", "https://example.test/?file=hello", ",", 5},
		{"invalid query", "https://example.test/?bad=%zz", "", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := runPathTraversalProbe(context.Background(), Scope{}, tc.url, tc.params, tc.timeout); !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应拒绝非法输入，得到 %v", err)
			}
		})
	}
	names, err := traversalProbeSelectNames(url.Values{"b": {"1"}, "a": {"2"}}, "")
	if err != nil || len(names) != 2 || names[0] != "a" || names[1] != "b" {
		t.Fatalf("省略 params 应从 URL 查询排序推导: %v %v", names, err)
	}
	names, err = traversalProbeSelectNames(nil, "file,file,path")
	if err != nil || len(names) != 2 || names[0] != "file" || names[1] != "path" {
		t.Fatalf("重复参数名应去重: %v %v", names, err)
	}
	if !traversalPasswdSignal([]byte(traversalFixturePasswd)) || traversalPasswdSignal([]byte("root:x without uid")) {
		t.Fatal("Unix 账号文件签名匹配边界不符")
	}
	if !traversalWinIniSignal([]byte(traversalFixtureWinIni)) || traversalWinIniSignal([]byte("[fonts] only")) {
		t.Fatal("Windows 证明文件签名必须同时包含结构特征")
	}
	seen := map[string]bool{}
	for _, vector := range traversalProbeVectors {
		if vector.ID == "" || vector.Payload == "" || seen[vector.ID] || (vector.Family != "unix_passwd" && vector.Family != "windows_winini") {
			t.Fatalf("无效或重复的遍历向量: %+v", vector)
		}
		seen[vector.ID] = true
	}
}

func TestPathTraversalProbeSchemaAndToolSystemIntegration(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch traversalFixtureKind(r.URL.Query().Get("file")) {
		case "unix":
			_, _ = io.WriteString(w, "<pre>"+traversalFixturePasswd+"</pre>")
		case "windows":
			_, _ = io.WriteString(w, "<pre>"+traversalFixtureWinIni+"</pre>")
		default:
			_, _ = io.WriteString(w, "<p>ordinary</p>SECRET-TRAVERSAL-BODY")
		}
	}))
	defer srv.Close()
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("path_traversal_probe")
	if !ok {
		t.Fatal("path_traversal_probe 未注册")
	}
	if _, err := ValidateArgs(def, map[string]any{"url": "https://example.com/read?file=report", "params": "file"}); err != nil {
		t.Fatalf("合法路径遍历探测参数应通过 Schema: %v", err)
	}
	for _, args := range []map[string]any{
		{"url": "https://example.com/read?file=report", "timeout_sec": paramProbeMaxTimeout + 1},
		{"url": "https://example.com/read?file=report", "params": "file,bad name"},
	} {
		if _, err := ValidateArgs(def, args); !errors.Is(err, ErrParamInvalid) {
			t.Fatalf("非法参数应被 Schema 拒绝 %v: %v", args, err)
		}
	}
	res, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "traversal-probe-task", State: TaskRunning}, ToolSuggestion{
		Source: "test", Tool: "path_traversal_probe",
		Args:         map[string]any{"url": srv.URL + "/read?file=hello&token=do-not-echo-this", "params": "file", "timeout_sec": 5},
		EvidenceRefs: []string{"traversal-probe-fixture"},
	})
	if err != nil || res.Error != "" || res.ExecutionStatus != "ok" || res.ExitCode != 0 {
		t.Fatalf("registered path_traversal_probe execution failed: %v %+v", err, res)
	}
	for _, expected := range []string{
		`{"name":"file","signal":true,"families":["unix_passwd","windows_winini"],"vectors":["absolute_unix","dotdot_unix","double_slash_dotdot_unix","nested_dotdot_unix","encoded_dotdot_unix","backslash_windows","absolute_windows"]}`,
		`"next_actions":[{"skill_id":"path_traversal"`,
		`"suggested_tools":["http_replay","manual_only"]`,
	} {
		if !strings.Contains(res.RawOutput, expected) {
			t.Fatalf("真实适配器输出缺少 %s: %s", expected, res.RawOutput)
		}
	}
	for _, secret := range []string{"do-not-echo-this", "token=", "SECRET-TRAVERSAL-BODY", "/etc/passwd", `windows\win.ini`, "root:x:0:0", "[fonts]"} {
		if strings.Contains(res.RawOutput, secret) || strings.Contains(res.Target, secret) {
			t.Fatalf("工具结果不应包含原始查询、路径或正文，发现 %q", secret)
		}
	}
}
