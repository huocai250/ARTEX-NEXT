package next

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

type webShellFixtureRequest struct {
	path string
	form url.Values
}

func TestWebShellSessionActionsOverHTTP(t *testing.T) {
	const token = "art_Session_Transport-Key_0123456789"
	bigOutput := bytes.Repeat([]byte("A"), webShellSessionTextPreviewBytes+10)
	var mu sync.Mutex
	var seen []webShellFixtureRequest
	var protocolErrs []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("X-Artex-Key") != token {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			mu.Lock()
			protocolErrs = append(protocolErrs, "content type: "+r.Header.Get("Content-Type"))
			mu.Unlock()
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "form", http.StatusBadRequest)
			return
		}
		form := r.PostForm
		mu.Lock()
		seen = append(seen, webShellFixtureRequest{path: r.URL.Path, form: form})
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch form.Get("action") {
		case "ping":
			fmt.Fprint(w, `{"ok":true,"os":"Linux-fixture","runtime":"PHP fixture","user":"artex-test","cwd":"/srv/app"}`)
		case "exec":
			var exit any = 0
			var output []byte
			fn := "proc_open"
			switch form.Get("cmd") {
			case "whoami":
				output = []byte("artex-user\n")
			case "exit-7":
				exit = 7
				fn = "shell_exec"
				output = []byte("fail detail\n")
			case "binary":
				output = []byte{0xff, 0x00, 0xfe}
			case "large":
				exit = 0
				output = bigOutput
			default:
				fmt.Fprint(w, `{"ok":false,"error":"unexpected_fixture_command"}`)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "function": fn, "exit_code": exit, "output_base64": base64.StdEncoding.EncodeToString(output),
			})
		case "list":
			fmt.Fprint(w, `{"ok":true,"path":"/tmp/sample","entries":[{"name":"a.txt","type":"file","size":6,"writable":true,"ignored":"drop"},{"name":"sub","type":"dir","size":4096,"writable":true}]}`)
		case "read":
			var data []byte
			switch form.Get("path") {
			case "/tmp/sample/a.txt":
				data = []byte("hello\n")
			case "/tmp/sample/b.bin":
				data = []byte{0, 1, 2, 255}
			default:
				fmt.Fprint(w, `{"ok":false,"error":"not_a_file"}`)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "data_base64": base64.StdEncoding.EncodeToString(data), "bytes": len(data),
			})
		case "write":
			data, _ := base64.StdEncoding.DecodeString(form.Get("data"))
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "bytes_written": len(data)})
		default:
			fmt.Fprint(w, `{"ok":false,"error":"unknown_action"}`)
		}
	}))
	defer srv.Close()

	sys := NewToolSystem(nil)
	audit := &memAudit{}
	sys.AuditStore = audit
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, ok := sys.def("webshell_session")
	if !ok {
		t.Fatal("未注册 webshell_session")
	}
	if def.Category != "post" || def.Risk != RiskCritical || def.ExecMode != "adapter" || def.OutputFormat != "json" {
		t.Fatalf("工具元数据不符合预期: %#v", def)
	}
	if healthy, why := sys.Health("webshell_session"); !healthy {
		t.Fatalf("内置会话适配器应 healthy: %s", why)
	}
	if got, err := ValidateArgs(def, map[string]any{"target": srv.URL, "access_token": "short", "action": "ping"}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("注册参数校验应拒绝短令牌: %v %v", got, err)
	}
	if _, err := ValidateArgs(def, map[string]any{"target": srv.URL, "access_token": token, "action": "shell"}); !errors.Is(err, ErrParamInvalid) {
		t.Fatal("注册参数校验应拒绝未知动作")
	}

	task := &Task{ID: "webshell-session-test", State: TaskRunning, Scope: Scope{CIDRs: []string{"127.0.0.0/8"}}}
	run := func(args map[string]any) (map[string]any, ToolResult, error) {
		args["target"] = srv.URL + "/art_fixture.jsp"
		args["access_token"] = token
		res, err := sys.execute(context.Background(), task, "test", def, args, nil)
		if err != nil {
			return nil, res, err
		}
		parsed, ok := res.ParsedOutput.(map[string]any)
		if !ok {
			t.Fatalf("ParsedOutput 类型错误: %T", res.ParsedOutput)
		}
		return parsed, res, nil
	}

	ping, _, err := run(map[string]any{"action": "ping"})
	if err != nil {
		t.Fatal(err)
	}
	if ping["os"] != "Linux-fixture" || ping["runtime"] != "PHP fixture" || ping["user"] != "artex-test" || ping["cwd"] != "/srv/app" || ping["authenticated"] != true {
		t.Fatalf("ping 字段错误: %#v", ping)
	}

	execOut, _, err := run(map[string]any{"action": "exec", "cmd": "whoami"})
	if err != nil {
		t.Fatal(err)
	}
	if execOut["output_text"] != "artex-user\n" || execOut["output_bytes"] != len("artex-user\n") || execOut["exit_code"] != int64(0) || execOut["function"] != "proc_open" {
		t.Fatalf("exec 字段错误: %#v", execOut)
	}
	if _, has := execOut["output_text_truncated"]; has {
		t.Fatal("小输出不应标记截断")
	}

	nonZero, _, err := run(map[string]any{"action": "exec", "cmd": "exit-7"})
	if err != nil {
		t.Fatal(err)
	}
	if nonZero["exit_code"] != int64(7) || nonZero["output_text"] != "fail detail\n" || nonZero["function"] != "shell_exec" {
		t.Fatalf("非零退出应如实返回: %#v", nonZero)
	}

	binaryOut, _, err := run(map[string]any{"action": "exec", "cmd": "binary"})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := binaryOut["output_text"]; has {
		t.Fatal("二进制输出不应伪装成 UTF-8 文本")
	}
	decoded, err := base64.StdEncoding.DecodeString(binaryOut["output_base64"].(string))
	if err != nil || !bytes.Equal(decoded, []byte{0xff, 0x00, 0xfe}) {
		t.Fatalf("二进制 Base64 未完整保留: %v %x", err, decoded)
	}

	largeOut, _, err := run(map[string]any{"action": "exec", "cmd": "large"})
	if err != nil {
		t.Fatal(err)
	}
	preview, _ := largeOut["output_text"].(string)
	if largeOut["output_text_truncated"] != true || len(preview) != webShellSessionTextPreviewBytes || largeOut["output_bytes"] != len(bigOutput) {
		t.Fatalf("大输出应只截断文本预览并保留完整字节计数: text=%d total=%v bytes=%v", len(preview), largeOut["output_text_truncated"], largeOut["output_bytes"])
	}

	listing, _, err := run(map[string]any{"action": "list", "path": "/tmp/sample"})
	if err != nil {
		t.Fatal(err)
	}
	entries, _ := listing["entries"].([]any)
	if listing["path"] != "/tmp/sample" || listing["entry_count"] != 2 || len(entries) != 2 {
		t.Fatalf("list 字段错误: %#v", listing)
	}
	first, _ := entries[0].(map[string]any)
	if first["name"] != "a.txt" || first["type"] != "file" || first["size"] != int64(6) || first["writable"] != true {
		t.Fatalf("list 条目错误: %#v", first)
	}
	if _, leaked := first["ignored"]; leaked {
		t.Fatal("list 应只透传白名单字段")
	}

	readText, _, err := run(map[string]any{"action": "read", "path": "/tmp/sample/a.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if readText["text"] != "hello\n" || readText["bytes"] != len("hello\n") || readText["data_base64"] != base64.StdEncoding.EncodeToString([]byte("hello\n")) {
		t.Fatalf("read 文本文件错误: %#v", readText)
	}
	if readText["sha256"] != "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03" {
		t.Fatalf("read 摘要错误: %#v", readText["sha256"])
	}
	readBin, _, err := run(map[string]any{"action": "read", "path": "/tmp/sample/b.bin"})
	if err != nil {
		t.Fatal(err)
	}
	if _, has := readBin["text"]; has {
		t.Fatal("二进制文件不应返回文本预览")
	}
	decoded, _ = base64.StdEncoding.DecodeString(readBin["data_base64"].(string))
	if !bytes.Equal(decoded, []byte{0, 1, 2, 255}) {
		t.Fatalf("二进制文件字节损坏: %x", decoded)
	}

	writeData := base64.StdEncoding.EncodeToString([]byte{0, 1, 2, 255})
	written, res, err := run(map[string]any{"action": "write", "path": "/tmp/sample/new.bin", "data": writeData})
	if err != nil {
		t.Fatal(err)
	}
	if written["bytes_written"] != int64(4) || res.ExecutionStatus != "ok" || res.ExitCode != 0 || res.OutputBytes <= 0 {
		t.Fatalf("write 返回异常: %#v res=%#v", written, res)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(res.RawOutput), &raw); err != nil {
		t.Fatalf("RawOutput 应为合法 JSON: %v", err)
	}
	if raw["bytes_written"] != float64(4) || res.RawOutput == "" {
		t.Fatalf("RawOutput 与写入结果不一致: %s", res.RawOutput)
	}
	if len(res.Findings) != 1 {
		t.Fatalf("成功操作应带一条会话发现: findings=%v", res.Findings)
	}
	finding, _ := res.Findings[0].(map[string]any)
	if finding["type"] != "webshell_session" || finding["action"] != "write" || finding["http_status"] != 200 {
		t.Fatalf("会话发现字段异常: %#v", finding)
	}

	mu.Lock()
	requests := append([]webShellFixtureRequest(nil), seen...)
	proto := append([]string(nil), protocolErrs...)
	mu.Unlock()
	if len(proto) != 0 {
		t.Fatalf("HTTP 夹具发现协议错误: %v", proto)
	}
	wantActions := []string{"ping", "exec", "exec", "exec", "exec", "list", "read", "read", "write"}
	if len(requests) != len(wantActions) {
		t.Fatalf("请求次数 %d，期望 %d（错误输入不应发请求）", len(requests), len(wantActions))
	}
	for i, request := range requests {
		if request.form.Get("action") != wantActions[i] {
			t.Fatalf("第 %d 个请求动作 %q，期望 %q", i, request.form.Get("action"), wantActions[i])
		}
	}
	if requests[4].form.Get("cmd") != "large" || requests[5].form.Get("path") != "/tmp/sample" ||
		requests[6].form.Get("path") != "/tmp/sample/a.txt" || requests[8].form.Get("path") != "/tmp/sample/new.bin" ||
		requests[8].form.Get("data") != writeData {
		t.Fatal("POST 表单参数未正确到达端点")
	}
	for _, rec := range audit.recs {
		if strings.Contains(rec.RawOutput+rec.Reason, token) {
			t.Fatal("审计记录泄露明文访问令牌")
		}
		for _, key := range rec.ArgKeys {
			if strings.Contains(key, token) {
				t.Fatal("审计参数键泄露访问令牌")
			}
		}
	}
}

func TestWebShellSessionUsesVaultCredentialWithoutExposingToken(t *testing.T) {
	const challenge = "artifact-session-challenge-2026"
	generated, _, err := webshellGenerateReal(context.Background(), map[string]any{"language": "jsp"})
	if err != nil {
		t.Fatal(err)
	}
	artifactID := generated.(map[string]any)["artifact_id"].(string)
	artifact, ok := webShellArtifactVault.get(artifactID)
	if !ok {
		t.Fatal("自动生成产物未登记")
	}
	defer webShellArtifactVault.remove(artifactID)
	secret := artifact.Token

	var mu sync.Mutex
	hits := []string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("X-Artex-Key") != secret {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "form", http.StatusBadRequest)
			return
		}
		action := r.PostForm.Get("action")
		mu.Lock()
		hits = append(hits, action)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		switch action {
		case "ping":
			sum := sha256.Sum256([]byte(secret))
			mac := hmac.New(sha256.New, []byte(hex.EncodeToString(sum[:])))
			_, _ = mac.Write([]byte(r.PostForm.Get("challenge")))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "runtime": "JSP fixture", "os": "Linux-fixture",
				"proof_algorithm": "HMAC-SHA256", "proof": hex.EncodeToString(mac.Sum(nil)),
			})
		case "exec":
			if r.PostForm.Get("cmd") != "id" {
				fmt.Fprint(w, `{"ok":false,"error":"unexpected_fixture_command"}`)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "function": "proc_open", "exit_code": 0,
				"output_base64": base64.StdEncoding.EncodeToString([]byte("uid=1000(artex)\n")),
			})
		default:
			fmt.Fprint(w, `{"ok":false,"error":"unknown_action"}`)
		}
	}))
	defer srv.Close()

	sys := NewToolSystem(nil)
	audit := &memAudit{}
	sys.AuditStore = audit
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	generateDef, ok := sys.def("webshell_generate")
	if !ok {
		t.Fatal("未注册 webshell_generate")
	}
	if _, err := ValidateArgs(generateDef, map[string]any{"language": "php"}); err != nil {
		t.Fatalf("生成工具应允许省略 access_token: %v", err)
	}
	def, ok := sys.def("webshell_session")
	if !ok {
		t.Fatal("未注册 webshell_session")
	}
	task := &Task{ID: "webshell-artifact-session-test", State: TaskRunning, Scope: Scope{CIDRs: []string{"127.0.0.0/8"}}}
	endpoint := srv.URL + "/art_fixture.jsp"
	run := func(args map[string]any) (map[string]any, ToolResult, error) {
		args["artifact_id"] = artifactID
		args["target"] = endpoint
		res, err := sys.execute(context.Background(), task, "test", def, args, nil)
		if err != nil {
			return nil, res, err
		}
		parsed, ok := res.ParsedOutput.(map[string]any)
		if !ok {
			t.Fatalf("ParsedOutput 类型错误: %T", res.ParsedOutput)
		}
		return parsed, res, nil
	}

	ping, pingRes, err := run(map[string]any{"action": "ping", "challenge": challenge})
	if err != nil {
		t.Fatal(err)
	}
	if pingRes.ExecutionStatus != "ok" || ping["credential_source"] != "artifact_id" || ping["artifact_id"] != artifactID ||
		ping["control_verified"] != true || ping["authenticated"] != true || ping["runtime"] != "JSP fixture" {
		t.Fatalf("产物凭证的控制回执异常: parsed=%#v result=%#v", ping, pingRes)
	}
	execOut, execRes, err := run(map[string]any{"action": "exec", "cmd": "id"})
	if err != nil {
		t.Fatal(err)
	}
	if execRes.ExecutionStatus != "ok" || execOut["credential_source"] != "artifact_id" || execOut["output_text"] != "uid=1000(artex)\n" {
		t.Fatalf("同一 artifact_id 应可继续后利用: parsed=%#v result=%#v", execOut, execRes)
	}
	for _, res := range []ToolResult{pingRes, execRes} {
		if strings.Contains(res.RawOutput, secret) {
			t.Fatal("使用产物凭证的结果泄露了原始访问令牌")
		}
	}
	for _, rec := range audit.recs {
		if strings.Contains(rec.RawOutput+rec.Reason, secret) {
			t.Fatal("产物凭证的审计记录泄露了原始访问令牌")
		}
		for _, key := range rec.ArgKeys {
			if key == "access_token" || strings.Contains(key, secret) {
				t.Fatal("产物凭证调用不应把原始令牌放入模型参数")
			}
		}
	}

	base := map[string]any{"target": endpoint, "action": "ping"}
	cases := []struct {
		name string
		edit func(map[string]any)
	}{
		{"artifact_id 格式无效", func(m map[string]any) { m["artifact_id"] = "not-an-id" }},
		{"artifact_id 未登记", func(m map[string]any) { m["artifact_id"] = strings.Repeat("a", 32) }},
		{"artifact_id 与明文令牌不匹配", func(m map[string]any) {
			m["artifact_id"], m["access_token"] = artifactID, "art_Wrong-Key_0123456789abcdef"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{}
			for k, v := range base {
				args[k] = v
			}
			tc.edit(args)
			got, _, err := webshellSessionReal(context.Background(), args)
			if !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应在发请求前拒绝: got=%v err=%v", got, err)
			}
			if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), "art_Wrong-Key_0123456789abcdef") {
				t.Fatal("产物凭证错误泄露访问令牌")
			}
		})
	}
	mu.Lock()
	gotHits := append([]string(nil), hits...)
	mu.Unlock()
	if len(gotHits) != 2 || gotHits[0] != "ping" || gotHits[1] != "exec" {
		t.Fatalf("只有两次合法产物凭证请求应到达端点，实际 %v", gotHits)
	}
}

func TestWebShellSessionRejectsInvalidAndUnsafeInput(t *testing.T) {
	const token = "art_Validation_Key_0123456789"
	base := map[string]any{"target": "http://127.0.0.1:1/shell.jsp", "access_token": token, "action": "ping"}
	cases := []struct {
		name string
		edit func(map[string]any)
	}{
		{"exec 缺命令", func(m map[string]any) { m["action"] = "exec" }},
		{"exec 空白命令", func(m map[string]any) { m["action"], m["cmd"] = "exec", " \t" }},
		{"list 缺路径", func(m map[string]any) { m["action"] = "list" }},
		{"read 缺路径", func(m map[string]any) { m["action"] = "read" }},
		{"write 缺数据", func(m map[string]any) { m["action"], m["path"] = "write", "/tmp/a" }},
		{"write 非 Base64", func(m map[string]any) { m["action"], m["path"], m["data"] = "write", "/tmp/a", "not-base64!!" }},
		{"write 超传输上限", func(m map[string]any) {
			m["action"], m["path"] = "write", "/tmp/a"
			m["data"] = base64.StdEncoding.EncodeToString(make([]byte, webShellMaxTransferBytes+1))
		}},
		{"非 HTTP 协议", func(m map[string]any) { m["target"] = "file:///etc/passwd" }},
		{"URL 用户信息", func(m map[string]any) { m["target"] = "http://user:" + token + "@127.0.0.1/shell" }},
		{"URL 查询串", func(m map[string]any) { m["target"] = "http://127.0.0.1/shell?key=" + token }},
		{"URL 片段", func(m map[string]any) { m["target"] = "http://127.0.0.1/shell#frag" }},
		{"超时越界", func(m map[string]any) { m["timeout_sec"] = 0 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{}
			for k, v := range base {
				args[k] = v
			}
			tc.edit(args)
			got, _, err := webshellSessionReal(context.Background(), args)
			if !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应在发请求前拒绝: got=%v err=%v", got, err)
			}
			if strings.Contains(err.Error(), token) {
				t.Fatal("校验错误泄露访问令牌")
			}
		})
	}
}

func TestWebShellSessionRemoteFailuresAndNoRedirect(t *testing.T) {
	const token = "art_Remote_Error-Key_0123456789"
	var mu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, "/sink", http.StatusTemporaryRedirect)
		case "/invalid":
			w.WriteHeader(http.StatusOK)
			fmt.Fprint(w, "<html>not json</html>")
		default:
			if r.Header.Get("X-Artex-Key") != token {
				http.Error(w, "Not Found", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/deny":
				w.WriteHeader(http.StatusNotImplemented)
				fmt.Fprint(w, `{"ok":false,"error":"no_enabled_command_function"}`)
			case "/leak":
				w.WriteHeader(http.StatusInternalServerError)
				_ = json.NewEncoder(w).Encode(map[string]any{"ok": false, "error": "runtime echoed " + token + "\n"})
			case "/missing-exit":
				fmt.Fprint(w, `{"ok":true,"output_base64":""}`)
			case "/missing-runtime":
				fmt.Fprint(w, `{"ok":true,"os":"fixture"}`)
			case "/bad-base64":
				fmt.Fprint(w, `{"ok":true,"exit_code":0,"output_base64":"!!!"}`)
			case "/read-mismatch":
				fmt.Fprint(w, `{"ok":true,"data_base64":"YWJj","bytes":9}`)
			case "/write-short":
				fmt.Fprint(w, `{"ok":true,"bytes_written":0}`)
			case "/not-ok":
				fmt.Fprint(w, `{"ok":false,"error":"read_failed"}`)
			default:
				fmt.Fprint(w, `{"ok":true,"runtime":"fixture"}`)
			}
		}
	}))
	defer srv.Close()

	sys := NewToolSystem(nil)
	audit := &memAudit{}
	sys.AuditStore = audit
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	def, _ := sys.def("webshell_session")
	cases := []struct {
		name, path string
		args       map[string]any
		want       string
	}{
		{"不跟随重定向", "/redirect", map[string]any{"action": "ping"}, "HTTP 307"},
		{"200 非 JSON", "/invalid", map[string]any{"action": "ping"}, "不是合法 JSON"},
		{"远端禁用函数", "/deny", map[string]any{"action": "exec", "cmd": "id"}, "no_enabled_command_function"},
		{"远端错误不含令牌", "/leak", map[string]any{"action": "ping"}, "HTTP 500"},
		{"exec 缺退出码", "/missing-exit", map[string]any{"action": "exec", "cmd": "id"}, "缺少 exit_code"},
		{"ping 缺运行时", "/missing-runtime", map[string]any{"action": "ping"}, "缺少 runtime"},
		{"exec 非法 Base64", "/bad-base64", map[string]any{"action": "exec", "cmd": "id"}, "Base64 无效"},
		{"read 长度不一致", "/read-mismatch", map[string]any{"action": "read", "path": "/a"}, "bytes 与解码长度不一致"},
		{"write 短写不报成功", "/write-short", map[string]any{"action": "write", "path": "/a", "data": "YWJj"}, "不一致"},
		{"ok false", "/not-ok", map[string]any{"action": "read", "path": "/a"}, "read_failed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := map[string]any{"target": srv.URL + tc.path, "access_token": token}
			for k, v := range tc.args {
				args[k] = v
			}
			res, err := sys.execute(context.Background(), nil, "test", def, args, nil)
			if err == nil {
				t.Fatalf("应返回真实错误而不是成功: %#v", res)
			}
			if res.ExecutionStatus != "error" || res.ExitCode != -1 {
				t.Fatalf("失败状态错误: %#v", res)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("错误 %q 应包含 %q", err.Error(), tc.want)
			}
			if strings.Contains(err.Error()+res.RawOutput, token) {
				t.Fatalf("失败路径泄露令牌: err=%q raw=%q", err.Error(), res.RawOutput)
			}
			if strings.HasPrefix(tc.path, "/leak") && !strings.Contains(err.Error(), "***") {
				t.Fatalf("远端错误回显令牌应被抹掉: %q", err.Error())
			}
		})
	}
	mu.Lock()
	sinkHits := hits["/sink"]
	mu.Unlock()
	if sinkHits != 0 {
		t.Fatalf("认证 POST 不应被转发到重定向目标，/sink 命中 %d 次", sinkHits)
	}
	if len(audit.recs) != len(cases) {
		t.Fatalf("失败调用也应留下审计，实际 %d 期望 %d", len(audit.recs), len(cases))
	}
	for _, rec := range audit.recs {
		if strings.Contains(rec.RawOutput+rec.Reason, token) {
			t.Fatal("失败调用的审计记录泄露访问令牌")
		}
	}
}

func TestWebShellTextPreviewHonorsUTF8Boundary(t *testing.T) {
	// 多字节字符跨预览边界时，不输出半个 UTF-8 码点。
	raw := bytes.Repeat([]byte("a"), webShellSessionTextPreviewBytes-1)
	raw = append(raw, []byte("中")...)
	text, truncated, ok := webShellTextPreview(raw)
	if !ok || !truncated || len(text) != webShellSessionTextPreviewBytes-1 {
		t.Fatalf("UTF-8 边界回退错误: ok=%v truncated=%v len=%d", ok, truncated, len(text))
	}
	if text2, _, ok := webShellTextPreview([]byte{0xff, 0xfe}); ok || text2 != "" {
		t.Fatal("非法 UTF-8 不应生成文本预览")
	}
}
