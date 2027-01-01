package next

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func webShellFixtureProof(token, challenge string) string {
	digest := sha256.Sum256([]byte(token))
	mac := hmac.New(sha256.New, []byte(hex.EncodeToString(digest[:])))
	_, _ = mac.Write([]byte(challenge))
	return hex.EncodeToString(mac.Sum(nil))
}

func TestWebShellDeployUploadAndVerifiedControl(t *testing.T) {
	for _, tc := range []struct {
		name, language, method, field string
		status                        int
	}{
		{"PUT原始字节", "php", "put", "", http.StatusCreated},
		{"POST多部分表单", "aspx", "post", "artifact", http.StatusOK},
		{"JSP表单默认字段", "jsp", "post", "file", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			token := "art_Deploy-" + tc.method + "_0123456789abcdef"
			generated, _, err := webshellGenerateReal(context.Background(), map[string]any{"language": tc.language, "access_token": token})
			if err != nil {
				t.Fatal(err)
			}
			artifact := generated.(map[string]any)
			artifactID, _ := artifact["artifact_id"].(string)
			filename, _ := artifact["filename"].(string)
			source, _ := artifact["output"].(string)
			if len(artifactID) != 32 || filename == "" || source == "" {
				t.Fatalf("生成结果缺少可部署产物: %#v", artifact)
			}
			t.Cleanup(func() { webShellArtifactVault.remove(artifactID) })

			var mu sync.Mutex
			var uploaded []byte
			var gotFilename, challenge, gotMethod, gotContentType string
			uploadCount, verifyCount := 0, 0
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/drop/"+filename {
					mu.Lock()
					uploadCount++
					gotMethod, gotContentType = r.Method, r.Header.Get("Content-Type")
					mu.Unlock()
					if r.Method == http.MethodPut {
						uploaded, _ = io.ReadAll(r.Body)
					} else if r.Method == http.MethodPost {
						_ = r.ParseMultipartForm(32 << 20)
						file, header, fileErr := r.FormFile(tc.field)
						if fileErr != nil {
							http.Error(w, "missing multipart file", http.StatusBadRequest)
							return
						}
						mu.Lock()
						gotFilename = header.Filename
						mu.Unlock()
						uploaded, _ = io.ReadAll(file)
						_ = file.Close()
					} else {
						http.Error(w, "method", http.StatusMethodNotAllowed)
						return
					}
					w.WriteHeader(tc.status)
					_, _ = fmt.Fprintf(w, "stored-%s", strings.ToLower(r.Method))
					return
				}
				if r.URL.Path != "/verify/"+filename || r.Method != http.MethodPost {
					http.NotFound(w, r)
					return
				}
				mu.Lock()
				verifyCount++
				mu.Unlock()
				if r.Header.Get("X-Artex-Key") != token {
					http.Error(w, "denied", http.StatusUnauthorized)
					return
				}
				_ = r.ParseForm()
				mu.Lock()
				challenge = r.PostForm.Get("challenge")
				mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true, "os": "fixture-os", "runtime": "fixture-runtime", "user": "fixture-user",
					"cwd": "/fixture", "proof_algorithm": "HMAC-SHA256", "proof": webShellFixtureProof(token, challenge),
				})
			}))
			defer srv.Close()

			sys := NewToolSystem(nil)
			audit := &memAudit{}
			sys.AuditStore = audit
			if err := sys.RegisterBuiltins(); err != nil {
				t.Fatal(err)
			}
			def, ok := sys.def("webshell_deploy")
			if !ok || def.Risk != RiskCritical || def.ExecMode != "adapter" || def.OutputFormat != "json" {
				t.Fatalf("webshell_deploy 注册元数据异常: %#v", def)
			}
			if healthy, why := sys.Health("webshell_deploy"); !healthy {
				t.Fatalf("内置投放适配器应 healthy: %s", why)
			}
			args := map[string]any{
				"artifact_id": artifactID, "target": srv.URL + "/drop/" + filename,
				"verify_url": srv.URL + "/verify/" + filename, "upload_method": tc.method,
				"timeout_sec": 5,
			}
			if tc.field != "" {
				args["file_field"] = tc.field
			}
			task := &Task{ID: "deploy-test", State: TaskRunning, Scope: Scope{CIDRs: []string{"127.0.0.0/8"}}}
			res, err := sys.execute(context.Background(), task, "test", def, args, nil)
			if err != nil {
				t.Fatalf("投放应成功: %v (%#v)", err, res)
			}
			if res.ExecutionStatus != "ok" || res.ExitCode != 0 {
				t.Fatalf("投放执行状态异常: %#v", res)
			}
			parsed, ok := res.ParsedOutput.(map[string]any)
			if !ok {
				t.Fatalf("ParsedOutput 类型异常: %T", res.ParsedOutput)
			}
			if parsed["control_verified"] != true || parsed["runtime"] != "fixture-runtime" ||
				parsed["upload_status"] != tc.status || parsed["upload_method"] != tc.method ||
				parsed["artifact_id"] != artifactID || parsed["artifact_sha256"] != artifact["artifact_sha256"] ||
				parsed["response_preview"] != "stored-"+tc.method {
				t.Fatalf("投放/控制验证结果异常: %#v", parsed)
			}
			refs, ok := parsed["evidence_refs"].([]any)
			if !ok || len(refs) != 1 || !strings.HasPrefix(fmt.Sprint(refs[0]), "webshell-ping:hmac-sha256:") {
				t.Fatalf("缺少可追溯控制证据: %#v", parsed["evidence_refs"])
			}
			if parsed["endpoint"] != srv.URL+"/verify/"+filename {
				t.Fatalf("endpoint 应为同源验证端点: %v", parsed["endpoint"])
			}

			mu.Lock()
			actualUpload, actualMethod, actualChallenge := append([]byte(nil), uploaded...), gotMethod, challenge
			actualFilename, actualContentType := gotFilename, gotContentType
			mu.Unlock()
			if actualMethod != strings.ToUpper(tc.method) || string(actualUpload) != source || verifyCount != 1 || uploadCount != 1 {
				t.Fatalf("上传/验证请求不符合预期: method=%s uploads=%d verifies=%d bytes=%d/%d", actualMethod, uploadCount, verifyCount, len(actualUpload), len(source))
			}
			if len(actualChallenge) != 32 {
				t.Fatalf("控制挑战应为随机 32 字符 URL-safe 值，实际 %q", actualChallenge)
			}
			if tc.method == "post" {
				if actualFilename != filename || !strings.HasPrefix(actualContentType, "multipart/form-data; boundary=") {
					t.Fatalf("multipart 文件名/类型异常: %q %q", actualFilename, actualContentType)
				}
			} else if actualContentType != "application/octet-stream" {
				t.Fatalf("PUT Content-Type 异常: %q", actualContentType)
			}

			proof := webShellFixtureProof(token, actualChallenge)
			encodedResult, _ := json.Marshal(res)
			if strings.Contains(string(encodedResult), token) || strings.Contains(string(encodedResult), proof) {
				t.Fatal("工具结果不应保留明文令牌或可重放的原始回执")
			}
			if len(audit.recs) != 1 || audit.recs[0].ToolName != "webshell_deploy" ||
				strings.Contains(audit.recs[0].RawOutput, token) || strings.Contains(audit.recs[0].RawOutput, proof) {
				t.Fatalf("审计记录异常或泄露验证材料: %#v", audit.recs)
			}
			for _, key := range audit.recs[0].ArgKeys {
				if key != "artifact_id" && key != "target" && key != "verify_url" && key != "upload_method" && key != "file_field" && key != "timeout_sec" {
					t.Fatalf("审计不应记录未知参数: %q", key)
				}
			}
		})
	}
}

func TestWebShellDeployRejectsInvalidInputBeforeNetwork(t *testing.T) {
	const token = "art_Deploy-Validate_0123456789ab"
	generated, _, err := webshellGenerateReal(context.Background(), map[string]any{"language": "php", "access_token": token})
	if err != nil {
		t.Fatal(err)
	}
	id := generated.(map[string]any)["artifact_id"].(string)
	t.Cleanup(func() { webShellArtifactVault.remove(id) })
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "must not be called", http.StatusInternalServerError)
	}))
	defer srv.Close()
	ctx := WithToolScope(context.Background(), Scope{CIDRs: []string{"127.0.0.0/8"}})
	base := func() map[string]any {
		return map[string]any{"artifact_id": id, "target": srv.URL + "/drop.php", "verify_url": srv.URL + "/verify.php"}
	}
	cases := []struct {
		name string
		edit func(map[string]any)
	}{
		{"非法artifact_id", func(a map[string]any) { a["artifact_id"] = "not-an-id" }},
		{"未知artifact_id", func(a map[string]any) { a["artifact_id"] = strings.Repeat("a", 32) }},
		{"目标带查询串", func(a map[string]any) { a["target"] = srv.URL + "/drop.php?token=no" }},
		{"目标带用户信息", func(a map[string]any) {
			a["target"] = strings.Replace(srv.URL, "http://", "http://u:p@", 1) + "/drop.php"
		}},
		{"非http目标", func(a map[string]any) { a["target"] = "file:///tmp/drop.php" }},
		{"跨源验证地址", func(a map[string]any) { a["verify_url"] = "http://example.invalid/verify.php" }},
		{"跨端口验证地址", func(a map[string]any) {
			a["verify_url"] = strings.Replace(srv.URL, "127.0.0.1", "localhost", 1) + "/verify.php"
		}},
		{"未知上传方法", func(a map[string]any) { a["upload_method"] = "patch" }},
		{"非法字段名", func(a map[string]any) { a["file_field"] = "bad field" }},
		{"超时越界", func(a map[string]any) { a["timeout_sec"] = 0 }},
		{"非法超时类型", func(a map[string]any) { a["timeout_sec"] = "30" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := base()
			tc.edit(args)
			if got, _, err := webShellDeployReal(ctx, args); got != nil || !errors.Is(err, ErrParamInvalid) {
				t.Fatalf("应在联网前返回 ErrParamInvalid，实际 got=%#v err=%v", got, err)
			}
		})
	}
	if hits.Load() != 0 {
		t.Fatalf("非法输入不应产生网络请求，实际 %d 次", hits.Load())
	}
	webShellArtifactVault.remove(id)
	if _, _, err := webShellDeployReal(ctx, base()); !errors.Is(err, ErrParamInvalid) || !strings.Contains(err.Error(), "不存在、已过期") {
		t.Fatalf("已移除产物不应还能部署: %v", err)
	}
	if hits.Load() != 0 {
		t.Fatal("已移除产物不应尝试上传")
	}
}

func TestWebShellDeployRequiresValidControlProof(t *testing.T) {
	for _, mode := range []string{"missing", "wrong", "malformed"} {
		t.Run(mode, func(t *testing.T) {
			token := "art_Deploy-Proof_" + mode + "_0123456789"
			generated, _, err := webshellGenerateReal(context.Background(), map[string]any{"language": "php", "access_token": token})
			if err != nil {
				t.Fatal(err)
			}
			artifact := generated.(map[string]any)
			id, filename := artifact["artifact_id"].(string), artifact["filename"].(string)
			t.Cleanup(func() { webShellArtifactVault.remove(id) })
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if r.URL.Path == "/upload.php" {
					_, _ = io.Copy(io.Discard, r.Body)
					_, _ = io.WriteString(w, `{"uploaded":true}`)
					return
				}
				if r.Header.Get("X-Artex-Key") != token {
					http.Error(w, "denied", http.StatusUnauthorized)
					return
				}
				_ = r.ParseForm()
				proof := ""
				switch mode {
				case "wrong":
					proof = webShellFixtureProof("some-other-key-0123456789abcdef", r.PostForm.Get("challenge"))
				case "malformed":
					proof = "not-hex"
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": true, "runtime": "proxy-cache", "proof_algorithm": "HMAC-SHA256", "proof": proof,
				})
			}))
			defer srv.Close()
			// The unused filename variable is asserted indirectly by the generated format.
			if len(filename) == 0 {
				t.Fatal("应生成文件名")
			}
			ctx := WithToolScope(context.Background(), Scope{CIDRs: []string{"127.0.0.0/8"}})
			got, _, err := webShellDeployReal(ctx, map[string]any{
				"artifact_id": id, "target": srv.URL + "/upload.php", "verify_url": srv.URL + "/verify.php", "upload_method": "put",
			})
			if got != nil || err == nil || !strings.Contains(err.Error(), "控制验证失败") {
				t.Fatalf("上传成功但控制回执 %s 时不得报告控制权: got=%#v err=%v", mode, got, err)
			}
			if strings.Contains(err.Error(), token) {
				t.Fatal("错误信息泄露令牌")
			}
		})
	}
}

func TestWebShellDeployDoesNotFollowRedirect(t *testing.T) {
	const token = "art_Deploy-Redirect_0123456789"
	generated, _, err := webshellGenerateReal(context.Background(), map[string]any{"language": "php", "access_token": token})
	if err != nil {
		t.Fatal(err)
	}
	id := generated.(map[string]any)["artifact_id"].(string)
	t.Cleanup(func() { webShellArtifactVault.remove(id) })
	var followup atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/real" {
			followup.Add(1)
			return
		}
		http.Redirect(w, r, "/real", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()
	ctx := WithToolScope(context.Background(), Scope{CIDRs: []string{"127.0.0.0/8"}})
	got, _, err := webShellDeployReal(ctx, map[string]any{"artifact_id": id, "target": srv.URL + "/drop.php"})
	if got != nil || err == nil || !strings.Contains(err.Error(), "未跟随重定向") || followup.Load() != 0 {
		t.Fatalf("重定向不应被跟随: got=%#v err=%v followup=%d", got, err, followup.Load())
	}
}

func TestWebShellArtifactVaultExpiresAndEvicts(t *testing.T) {
	v := &webShellArtifactStore{items: map[string]webShellArtifact{}}
	expired, err := v.store("php", "old.php", strings.Repeat("a", 64), "art_expired_0123456789abcdef", []byte("old"))
	if err != nil {
		t.Fatal(err)
	}
	v.Lock()
	item := v.items[expired]
	item.Expires = time.Now().Add(-time.Second)
	v.items[expired] = item
	v.Unlock()
	if _, ok := v.get(expired); ok {
		t.Fatal("过期产物不应可取回")
	}
	firstID := ""
	for i := 0; i < webShellArtifactCapacity+2; i++ {
		id, err := v.store("php", "a.php", strings.Repeat("b", 64), "art_capacity_0123456789abcdef", []byte("x"))
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			firstID = id
		}
	}
	if len(v.items) != webShellArtifactCapacity {
		t.Fatalf("保管上限应为 %d，实际 %d", webShellArtifactCapacity, len(v.items))
	}
	if _, ok := v.get(firstID); ok {
		t.Fatal("容量淘汰后最早产物不应还在")
	}
}
