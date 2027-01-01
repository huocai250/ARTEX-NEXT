package next

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const remoteTestToken = "art_Remote_Transport-Key_0123456789"

type remoteFixture struct {
	mu       sync.Mutex
	down     bool
	badProof bool
	requests int
	written  map[string][]byte
}

func newRemoteFixture(t *testing.T) (*remoteFixture, *httptest.Server) {
	t.Helper()
	f := &remoteFixture{written: make(map[string][]byte)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		f.mu.Lock()
		f.requests++
		down := f.down
		badProof := f.badProof
		f.mu.Unlock()
		if down {
			http.Error(w, "fixture unavailable", http.StatusServiceUnavailable)
			return
		}
		if r.Header.Get("X-Artex-Key") != remoteTestToken {
			http.Error(w, "Not Found", http.StatusNotFound)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, "form", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.PostForm.Get("action") {
		case "ping":
			response := map[string]any{
				"ok": true, "os": "Linux-remote-fixture", "runtime": "PHP 8 fixture",
				"user": "fixture-user", "cwd": "/srv/app",
			}
			if challenge := r.PostForm.Get("challenge"); challenge != "" {
				key := remoteTestToken
				if badProof {
					key = "art_Wrong_Transport-Key_0123456789"
				}
				response["proof_algorithm"] = "HMAC-SHA256"
				response["proof"] = webShellFixtureProof(key, challenge)
			}
			_ = json.NewEncoder(w).Encode(response)
		case "exec":
			var exit any = 0
			var output string
			switch r.PostForm.Get("cmd") {
			case "whoami":
				output = "fixture-user\n"
			case "nonzero":
				exit = 7
				output = "partial\n"
			case "secret-error":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"ok": false, "error": "module denied " + r.Header.Get("X-Artex-Key"),
				})
				return
			default:
				fmt.Fprint(w, `{"ok":false,"error":"unexpected_fixture_command"}`)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "exit_code": exit, "output_base64": base64.StdEncoding.EncodeToString([]byte(output)), "function": "proc_open",
			})
		case "list":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "path": r.PostForm.Get("path"), "entries": []map[string]any{
					{"name": "README.txt", "type": "file", "size": 17, "writable": true},
					{"name": "uploads", "type": "dir", "size": 0, "writable": false},
				},
			})
		case "read":
			data := []byte("hello from remote\n")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"ok": true, "data_base64": base64.StdEncoding.EncodeToString(data), "bytes": len(data),
			})
		case "write":
			data, err := base64.StdEncoding.DecodeString(r.PostForm.Get("data"))
			if err != nil {
				fmt.Fprint(w, `{"ok":false,"error":"invalid_base64"}`)
				return
			}
			f.mu.Lock()
			f.written[r.PostForm.Get("path")] = append([]byte(nil), data...)
			f.mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "bytes_written": len(data)})
		default:
			fmt.Fprint(w, `{"ok":false,"error":"unknown_action"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *remoteFixture) setDown(down bool) {
	f.mu.Lock()
	f.down = down
	f.mu.Unlock()
}

func (f *remoteFixture) setBadProof(bad bool) {
	f.mu.Lock()
	f.badProof = bad
	f.mu.Unlock()
}

func (f *remoteFixture) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

func (f *remoteFixture) writtenFile(path string) []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.written[path]...)
}

func TestRemoteSessionLifecycleAndTransfers(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	mgr := NewRemoteManager()
	ctx := context.Background()
	target := srv.URL + "/art_fixture.jsp"

	for name, input := range map[string]RemoteRegistration{
		"short token": {Target: target, Token: "short"},
		"bad scheme":  {Target: "ftp://127.0.0.1/shell", Token: remoteTestToken},
		"query":       {Target: target + "?debug=1", Token: remoteTestToken},
		"fragment":    {Target: target + "#x", Token: remoteTestToken},
		"userinfo":    {Target: "http://user@127.0.0.1/shell", Token: remoteTestToken},
		"bad name":    {Name: "bad\nname", Target: target, Token: remoteTestToken},
	} {
		if _, err := mgr.Register(ctx, input); !errors.Is(err, ErrParamInvalid) {
			t.Errorf("%s: got %v, want ErrParamInvalid", name, err)
		}
	}
	if got := fixture.requestCount(); got != 0 {
		t.Fatalf("syntactically invalid registrations reached the fixture: %d", got)
	}
	if got := len(mgr.List()); got != 0 {
		t.Fatalf("invalid registrations left %d sessions", got)
	}

	session, err := mgr.Register(ctx, RemoteRegistration{Name: "生产边缘节点", Target: target, Token: remoteTestToken, TaskID: "task-42"})
	if err != nil {
		t.Fatal(err)
	}
	if len(session.ID) != 24 || !session.Online || session.Name != "生产边缘节点" || session.TaskID != "task-42" {
		t.Fatalf("unexpected registration: %#v", session)
	}
	if session.OS != "Linux-remote-fixture" || session.Runtime != "PHP 8 fixture" || session.User != "fixture-user" || session.CWD != "/srv/app" {
		t.Fatalf("ping metadata was not retained: %#v", session)
	}
	if session.LastSeenAt == nil || len(session.RecentOperations) != 1 || session.RecentOperations[0].Action != "ping" || !session.RecentOperations[0].OK {
		t.Fatalf("registration did not record real ping: %#v", session)
	}
	if session.RecentOperations[0].ID == "" {
		t.Fatal("operation id is empty")
	}

	// 数据视图及历史不能夹带 access_token 字段或凭据值。
	raw, _ := json.Marshal(mgr.List())
	if strings.Contains(string(raw), remoteTestToken) || strings.Contains(string(raw), "access_token") {
		t.Fatalf("session list leaked credentials: %s", raw)
	}

	result, afterExec, err := mgr.Run(ctx, session.ID, RemoteAction{Action: "exec", Command: "whoami"})
	if err != nil {
		t.Fatal(err)
	}
	if result["output_text"] != "fixture-user\n" || result["exit_code"] != int64(0) {
		t.Fatalf("unexpected exec result: %#v", result)
	}
	if !afterExec.Online || afterExec.LastError != "" || len(afterExec.RecentOperations) != 2 {
		t.Fatalf("exec did not update session: %#v", afterExec)
	}
	op := afterExec.RecentOperations[0]
	if op.Action != "exec" || !op.OK || op.ExitCode == nil || *op.ExitCode != 0 {
		t.Fatalf("unexpected exec operation: %#v", op)
	}
	// 操作日志只有元数据，不保留命令或输出。
	raw, _ = json.Marshal(afterExec)
	if strings.Contains(string(raw), "whoami") || strings.Contains(string(raw), "output_text") || strings.Contains(string(raw), `fixture-user\n`) {
		t.Fatalf("operation history retained command or output: %s", raw)
	}

	result, _, err = mgr.Run(ctx, session.ID, RemoteAction{Action: "command", Command: "nonzero"})
	if err != nil {
		t.Fatal(err)
	}
	if result["exit_code"] != int64(7) {
		t.Fatalf("nonzero exit should be a real result, got %#v", result)
	}
	view, _ := mgr.Get(session.ID)
	if view.RecentOperations[0].ExitCode == nil || *view.RecentOperations[0].ExitCode != 7 || !view.Online {
		t.Fatalf("nonzero exit not recorded accurately: %#v", view.RecentOperations[0])
	}

	result, _, err = mgr.Run(ctx, session.ID, RemoteAction{Action: "list", Path: "/srv/app"})
	if err != nil {
		t.Fatal(err)
	}
	if result["entry_count"] != 2 {
		t.Fatalf("unexpected list result: %#v", result)
	}
	view, _ = mgr.Get(session.ID)
	if view.RecentOperations[0].Entries != 2 || view.RecentOperations[0].Action != "list" {
		t.Fatalf("list metadata not recorded: %#v", view.RecentOperations[0])
	}

	result, _, err = mgr.Run(ctx, session.ID, RemoteAction{Action: "download", Path: "/srv/app/README.txt"})
	if err != nil {
		t.Fatal(err)
	}
	if result["text"] != "hello from remote\n" || result["sha256"] == "" || result["bytes"] != len("hello from remote\n") {
		t.Fatalf("unexpected download result: %#v", result)
	}
	view, _ = mgr.Get(session.ID)
	if view.RecentOperations[0].Action != "read" || view.RecentOperations[0].Bytes != int64(len("hello from remote\n")) {
		t.Fatalf("read metadata not recorded: %#v", view.RecentOperations[0])
	}

	payload := []byte{0, 1, 2, 250, 255}
	result, _, err = mgr.Run(ctx, session.ID, RemoteAction{Action: "upload", Path: "/srv/app/bin.dat", Data: base64.StdEncoding.EncodeToString(payload)})
	if err != nil {
		t.Fatal(err)
	}
	if result["bytes_written"] != int64(len(payload)) || !bytes.Equal(fixture.writtenFile("/srv/app/bin.dat"), payload) {
		t.Fatalf("binary upload mismatch: result=%#v stored=%v", result, fixture.writtenFile("/srv/app/bin.dat"))
	}
	view, _ = mgr.Get(session.ID)
	if view.RecentOperations[0].Action != "write" || view.RecentOperations[0].Bytes != int64(len(payload)) {
		t.Fatalf("write metadata not recorded: %#v", view.RecentOperations[0])
	}

	before := fixture.requestCount()
	if _, _, err := mgr.Run(ctx, session.ID, RemoteAction{Action: "shell"}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("unknown action got %v", err)
	}
	if _, _, err := mgr.Run(ctx, session.ID, RemoteAction{Action: "exec", Command: "whoami", TimeoutSec: 301}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("invalid timeout got %v", err)
	}
	if fixture.requestCount() != before {
		t.Fatal("invalid actions reached transport")
	}

	// 远端业务错误：必须真实失败、脱敏，并把最近一次认证操作标为不健康。
	if _, _, err := mgr.Run(ctx, session.ID, RemoteAction{Action: "exec", Command: "secret-error"}); err == nil {
		t.Fatal("remote rejection returned nil error")
	} else if strings.Contains(err.Error(), remoteTestToken) {
		t.Fatalf("error leaked token: %v", err)
	}
	view, _ = mgr.Get(session.ID)
	if view.Online || view.LastError == "" || strings.Contains(view.LastError, remoteTestToken) || view.RecentOperations[0].OK {
		t.Fatalf("failed operation not reflected safely: %#v", view)
	}
	raw, _ = json.Marshal(view)
	if strings.Contains(string(raw), remoteTestToken) || strings.Contains(string(raw), "secret-error") {
		t.Fatalf("failure leaked credential or command: %s", raw)
	}
	view, err = mgr.Ping(ctx, session.ID)
	if err != nil || !view.Online || view.LastError != "" {
		t.Fatalf("explicit ping did not recover session: %#v %v", view, err)
	}

	if !mgr.Disconnect(session.ID) {
		t.Fatal("disconnect returned false")
	}
	view, _ = mgr.Get(session.ID)
	if view.Online || view.LastError == "" {
		t.Fatalf("local disconnect not reflected: %#v", view)
	}
	if _, err := mgr.Ping(ctx, session.ID); err != nil {
		t.Fatalf("fixture should be reachable: %v", err)
	}

	fixture.setDown(true)
	if _, err := mgr.Ping(ctx, session.ID); err == nil {
		t.Fatal("offline fixture ping returned nil")
	}
	view, _ = mgr.Get(session.ID)
	if view.Online || view.LastError == "" || view.LastSeenAt == nil || view.RecentOperations[0].OK {
		t.Fatalf("failed ping not reflected: %#v", view)
	}
	if _, _, err := mgr.Run(ctx, session.ID, RemoteAction{Action: "exec", Command: "whoami"}); err == nil {
		t.Fatal("offline fixture action returned nil")
	}
	fixture.setDown(false)

	if !mgr.Delete(session.ID) || mgr.Delete(session.ID) {
		t.Fatal("delete return values incorrect")
	}
	if _, ok := mgr.Get(session.ID); ok {
		t.Fatal("deleted session still exists")
	}
	if _, err := mgr.Ping(ctx, session.ID); !errors.Is(err, ErrRemoteNotFound) {
		t.Fatalf("ping deleted session: %v", err)
	}
	if _, _, err := mgr.Run(ctx, session.ID, RemoteAction{Action: "exec", Command: "whoami"}); !errors.Is(err, ErrRemoteNotFound) {
		t.Fatalf("run deleted session: %v", err)
	}
}

func TestRemoteRegistrationRequiresAuthenticatedPing(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	mgr := NewRemoteManager()
	if _, err := mgr.Register(context.Background(), RemoteRegistration{
		Target: srv.URL + "/shell.php", Token: "art_Wrong_Transport-Key_0123456789",
	}); err == nil {
		t.Fatal("wrong access token was accepted")
	}
	if len(mgr.List()) != 0 || len(mgr.sessions) != 0 {
		t.Fatal("failed authentication left a session or credential behind")
	}
	fixture.setDown(true)
	if _, err := mgr.Register(context.Background(), RemoteRegistration{Target: srv.URL + "/shell.php", Token: remoteTestToken}); err == nil {
		t.Fatal("offline server was accepted")
	}
	if len(mgr.sessions) != 0 {
		t.Fatal("offline registration left a session behind")
	}
}

func storeRemoteTestArtifact(t *testing.T, token string) string {
	t.Helper()
	id, err := webShellArtifactVault.store("php", "artex-webshell.php", "sha256:remote-test", token, []byte("<?php /* transport fixture only */"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { webShellArtifactVault.remove(id) })
	return id
}

func TestRemoteArtifactRegistrationExchangesCapabilityForSession(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	artifactID := storeRemoteTestArtifact(t, remoteTestToken)
	mgr := NewRemoteManager()
	ctx := context.Background()

	session, err := mgr.Register(ctx, RemoteRegistration{
		Name: "自动登记节点", Target: srv.URL + "/uploads/artex-webshell.php", ArtifactID: artifactID, TaskID: "artifact-task",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !session.Online || session.User != "fixture-user" || fixture.requestCount() != 1 {
		t.Fatalf("artifact registration did not perform real authenticated ping: %#v requests=%d", session, fixture.requestCount())
	}
	raw, _ := json.Marshal(session)
	for _, secret := range []string{remoteTestToken, artifactID, "access_token", "artifact_id"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("artifact registration leaked %q: %s", secret, raw)
		}
	}

	// artifact_id 只在登记时解析为会话凭据。登记后持有的是独立进程内凭据，
	// 因此产物到期或被清理不会中断已建立的远控；删除会话或重启进程才会丢弃它。
	webShellArtifactVault.remove(artifactID)
	result, after, err := mgr.Run(ctx, session.ID, RemoteAction{Action: "exec", Command: "whoami"})
	if err != nil {
		t.Fatalf("registered session lost transport after artifact cleanup: %v", err)
	}
	if result["output_text"] != "fixture-user\n" || !after.Online {
		t.Fatalf("artifact-backed exec failed: %#v %#v", result, after)
	}
	raw, _ = json.Marshal(after)
	for _, secret := range []string{remoteTestToken, artifactID, "access_token", "artifact_id"} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("artifact-backed history leaked %q: %s", secret, raw)
		}
	}
	if !mgr.Delete(session.ID) {
		t.Fatal("failed to delete artifact-backed session")
	}
	if _, err := mgr.Ping(ctx, session.ID); !errors.Is(err, ErrRemoteNotFound) {
		t.Fatalf("deleted artifact-backed session remained reachable: %v", err)
	}
}

func TestRemoteArtifactRegistrationRejectsAmbiguousExpiredOrUnknownInput(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	target := srv.URL + "/uploads/artex-webshell.php"
	validID := storeRemoteTestArtifact(t, remoteTestToken)
	expiredID := storeRemoteTestArtifact(t, remoteTestToken)
	webShellArtifactVault.Lock()
	expired := webShellArtifactVault.items[expiredID]
	expired.Expires = time.Now().Add(-time.Second)
	webShellArtifactVault.items[expiredID] = expired
	webShellArtifactVault.Unlock()
	badTokenID := storeRemoteTestArtifact(t, "invalid_token")

	mgr := NewRemoteManager()
	for name, input := range map[string]RemoteRegistration{
		"neither credential": {Target: target},
		"whitespace only":    {Target: target, Token: "  \t", ArtifactID: "\n "},
		"both credentials":   {Target: target, Token: remoteTestToken, ArtifactID: validID},
		"unknown artifact":   {Target: target, ArtifactID: "00000000000000000000000000000000"},
		"expired artifact":   {Target: target, ArtifactID: expiredID},
		"corrupt binding":    {Target: target, ArtifactID: badTokenID},
	} {
		if _, err := mgr.Register(context.Background(), input); !errors.Is(err, ErrParamInvalid) {
			t.Errorf("%s: got %v, want ErrParamInvalid", name, err)
		}
	}
	if got := fixture.requestCount(); got != 0 {
		t.Fatalf("invalid artifact registrations reached transport: %d", got)
	}
	if len(mgr.sessions) != 0 {
		t.Fatalf("invalid artifact registrations left %d sessions", len(mgr.sessions))
	}
}

func TestRemoteConcurrentOperationsKeepConsistentRegistry(t *testing.T) {
	_, srv := newRemoteFixture(t)
	mgr := NewRemoteManager()
	session, err := mgr.Register(context.Background(), RemoteRegistration{Target: srv.URL + "/shell.php", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 4; j++ {
				if _, _, err := mgr.Run(context.Background(), session.ID, RemoteAction{Action: "exec", Command: "whoami"}); err != nil {
					errs <- err
					return
				}
				_ = mgr.List()
				if _, err := mgr.Ping(context.Background(), session.ID); err != nil {
					errs <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	view, ok := mgr.Get(session.ID)
	if !ok || len(view.RecentOperations) != remoteMaxOperations {
		t.Fatalf("bounded history mismatch: exists=%v history=%d", ok, len(view.RecentOperations))
	}
	for _, op := range view.RecentOperations {
		if !op.OK || op.Action == "" || op.ID == "" {
			t.Fatalf("corrupt concurrent operation: %#v", op)
		}
	}
}

func remoteAPIRequest(t *testing.T, handler http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func TestRemoteAPIWorksEndToEnd(t *testing.T) {
	_, srv := newRemoteFixture(t)
	mgr := NewRemoteManager()
	handler := (&RemoteAPI{Manager: mgr}).Handler()

	res := remoteAPIRequest(t, handler, http.MethodGet, "/api/next/remote/sessions", "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"sessions":[]`) {
		t.Fatalf("empty list: %d %s", res.Code, res.Body.String())
	}
	registerBody, _ := json.Marshal(map[string]any{"name": "节点甲", "target": srv.URL + "/api-shell.jsp", "access_token": remoteTestToken, "task_id": "api-task"})
	res = remoteAPIRequest(t, handler, http.MethodPost, "/api/next/remote/sessions", string(registerBody))
	if res.Code != http.StatusCreated {
		t.Fatalf("register: %d %s", res.Code, res.Body.String())
	}
	if strings.Contains(res.Body.String(), remoteTestToken) || strings.Contains(res.Body.String(), "access_token") {
		t.Fatalf("register response echoed credential: %s", res.Body.String())
	}
	var registered struct {
		Session RemoteSession `json:"session"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &registered); err != nil || registered.Session.ID == "" {
		t.Fatalf("decode registration: %v %s", err, res.Body.String())
	}
	id := registered.Session.ID
	base := "/api/next/remote/sessions/" + id

	res = remoteAPIRequest(t, handler, http.MethodGet, "/api/next/remote/sessions", "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"online":1`) || strings.Contains(res.Body.String(), remoteTestToken) {
		t.Fatalf("list after register: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodGet, base, "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "Linux-remote-fixture") {
		t.Fatalf("get: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/actions", `{"action":"exec","command":"whoami","timeout_sec":15}`)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `fixture-user`) || strings.Contains(res.Body.String(), remoteTestToken) {
		t.Fatalf("exec: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/actions", `{"action":"download","path":"/srv/app/README.txt"}`)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "hello from remote") {
		t.Fatalf("download: %d %s", res.Code, res.Body.String())
	}
	upload, _ := json.Marshal(map[string]any{"action": "upload", "path": "/tmp/a.bin", "data_base64": base64.StdEncoding.EncodeToString([]byte("uploaded"))})
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/actions", string(upload))
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"bytes_written":8`) {
		t.Fatalf("upload: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/actions", `{"action":"arbitrary"}`)
	if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "invalid_request") {
		t.Fatalf("bad action: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/ping", "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"online":true`) {
		t.Fatalf("ping: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/offline", "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"online":false`) {
		t.Fatalf("offline: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/actions", `{"action":"exec","command":"whoami"}`)
	if res.Code != http.StatusConflict || !strings.Contains(res.Body.String(), `"code":"offline"`) {
		t.Fatalf("offline action must not reach transport: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/ping", "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"online":true`) {
		t.Fatalf("reconnect: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/actions", `{"action":"exec","command":"whoami"}`)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `fixture-user`) {
		t.Fatalf("exec after reconnect: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodDelete, base, "")
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), `"deleted":true`) {
		t.Fatalf("delete: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/ping", "")
	if res.Code != http.StatusNotFound || !strings.Contains(res.Body.String(), "not_found") {
		t.Fatalf("ping removed: %d %s", res.Code, res.Body.String())
	}
}

func TestRemoteAPIArtifactRegistrationDoesNotEchoCapability(t *testing.T) {
	_, srv := newRemoteFixture(t)
	artifactID := storeRemoteTestArtifact(t, remoteTestToken)
	handler := (&RemoteAPI{Manager: NewRemoteManager()}).Handler()

	body, _ := json.Marshal(map[string]any{
		"name": "自动节点", "target": srv.URL + "/uploads/artex-webshell.php", "artifact_id": artifactID, "task_id": "auto-task",
	})
	res := remoteAPIRequest(t, handler, http.MethodPost, "/api/next/remote/sessions", string(body))
	if res.Code != http.StatusCreated {
		t.Fatalf("artifact registration: %d %s", res.Code, res.Body.String())
	}
	for _, secret := range []string{remoteTestToken, artifactID, "access_token", "artifact_id"} {
		if strings.Contains(res.Body.String(), secret) {
			t.Fatalf("artifact registration response echoed %q: %s", secret, res.Body.String())
		}
	}
	var registered struct {
		Session RemoteSession `json:"session"`
	}
	if err := json.Unmarshal(res.Body.Bytes(), &registered); err != nil || registered.Session.ID == "" || !registered.Session.Online {
		t.Fatalf("decode artifact registration: %v %s", err, res.Body.String())
	}

	base := "/api/next/remote/sessions/" + registered.Session.ID
	res = remoteAPIRequest(t, handler, http.MethodPost, base+"/actions", `{"action":"exec","command":"whoami"}`)
	if res.Code != http.StatusOK || !strings.Contains(res.Body.String(), "fixture-user") {
		t.Fatalf("artifact-backed remote action failed: %d %s", res.Code, res.Body.String())
	}
	for _, secret := range []string{remoteTestToken, artifactID, `"access_token":`, `"artifact_id":`} {
		if strings.Contains(res.Body.String(), secret) {
			t.Fatalf("artifact-backed action response echoed %q: %s", secret, res.Body.String())
		}
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, "/api/next/remote/sessions", `{"target":"`+srv.URL+`/x.php","artifact_id":"not-a-real-artifact"}`)
	if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "invalid_request") || strings.Contains(res.Body.String(), "not-a-real-artifact") {
		t.Fatalf("unknown artifact response: %d %s", res.Code, res.Body.String())
	}
}

func TestRemoteAPIRejectsInvalidInputAndUnavailableManager(t *testing.T) {
	mgr := NewRemoteManager()
	handler := (&RemoteAPI{Manager: mgr}).Handler()
	res := remoteAPIRequest(t, handler, http.MethodPost, "/api/next/remote/sessions", `{"target":"ftp://invalid","access_token":"`+remoteTestToken+`"}`)
	if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "invalid_request") {
		t.Fatalf("invalid registration: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodPost, "/api/next/remote/sessions", `{"target":`)
	if res.Code != http.StatusBadRequest || !strings.Contains(res.Body.String(), "bad_request") {
		t.Fatalf("malformed json: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, handler, http.MethodGet, "/api/next/remote/sessions/missing", "")
	if res.Code != http.StatusNotFound {
		t.Fatalf("missing get: %d %s", res.Code, res.Body.String())
	}
	res = remoteAPIRequest(t, (&RemoteAPI{}).Handler(), http.MethodGet, "/api/next/remote/sessions", "")
	if res.Code != http.StatusServiceUnavailable {
		t.Fatalf("nil manager: %d %s", res.Code, res.Body.String())
	}
}
