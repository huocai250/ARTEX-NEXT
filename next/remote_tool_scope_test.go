package next

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func runRemoteToolForTask(t *testing.T, sys *ToolSystem, taskID string, args map[string]any) (ToolResult, error) {
	t.Helper()
	return sys.ExecuteSuggestion(context.Background(), &Task{ID: taskID, State: TaskRunning},
		ToolSuggestion{Source: "test", Tool: "remote_session", Args: args, EvidenceRefs: []string{"remote-scope-fixture"}})
}

func TestRemoteSessionToolIsBoundToOwningTask(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	target := srv.URL + "/art_fixture.php"
	ctx := context.Background()
	alpha, err := sys.Remotes.Register(ctx, RemoteRegistration{Name: "alpha", Target: target, Token: remoteTestToken, TaskID: "task-alpha"})
	if err != nil {
		t.Fatal(err)
	}
	beta, err := sys.Remotes.Register(ctx, RemoteRegistration{Name: "beta", Target: target, Token: remoteTestToken, TaskID: "task-beta"})
	if err != nil {
		t.Fatal(err)
	}

	listed, err := runRemoteToolForTask(t, sys, "task-alpha", map[string]any{"action": "list_sessions"})
	if err != nil || listed.ExecutionStatus != "ok" {
		t.Fatalf("task-scoped list failed: %#v %v", listed, err)
	}
	payload, _ := listed.ParsedOutput.(map[string]any)
	sessions, _ := payload["sessions"].([]RemoteSession)
	if payload["count"] != 1 || len(sessions) != 1 || sessions[0].ID != alpha.ID || sessions[0].TaskID != "task-alpha" {
		t.Fatalf("task tool saw another task's session inventory: %#v", listed.ParsedOutput)
	}
	if strings.Contains(listed.RawOutput, beta.ID) || strings.Contains(listed.RawOutput, "beta") {
		t.Fatalf("task-scoped list leaked another session: %s", listed.RawOutput)
	}
	// The operator/global adapter view is still shared when no task is bound.
	globalRaw, _, err := sys.remoteSessionAdapter()(ctx, map[string]any{"action": "list_sessions"})
	if err != nil {
		t.Fatalf("operator list failed: %v", err)
	}
	globalPayload, _ := globalRaw.(map[string]any)
	if globalPayload["count"] != 2 {
		t.Fatalf("operator console lost its shared inventory: %#v", globalRaw)
	}

	before := fixture.requestCount()
	for _, args := range []map[string]any{
		{"action": "ping", "session_id": beta.ID},
		{"action": "exec", "session_id": beta.ID, "command": "whoami"},
		{"action": "list_files", "session_id": beta.ID, "path": "/srv/app"},
		{"action": "read_file", "session_id": beta.ID, "path": "/srv/app/README.txt"},
		{"action": "write_file", "session_id": beta.ID, "path": "/srv/app/owned.txt", "data_base64": "QQ=="},
		{"action": "disconnect", "session_id": beta.ID},
		{"action": "delete", "session_id": beta.ID},
	} {
		res, callErr := runRemoteToolForTask(t, sys, "task-alpha", args)
		if !errors.Is(callErr, ErrRemoteForbidden) || res.ExecutionStatus != "error" {
			t.Fatalf("cross-task %s was not denied: status=%s err=%v", args["action"], res.ExecutionStatus, callErr)
		}
	}
	if _, err := runRemoteToolForTask(t, sys, "task-alpha", map[string]any{
		"action": "register", "artifact_id": strings.Repeat("a", 32), "target": target, "task_id": "task-beta",
	}); !errors.Is(err, ErrRemoteForbidden) {
		t.Fatalf("task tool spoofed another task_id during registration: %v", err)
	}
	if fixture.requestCount() != before {
		t.Fatalf("denied cross-task calls reached the remote target: requests=%d before=%d", fixture.requestCount(), before)
	}

	if _, err := sys.Remotes.DisconnectChecked(alpha.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := sys.Remotes.DisconnectChecked(beta.ID); err != nil {
		t.Fatal(err)
	}
	before = fixture.requestCount()
	reconnected, err := runRemoteToolForTask(t, sys, "task-alpha", map[string]any{"action": "reconnect_offline"})
	if err != nil || reconnected.ExecutionStatus != "ok" {
		t.Fatalf("task-scoped reconnect failed: %#v %v", reconnected, err)
	}
	if fixture.requestCount()-before != 1 {
		t.Fatalf("task-scoped reconnect probed %d sessions, want only its own one", fixture.requestCount()-before)
	}
	if strings.Contains(reconnected.RawOutput, beta.ID) || !strings.Contains(reconnected.RawOutput, alpha.ID) {
		t.Fatalf("task-scoped reconnect report crossed task ownership: %s", reconnected.RawOutput)
	}
	if view, ok := sys.Remotes.Get(alpha.ID); !ok || !view.Online {
		t.Fatalf("own session did not recover: %#v %v", view, ok)
	}
	if view, ok := sys.Remotes.Get(beta.ID); !ok || view.Online {
		t.Fatalf("another task's offline session was touched: %#v %v", view, ok)
	}
}

func TestRemoteSessionToolDescriptionAdvertisesTaskScope(t *testing.T) {
	for _, def := range BuiltinTools() {
		if def.Name != "remote_session" {
			continue
		}
		for _, required := range []string{"自动绑定当前任务", "仅列出本任务会话", "仅真实探测并恢复本任务离线会话", "不得访问其他任务会话或伪造 task_id", "服务端实际绑定的会话目标"} {
			if !strings.Contains(def.Description, required) {
				t.Fatalf("remote_session tool description does not tell the planner %q: %s", required, def.Description)
			}
		}
		if strings.Contains(def.Description, "查看共享控制台会话") || strings.Contains(def.Description, "恢复所有离线会话") {
			t.Fatalf("remote_session tool description still advertises cross-task access: %s", def.Description)
		}
		return
	}
	t.Fatal("remote_session builtin definition not found")
}

func TestWebshellDeployDescriptionAdvertisesTaskBoundRemoteHandoff(t *testing.T) {
	for _, def := range BuiltinTools() {
		if def.Name != "webshell_deploy" {
			continue
		}
		for _, required := range []string{"自动登记一个绑定当前任务的 remote_session", "复用同任务同端点的在线会话", "无需再提交原始凭据"} {
			if !strings.Contains(def.Description, required) {
				t.Fatalf("webshell_deploy description does not explain automatic remote handoff %q: %s", required, def.Description)
			}
		}
		return
	}
	t.Fatal("webshell_deploy builtin definition not found")
}
