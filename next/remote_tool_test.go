package next

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runRemoteToolTest executes the real registered tool through schema validation,
// adapter invocation, output redaction and the same remote manager used by the UI.
func runRemoteToolTest(t *testing.T, sys *ToolSystem, args map[string]any) (ToolResult, error) {
	t.Helper()
	return sys.ExecuteSuggestion(context.Background(), &Task{ID: "task-remote-tool", State: TaskRunning},
		ToolSuggestion{Source: "test", Tool: "remote_session", Args: args, EvidenceRefs: []string{"remote-fixture"}})
}

func TestRemoteSessionToolAutomaticLifecycle(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	catalog := toolCatalogForPlanner(sys.Registry)
	var remoteCatalog *ToolCatalogEntry
	for i := range catalog {
		if catalog[i].Name == "remote_session" {
			remoteCatalog = &catalog[i]
			break
		}
	}
	if remoteCatalog == nil {
		t.Fatal("LLM-facing catalog does not expose remote_session")
	}
	catalogJSON, _ := json.Marshal(remoteCatalog)
	if !strings.Contains(string(catalogJSON), `"name":"artifact_id"`) ||
		strings.Contains(string(catalogJSON), `"name":"access_token"`) {
		t.Fatalf("LLM-facing remote_session schema is not artifact-only: %s", catalogJSON)
	}
	artifactID, err := webShellArtifactVault.store("php", "fixture.php", "sha256:fixture", remoteTestToken, []byte("fixture-only"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { webShellArtifactVault.remove(artifactID) })
	target := srv.URL + "/art_fixture.php"

	// raw token is deliberately not a tool parameter and must be rejected at schema
	// validation before any HTTP request or session record is created.
	initialRequests := fixture.requestCount()
	if _, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "register", "target": target, "access_token": remoteTestToken,
	}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("raw token must not be accepted by the model tool: %v", err)
	}
	if fixture.requestCount() != initialRequests || len(sys.Remotes.List()) != 0 {
		t.Fatal("rejected raw-token registration reached transport or left a session")
	}

	registered, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "register", "artifact_id": artifactID, "target": target, "task_id": "task-remote-tool",
	})
	if err != nil || registered.ExecutionStatus != "ok" {
		t.Fatalf("artifact-only registration failed: %#v, %v", registered, err)
	}
	encoded, _ := json.Marshal(registered.ParsedOutput)
	if strings.Contains(string(encoded), remoteTestToken) || strings.Contains(string(encoded), "access_token") || strings.Contains(string(encoded), artifactID) {
		t.Fatalf("registration result leaked credential material: %s", encoded)
	}
	// The low-level operator view also remains token-free after model registration.
	listed, _ := json.Marshal(sys.Remotes.List())
	if strings.Contains(string(listed), remoteTestToken) || strings.Contains(string(listed), "access_token") {
		t.Fatalf("shared remote view leaked credential: %s", listed)
	}
	sessions := sys.Remotes.List()
	if len(sessions) != 1 || !sessions[0].Online || sessions[0].TaskID != "task-remote-tool" {
		t.Fatalf("registration did not create a real online shared session: %#v", sessions)
	}
	id := sessions[0].ID

	executed, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "exec", "session_id": id, "command": "whoami",
	})
	if err != nil || executed.ExecutionStatus != "ok" || !strings.Contains(executed.RawOutput, "fixture-user") {
		t.Fatalf("remote command failed: %#v, %v", executed, err)
	}
	listedFiles, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "list_files", "session_id": id, "path": "/srv/app",
	})
	if err != nil || listedFiles.ExecutionStatus != "ok" || !strings.Contains(listedFiles.RawOutput, "uploads") {
		t.Fatalf("remote directory listing failed: %#v, %v", listedFiles, err)
	}
	read, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "read_file", "session_id": id, "path": "/srv/app/README.txt",
	})
	if err != nil || read.ExecutionStatus != "ok" || !strings.Contains(read.RawOutput, "data_base64") {
		t.Fatalf("remote file read failed: %#v, %v", read, err)
	}
	payload := []byte{0x00, 0x41, 0xff, 0x10}
	wrote, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "write_file", "session_id": id, "path": "/srv/app/upload.bin",
		"data_base64": base64.StdEncoding.EncodeToString(payload),
	})
	if err != nil || wrote.ExecutionStatus != "ok" {
		t.Fatalf("remote file write failed: %#v, %v", wrote, err)
	}
	if got := fixture.writtenFile("/srv/app/upload.bin"); !bytes.Equal(got, payload) {
		t.Fatalf("fixture received different bytes: %x", got)
	}

	disconnected, err := runRemoteToolTest(t, sys, map[string]any{"action": "disconnect", "session_id": id})
	if err != nil || disconnected.ExecutionStatus != "ok" {
		t.Fatalf("disconnect failed: %#v, %v", disconnected, err)
	}
	beforeOffline := fixture.requestCount()
	blocked, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "exec", "session_id": id, "command": "whoami",
	})
	if !errors.Is(err, ErrRemoteOffline) || blocked.ExecutionStatus != "error" {
		t.Fatalf("disconnected session should reject operations: %#v, %v", blocked, err)
	}
	if fixture.requestCount() != beforeOffline {
		t.Fatal("offline session reached the transport")
	}
	if _, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "write_file", "session_id": id, "path": "/srv/app/nope.bin", "data_base64": "%%%not-base64",
	}); !errors.Is(err, ErrParamInvalid) {
		t.Fatalf("invalid transfer payload should fail before transport: %v", err)
	}
	if fixture.requestCount() != beforeOffline {
		t.Fatal("invalid transfer payload reached the transport")
	}

	pinged, err := runRemoteToolTest(t, sys, map[string]any{"action": "ping", "session_id": id})
	if err != nil || pinged.ExecutionStatus != "ok" || !strings.Contains(pinged.RawOutput, "Linux-remote-fixture") {
		t.Fatalf("explicit ping should reconnect: %#v, %v", pinged, err)
	}
	pingedOutput, _ := pinged.ParsedOutput.(map[string]any)
	if pingedOutput["control_verified"] != true {
		t.Fatalf("verified nonce ping did not surface control proof: %#v", pinged.ParsedOutput)
	}
	evidence := verifiedControlEvidence(&PipelineResult{Executions: []ToolResult{pinged}})
	if len(evidence) != 1 || !strings.HasPrefix(evidence[0], "tool:remote_session@"+normalizeTarget(target)+"#webshell-ping:hmac-sha256:") {
		t.Fatalf("closed loop did not accept the remote control receipt with its target: %#v", evidence)
	}
	again, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "exec", "session_id": id, "command": "whoami",
	})
	if err != nil || again.ExecutionStatus != "ok" || !strings.Contains(again.RawOutput, "fixture-user") {
		t.Fatalf("reconnected session should execute again: %#v, %v", again, err)
	}

	deleted, err := runRemoteToolTest(t, sys, map[string]any{"action": "delete", "session_id": id})
	if err != nil || deleted.ExecutionStatus != "ok" {
		t.Fatalf("remote session delete failed: %#v, %v", deleted, err)
	}
	if _, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "exec", "session_id": id, "command": "whoami",
	}); !errors.Is(err, ErrRemoteNotFound) {
		t.Fatalf("deleted session should be gone: %v", err)
	}
	if len(sys.Remotes.List()) != 0 {
		t.Fatal("deleted session remained in shared manager")
	}
}

func TestRemoteSessionToolRejectsUnverifiedControlReceipt(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	artifactID, err := webShellArtifactVault.store("php", "fixture.php", "sha256:fixture", remoteTestToken, []byte("fixture-only"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { webShellArtifactVault.remove(artifactID) })
	target := srv.URL + "/art_fixture.php"
	if _, err := runRemoteToolTest(t, sys, map[string]any{
		"action": "register", "artifact_id": artifactID, "target": target,
	}); err != nil {
		t.Fatal(err)
	}
	sessions := sys.Remotes.List()
	if len(sessions) != 1 {
		t.Fatalf("registered sessions=%d, want one", len(sessions))
	}
	id := sessions[0].ID

	fixture.setBadProof(true)
	before := fixture.requestCount()
	rejected, err := runRemoteToolTest(t, sys, map[string]any{"action": "ping", "session_id": id})
	if err == nil || rejected.ExecutionStatus == "ok" {
		t.Fatalf("invalid HMAC receipt was accepted: %#v, %v", rejected, err)
	}
	if fixture.requestCount()-before != 1 {
		t.Fatal("verified ping did not perform exactly one real challenge request")
	}
	rejectedOutput, _ := rejected.ParsedOutput.(map[string]any)
	if rejectedOutput["control_verified"] == true || len(verifiedControlEvidence(&PipelineResult{Executions: []ToolResult{rejected}})) != 0 {
		t.Fatalf("unverified ping leaked control proof: %#v", rejected.ParsedOutput)
	}

	fixture.setBadProof(false)
	accepted, err := runRemoteToolTest(t, sys, map[string]any{"action": "ping", "session_id": id})
	acceptedOutput, _ := accepted.ParsedOutput.(map[string]any)
	if err != nil || accepted.ExecutionStatus != "ok" || acceptedOutput["control_verified"] != true {
		t.Fatalf("valid HMAC receipt was not accepted: %#v, %v", accepted, err)
	}
	if got := verifiedControlEvidence(&PipelineResult{Executions: []ToolResult{accepted}}); len(got) != 1 {
		t.Fatalf("valid receipt did not become closed-loop evidence: %#v", got)
	}
}

func TestRemoteSessionToolReconnectOfflineAndPersistenceFailures(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	artifactID, err := webShellArtifactVault.store("php", "fixture.php", "sha256:fixture", remoteTestToken, []byte("fixture-only"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { webShellArtifactVault.remove(artifactID) })
	target := srv.URL + "/art_fixture.php"
	for _, name := range []string{"first", "second"} {
		if _, err := runRemoteToolTest(t, sys, map[string]any{
			"action": "register", "artifact_id": artifactID, "target": target, "name": name,
		}); err != nil {
			t.Fatalf("register %s: %v", name, err)
		}
	}
	byName := make(map[string]string)
	for _, session := range sys.Remotes.List() {
		byName[session.Name] = session.ID
	}
	if len(byName) != 2 {
		t.Fatalf("registered sessions=%v, want two named sessions", byName)
	}
	first, second := byName["first"], byName["second"]
	for _, id := range []string{first, second} {
		if _, err := runRemoteToolTest(t, sys, map[string]any{"action": "disconnect", "session_id": id}); err != nil {
			t.Fatalf("disconnect %s: %v", id, err)
		}
	}

	// The model-facing action must use the same real authenticated reconnect path
	// as the operator console, return a useful per-session report and stay token-free.
	before := fixture.requestCount()
	reconnected, err := runRemoteToolTest(t, sys, map[string]any{"action": "reconnect_offline"})
	if err != nil || reconnected.ExecutionStatus != "ok" || !strings.Contains(reconnected.RawOutput, `"attempted":2`) ||
		!strings.Contains(reconnected.RawOutput, `"online":2`) {
		t.Fatalf("batch reconnect failed: %#v, %v", reconnected, err)
	}
	if fixture.requestCount()-before != 2 {
		t.Fatalf("batch reconnect requests=%d, want two real pings", fixture.requestCount()-before)
	}
	if strings.Contains(reconnected.RawOutput, remoteTestToken) {
		t.Fatal("batch reconnect report leaked credential material")
	}
	for _, session := range sys.Remotes.List() {
		if !session.Online {
			t.Fatalf("batch reconnect left session offline: %#v", session)
		}
	}

	// A failed metadata commit must surface as a persistence failure, not as a
	// misleading "session not found", and the in-memory state must be rolled back.
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("fixture"), 0o600); err != nil {
		t.Fatal(err)
	}
	sys.Remotes.storePath = filepath.Join(blocker, "remote-sessions.json")
	if _, err := runRemoteToolTest(t, sys, map[string]any{"action": "disconnect", "session_id": first}); err == nil ||
		errors.Is(err, ErrRemoteNotFound) || !strings.Contains(err.Error(), "remote store") {
		t.Fatalf("disconnect persistence error was not surfaced: %v", err)
	}
	if view, ok := sys.Remotes.Get(first); !ok || !view.Online {
		t.Fatalf("failed disconnect was not rolled back: %#v, %v", view, ok)
	}
	if _, err := runRemoteToolTest(t, sys, map[string]any{"action": "delete", "session_id": second}); err == nil ||
		errors.Is(err, ErrRemoteNotFound) || !strings.Contains(err.Error(), "remote store") {
		t.Fatalf("delete persistence error was not surfaced: %v", err)
	}
	if _, ok := sys.Remotes.Get(second); !ok {
		t.Fatal("failed delete removed the in-memory session")
	}

	// A partial batch is reported truthfully instead of becoming a transport error
	// or claiming that all sessions recovered.
	sys.Remotes.storePath = ""
	if _, err := runRemoteToolTest(t, sys, map[string]any{"action": "disconnect", "session_id": first}); err != nil {
		t.Fatalf("cleanup disconnect: %v", err)
	}
	fixture.setDown(true)
	partial, err := runRemoteToolTest(t, sys, map[string]any{"action": "reconnect_offline"})
	if err != nil || partial.ExecutionStatus != "ok" || !strings.Contains(partial.RawOutput, `"attempted":1`) ||
		!strings.Contains(partial.RawOutput, `"online":0`) || strings.Contains(partial.RawOutput, remoteTestToken) {
		t.Fatalf("partial reconnect report mismatch: %#v, %v", partial, err)
	}
	if view, ok := sys.Remotes.Get(first); !ok || view.Online {
		t.Fatalf("unreachable session was marked online: %#v, %v", view, ok)
	}
}
