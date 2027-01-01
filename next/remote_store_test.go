package next

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

type memoryRemoteVault struct {
	mu        sync.Mutex
	values    map[string]string
	setErr    error
	deleteErr error
}

func newMemoryRemoteVault() *memoryRemoteVault {
	return &memoryRemoteVault{values: make(map[string]string)}
}

func (v *memoryRemoteVault) Get(_ context.Context, name string) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	value, ok := v.values[name]
	if !ok {
		return "", ErrSecretNotFound
	}
	return value, nil
}

func (v *memoryRemoteVault) Set(_ context.Context, name, secret string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.setErr != nil {
		return v.setErr
	}
	v.values[name] = secret
	return nil
}

func (v *memoryRemoteVault) Delete(_ context.Context, name string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.deleteErr != nil {
		return v.deleteErr
	}
	if _, ok := v.values[name]; !ok {
		return ErrSecretNotFound
	}
	delete(v.values, name)
	return nil
}

func (v *memoryRemoteVault) count() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.values)
}

func readRemoteSnapshot(t *testing.T, path string) remoteStoreSnapshot {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read persisted remote sessions: %v", err)
	}
	var snap remoteStoreSnapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatalf("decode persisted remote sessions: %v", err)
	}
	return snap
}

func TestPersistentRemoteSessionSurvivesRestartAndResumesControl(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	path := filepath.Join(t.TempDir(), "next-state", "remote-sessions.json")
	vault := newMemoryRemoteVault()
	ctx := context.Background()

	first, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	registered, err := first.Register(ctx, RemoteRegistration{
		Name: "edge-php", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken, TaskID: "task-42",
	})
	if err != nil {
		t.Fatal(err)
	}
	if result, _, err := first.Run(ctx, registered.ID, RemoteAction{Action: "exec", Command: "whoami"}); err != nil {
		t.Fatal(err)
	} else if result["exit_code"] != int64(0) {
		t.Fatalf("unexpected exec result: %#v", result)
	}
	if vault.count() != 1 {
		t.Fatalf("vault entries=%d, want 1", vault.count())
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(remoteTestToken)) {
		t.Fatal("metadata file contains the remote transport token")
	}
	if bytes.Contains(raw, []byte("whoami")) || bytes.Contains(raw, []byte("output_text")) {
		t.Fatalf("metadata file contains command or output: %s", raw)
	}
	snap := readRemoteSnapshot(t, path)
	if snap.Version != remoteStoreVersion || len(snap.Sessions) != 1 || snap.Sessions[0].ID != registered.ID {
		t.Fatalf("unexpected persisted snapshot: %#v", snap)
	}

	// 模拟进程重启：同一路径、同一系统凭据库重新打开，不重新登记。
	second, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatalf("restore: %v", err)
	}
	restored := second.List()
	if len(restored) != 1 || restored[0].ID != registered.ID || restored[0].Name != "edge-php" {
		t.Fatalf("restored sessions mismatch: %#v", restored)
	}
	if restored[0].Online {
		t.Fatal("restored session must start offline until a real ping succeeds")
	}
	if restored[0].OS != "Linux-remote-fixture" || len(restored[0].RecentOperations) != 2 {
		t.Fatalf("restored metadata lost: %#v", restored[0])
	}
	before := fixture.requestCount()
	if _, _, err := second.Run(ctx, registered.ID, RemoteAction{Action: "exec", Command: "whoami"}); !errors.Is(err, ErrRemoteOffline) {
		t.Fatalf("offline restored session Run error=%v, want ErrRemoteOffline", err)
	}
	if fixture.requestCount() != before {
		t.Fatal("offline restored session reached the remote target")
	}
	pinged, err := second.Ping(ctx, registered.ID)
	if err != nil {
		t.Fatalf("ping restored session: %v", err)
	}
	if !pinged.Online || pinged.OS != "Linux-remote-fixture" {
		t.Fatalf("restored session did not become healthy after real ping: %#v", pinged)
	}
	result, afterExec, err := second.Run(ctx, registered.ID, RemoteAction{Action: "exec", Command: "whoami"})
	if err != nil {
		t.Fatalf("run on restored session: %v", err)
	}
	if result["exit_code"] != int64(0) || !afterExec.Online || afterExec.RecentOperations[0].Action != "exec" {
		t.Fatalf("restored session control result mismatch: result=%#v session=%#v", result, afterExec)
	}
	if fixture.requestCount() <= before {
		t.Fatal("restored session never reached the real fixture")
	}
	raw, _ = os.ReadFile(path)
	if bytes.Contains(raw, []byte(remoteTestToken)) || bytes.Contains(raw, []byte("whoami")) {
		t.Fatal("persisted state after resumed control leaked token or command")
	}
}

func TestPersistentRemoteSessionDisconnectAndDelete(t *testing.T) {
	_, srv := newRemoteFixture(t)
	path := filepath.Join(t.TempDir(), "remote-sessions.json")
	vault := newMemoryRemoteVault()
	ctx := context.Background()
	mgr, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	first, err := mgr.Register(ctx, RemoteRegistration{Name: "first-edge", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	second, err := mgr.Register(ctx, RemoteRegistration{Name: "second-edge", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := mgr.DisconnectChecked(first.ID); !ok || err != nil {
		t.Fatalf("disconnect persisted session: ok=%v err=%v", ok, err)
	}
	reopened, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	view, ok := reopened.Get(first.ID)
	if !ok || view.Online || view.LastError != "disconnected by operator" {
		t.Fatalf("disconnect state not restored: %#v ok=%v", view, ok)
	}
	if ok, err := reopened.DeleteChecked(ctx, first.ID); !ok || err != nil {
		t.Fatalf("delete restored session: ok=%v err=%v", ok, err)
	}
	if _, ok := reopened.Get(first.ID); ok {
		t.Fatal("deleted session remains in memory")
	}
	if _, err := vault.Get(ctx, remoteCredentialAccount(first.ID)); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("deleted session credential remains in vault: %v", err)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte(first.ID)) || bytes.Contains(raw, []byte("first-edge")) {
		t.Fatal("deleted session remains in metadata file")
	}
	reopenedAgain, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	if items := reopenedAgain.List(); len(items) != 1 || items[0].ID != second.ID || vault.count() != 1 {
		t.Fatalf("remaining session mismatch: sessions=%#v vault=%d", items, vault.count())
	}
	if ok, err := reopenedAgain.DeleteChecked(ctx, second.ID); !ok || err != nil {
		t.Fatalf("delete final session: ok=%v err=%v", ok, err)
	}
	if vault.count() != 0 {
		t.Fatalf("vault entries after deleting all sessions=%d", vault.count())
	}
	empty, err := OpenPersistentRemoteManager(path, vault)
	if err != nil || len(empty.List()) != 0 {
		t.Fatalf("empty persisted registry restore: sessions=%d err=%v", len(empty.List()), err)
	}
}

func TestPersistentRemoteSessionRegistrationRollsBack(t *testing.T) {
	fixture, srv := newRemoteFixture(t)
	path := filepath.Join(t.TempDir(), "remote-sessions.json")
	vault := newMemoryRemoteVault()
	mgr, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	fixture.setDown(true)
	if _, err := mgr.Register(context.Background(), RemoteRegistration{Name: "down", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken}); err == nil {
		t.Fatal("registration against a down target succeeded")
	}
	if len(mgr.List()) != 0 || vault.count() != 0 {
		t.Fatalf("failed registration leaked state: sessions=%d vault=%d", len(mgr.List()), vault.count())
	}
	snap := readRemoteSnapshot(t, path)
	if len(snap.Sessions) != 0 {
		t.Fatalf("failed registration persisted a session: %#v", snap.Sessions)
	}
	if mgr.PersistenceError() != nil {
		t.Fatalf("rollback left persistence error: %v", mgr.PersistenceError())
	}

	// 密钥库写入失败必须在真实网络 ping 之前终止登记。
	fixture.setDown(false)
	vault.setErr = errors.New("fixture vault write failed")
	before := fixture.requestCount()
	if _, err := mgr.Register(context.Background(), RemoteRegistration{Name: "vault-fail", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken}); err == nil {
		t.Fatal("registration succeeded despite vault write failure")
	}
	if fixture.requestCount() != before || len(mgr.List()) != 0 || vault.count() != 0 {
		t.Fatalf("vault failure was not rolled back: requests=%d->%d sessions=%d vault=%d", before, fixture.requestCount(), len(mgr.List()), vault.count())
	}
}

func TestPersistentRemoteSessionCorruptionAndMissingCredential(t *testing.T) {
	_, srv := newRemoteFixture(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "remote-sessions.json")
	vault := newMemoryRemoteVault()
	ctx := context.Background()
	if err := os.WriteFile(path, []byte(`{"version":1,"sessions":[`), 0o600); err != nil {
		t.Fatal(err)
	}
	if mgr, err := OpenPersistentRemoteManager(path, vault); err == nil || mgr != nil {
		t.Fatalf("corrupt metadata should fail closed: mgr=%v err=%v", mgr, err)
	}
	if err := os.WriteFile(path, []byte(`{"version":999,"sessions":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if mgr, err := OpenPersistentRemoteManager(path, vault); err == nil || mgr != nil {
		t.Fatalf("unsupported metadata version should fail: mgr=%v err=%v", mgr, err)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	mgr, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	registered, err := mgr.Register(ctx, RemoteRegistration{Name: "missing-key", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatal(err)
	}
	if err := vault.Delete(ctx, remoteCredentialAccount(registered.ID)); err != nil {
		t.Fatal(err)
	}
	partial, err := OpenPersistentRemoteManager(path, vault)
	if err == nil || partial == nil {
		t.Fatalf("missing credential should surface a partial restore: mgr=%v err=%v", partial, err)
	}
	view, ok := partial.Get(registered.ID)
	if !ok || view.Online || view.LastError == "" {
		t.Fatalf("missing credential should keep an offline recoverable record: %#v", view)
	}
	if ok, err := partial.DeleteChecked(ctx, registered.ID); !ok || err != nil {
		t.Fatalf("delete session with missing credential: ok=%v err=%v", ok, err)
	}
	if len(partial.List()) != 0 || vault.count() != 0 {
		t.Fatalf("missing-credential cleanup incomplete: sessions=%d vault=%d", len(partial.List()), vault.count())
	}
}
