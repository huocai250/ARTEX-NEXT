//go:build windows

package next

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestRemoteOSKeyringPersistenceSmoke 是可选的 Windows 真实凭据管理器冒烟测试，
// 会临时写入当前用户的 Credential Manager，并在结束时删除。默认跳过，避免普通
// 单元测试改动开发机凭据库；设置 ARTEX_REMOTE_KEYRING_SMOKE=1 后执行。
func TestRemoteOSKeyringPersistenceSmoke(t *testing.T) {
	if os.Getenv("ARTEX_REMOTE_KEYRING_SMOKE") != "1" {
		t.Skip("set ARTEX_REMOTE_KEYRING_SMOKE=1 to exercise Windows Credential Manager")
	}
	fixture, srv := newRemoteFixture(t)
	vault := &OSKeyring{Service: fmt.Sprintf("artex-next-remote-smoke-%d", time.Now().UnixNano())}
	path := filepath.Join(t.TempDir(), "remote-sessions.json")
	ctx := context.Background()
	first, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatal(err)
	}
	session, err := first.Register(ctx, RemoteRegistration{Name: "dpapi-smoke", Target: srv.URL + "/art_fixture.jsp", Token: remoteTestToken})
	if err != nil {
		t.Fatalf("register with Windows Credential Manager: %v", err)
	}
	t.Cleanup(func() {
		_, _ = first.DeleteChecked(context.Background(), session.ID)
	})
	second, err := OpenPersistentRemoteManager(path, vault)
	if err != nil {
		t.Fatalf("restore with Windows Credential Manager: %v", err)
	}
	if _, err := second.Ping(ctx, session.ID); err != nil {
		t.Fatalf("ping using restored DPAPI credential: %v", err)
	}
	result, _, err := second.Run(ctx, session.ID, RemoteAction{Action: "exec", Command: "whoami"})
	if err != nil || result["exit_code"] != int64(0) {
		t.Fatalf("run using restored DPAPI credential: result=%#v err=%v", result, err)
	}
	if fixture.requestCount() < 3 {
		t.Fatalf("expected real register/ping/run requests, got %d", fixture.requestCount())
	}
	if ok, err := second.DeleteChecked(ctx, session.ID); !ok || err != nil {
		t.Fatalf("delete DPAPI credential: ok=%v err=%v", ok, err)
	}
	if _, err := vault.Get(ctx, remoteCredentialAccount(session.ID)); !errors.Is(err, ErrSecretNotFound) {
		t.Fatalf("DPAPI credential remains after delete: %v", err)
	}
}
