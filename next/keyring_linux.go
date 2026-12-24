//go:build linux

// Linux 密钥库：Secret Service（libsecret 的 secret-tool，属性
// service/account 定位条目）；secret-tool 不存在（无桌面密钥环的
// 服务器常见）时按 V4.0 9.1 退回受保护文件：
// $ARTEX_NEXT_SECRET_FILE 或 $XDG_CONFIG_HOME/artex-next/secrets.json
// （目录 0700、文件 0600）。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

func secretToolPath() (string, bool) {
	p, err := exec.LookPath("secret-tool")
	return p, err == nil
}

func runSecretTool(ctx context.Context, stdin string, args ...string) (string, error) {
	bin, ok := secretToolPath()
	if !ok {
		return "", ErrKeyringUnavailable
	}
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var out, errBuf bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%v: %s", err, strings.TrimSpace(errBuf.String()))
	}
	return out.String(), nil
}

func keyringGet(ctx context.Context, service, account string) (string, error) {
	if _, ok := secretToolPath(); ok {
		out, err := runSecretTool(ctx, "", "lookup", "service", service, "account", account)
		if err != nil {
			// secret-tool lookup 未找到时退出码非 0 且无输出。
			return "", fmt.Errorf("%w: %s", ErrSecretNotFound, account)
		}
		if v := strings.TrimSuffix(out, "\n"); v != "" {
			return v, nil
		}
		return "", fmt.Errorf("%w: %s", ErrSecretNotFound, account)
	}
	return fileSecretGet(service, account)
}

func keyringSet(ctx context.Context, service, account, secret string) error {
	if _, ok := secretToolPath(); ok {
		// 密钥经 stdin 传入，不进 argv。
		_, err := runSecretTool(ctx, secret, "store",
			"--label="+service+"/"+account, "service", service, "account", account)
		if err != nil {
			return fmt.Errorf("%w: secret-tool store: %v", ErrKeyringUnavailable, err)
		}
		return nil
	}
	return fileSecretSet(service, account, secret)
}

func keyringDelete(ctx context.Context, service, account string) error {
	if _, ok := secretToolPath(); ok {
		if _, err := runSecretTool(ctx, "", "clear",
			"service", service, "account", account); err != nil {
			return fmt.Errorf("%w: secret-tool clear: %v", ErrKeyringUnavailable, err)
		}
		return nil
	}
	return fileSecretDelete(service, account)
}

// --- 受保护文件兜底（V4.0 9.1 允许） ---

var fileSecretMu sync.Mutex

func secretFilePath() string {
	if p := strings.TrimSpace(os.Getenv("ARTEX_NEXT_SECRET_FILE")); p != "" {
		return p
	}
	base := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME"))
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return ""
		}
		base = filepath.Join(home, ".config")
	}
	return filepath.Join(base, "artex-next", "secrets.json")
}

func loadSecretFile() (map[string]string, error) {
	path := secretFilePath()
	if path == "" {
		return nil, fmt.Errorf("%w: 无 HOME 且未设 ARTEX_NEXT_SECRET_FILE", ErrKeyringUnavailable)
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	if len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("next: 密钥文件损坏: %w", err)
		}
	}
	return m, nil
}

func saveSecretFile(m map[string]string) error {
	path := secretFilePath()
	if path == "" {
		return fmt.Errorf("%w: 无 HOME 且未设 ARTEX_NEXT_SECRET_FILE", ErrKeyringUnavailable)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

func fileSecretGet(service, account string) (string, error) {
	fileSecretMu.Lock()
	defer fileSecretMu.Unlock()
	m, err := loadSecretFile()
	if err != nil {
		return "", err
	}
	v, ok := m[service+"/"+account]
	if !ok || v == "" {
		return "", fmt.Errorf("%w: %s", ErrSecretNotFound, account)
	}
	return v, nil
}

func fileSecretSet(service, account, secret string) error {
	fileSecretMu.Lock()
	defer fileSecretMu.Unlock()
	m, err := loadSecretFile()
	if err != nil {
		return err
	}
	m[service+"/"+account] = secret
	return saveSecretFile(m)
}

func fileSecretDelete(service, account string) error {
	fileSecretMu.Lock()
	defer fileSecretMu.Unlock()
	m, err := loadSecretFile()
	if err != nil {
		return err
	}
	if _, ok := m[service+"/"+account]; !ok {
		return fmt.Errorf("%w: %s", ErrSecretNotFound, account)
	}
	delete(m, service+"/"+account)
	return saveSecretFile(m)
}
