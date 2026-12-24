//go:build darwin

// macOS 密钥库：Keychain，经系统 /usr/bin/security 读写 generic
// password（V4.0 9.1 macOS Keychain）。作者：火柴(huocai250)，AGPL-3.0。
// 写入走 `security -i` 交互模式经 stdin 传命令，密钥不进进程 argv
// （ps 不可见）；密钥含引号/换行时退回 argv 形式（security CLI 限制，
// 仍只在本机进程间传递，不落日志）。
package next

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const securityBin = "/usr/bin/security"

func runSecurity(ctx context.Context, stdin string, args ...string) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, securityBin, args...)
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
	out, err := runSecurity(ctx, "", "find-generic-password",
		"-s", service, "-a", account, "-w")
	if err != nil {
		if strings.Contains(err.Error(), "could not be found") ||
			strings.Contains(err.Error(), "SecKeychainSearchCopyNext") {
			return "", fmt.Errorf("%w: %s", ErrSecretNotFound, account)
		}
		return "", fmt.Errorf("%w: %v", ErrKeyringUnavailable, err)
	}
	return strings.TrimSuffix(out, "\n"), nil
}

func keyringSet(ctx context.Context, service, account, secret string) error {
	// -U 更新已存在条目。优先 stdin 交互模式避免密钥进 argv。
	if !strings.ContainsAny(secret, "\"'\\\n\r") &&
		!strings.ContainsAny(service+account, "\"'\\\n\r ") {
		line := fmt.Sprintf("add-generic-password -U -s %s -a %s -w \"%s\"\n",
			service, account, secret)
		if _, err := runSecurity(ctx, line, "-i"); err == nil {
			return nil
		}
		// 交互模式失败退回 argv 形式再试一次，如实报错不假装成功。
	}
	if _, err := runSecurity(ctx, "", "add-generic-password", "-U",
		"-s", service, "-a", account, "-w", secret); err != nil {
		return fmt.Errorf("%w: %v", ErrKeyringUnavailable, err)
	}
	return nil
}

func keyringDelete(ctx context.Context, service, account string) error {
	if _, err := runSecurity(ctx, "", "delete-generic-password",
		"-s", service, "-a", account); err != nil {
		if strings.Contains(err.Error(), "could not be found") {
			return fmt.Errorf("%w: %s", ErrSecretNotFound, account)
		}
		return fmt.Errorf("%w: %v", ErrKeyringUnavailable, err)
	}
	return nil
}
