//go:build !windows && !darwin && !linux

// 其它平台无系统密钥库实现：明确 unavailable，请用环境变量引用。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"fmt"
)

func keyringGet(_ context.Context, _, account string) (string, error) {
	return "", fmt.Errorf("%w: 当前平台无密钥库实现（%s），请用环境变量引用",
		ErrKeyringUnavailable, account)
}

func keyringSet(_ context.Context, _, _ string, _ string) error {
	return fmt.Errorf("%w: 当前平台无密钥库实现，请用环境变量引用", ErrKeyringUnavailable)
}

func keyringDelete(_ context.Context, _, _ string) error {
	return fmt.Errorf("%w: 当前平台无密钥库实现，请用环境变量引用", ErrKeyringUnavailable)
}
