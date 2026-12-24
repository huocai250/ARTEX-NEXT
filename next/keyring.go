// OS 系统密钥库实现（V4.0 9.1，第三轮中3）。作者：火柴(huocai250)，AGPL-3.0。
// 平台实现分文件：Windows Credential Manager（底层 DPAPI 加密，
// keyring_windows.go）、macOS Keychain（keyring_darwin.go）、Linux
// Secret Service（secret-tool，缺失时受保护文件兜底，keyring_linux.go）。
// 密钥只进系统密钥库/受保护文件，不落普通配置与数据库，不进日志。
package next

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrSecretNotFound 密钥库中无此条目。
var ErrSecretNotFound = errors.New("next: 系统密钥库中无此密钥")

// ErrKeyringUnavailable 当前平台/环境无可用系统密钥库。
var ErrKeyringUnavailable = errors.New("next: 系统密钥库不可用")

var secretAccountPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._\-]{0,127}$`)

// OSKeyring 系统密钥库 SecretStore 实现（Get/Set/Delete）。
// Service 为密钥库中的服务名，默认 "artex-next"。
type OSKeyring struct {
	Service string
}

func (k OSKeyring) service() string {
	if strings.TrimSpace(k.Service) != "" {
		return k.Service
	}
	return "artex-next"
}

func validSecretAccount(name string) error {
	if !secretAccountPattern.MatchString(name) {
		return fmt.Errorf("next: 密钥名 %q 无效（字母数字开头，允许 ._-，最长 128）", name)
	}
	return nil
}

// Get 读取密钥；不存在返回 ErrSecretNotFound，平台不可用返回
// ErrKeyringUnavailable（均可 errors.Is 判定）。
func (k OSKeyring) Get(ctx context.Context, name string) (string, error) {
	if err := validSecretAccount(name); err != nil {
		return "", err
	}
	return keyringGet(ctx, k.service(), name)
}

// Set 写入/更新密钥。
func (k OSKeyring) Set(ctx context.Context, name, secret string) error {
	if err := validSecretAccount(name); err != nil {
		return err
	}
	if secret == "" {
		return errors.New("next: 密钥不能为空")
	}
	return keyringSet(ctx, k.service(), name, secret)
}

// Delete 删除密钥；不存在返回 ErrSecretNotFound。
func (k OSKeyring) Delete(ctx context.Context, name string) error {
	if err := validSecretAccount(name); err != nil {
		return err
	}
	return keyringDelete(ctx, k.service(), name)
}

// DefaultSecretStore 生产默认密钥库（OS 实现）。
func DefaultSecretStore() SecretStore { return OSKeyring{} }

// canonicalSecretRef 把 api_key_env/auth_env/请求头引用归一为
// "env:NAME" 或 "keyring:NAME"；裸名视为环境变量名。空返回 ""。
func canonicalSecretRef(ref string) string {
	ref = strings.TrimSpace(ref)
	switch {
	case ref == "":
		return ""
	case strings.HasPrefix(ref, "env:"), strings.HasPrefix(ref, "keyring:"), strings.HasPrefix(ref, "profile:"):
		return ref
	default:
		return "env:" + ref
	}
}

// validSecretRef 校验引用形态：裸环境变量名、env:NAME、keyring:NAME。
func validSecretRef(ref string) bool {
	c := canonicalSecretRef(ref)
	if c == "" {
		return false
	}
	name := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(c, "env:"), "keyring:"), "profile:")
	if strings.HasPrefix(c, "profile:") {
		// profile:<id> 引用系统「模型接入」llm_profiles 的 Key（统一数据源，
		// Key 只存一份在 llm_profiles，NEXT 配置只存引用）。
		for _, r := range name {
			if r < '0' || r > '9' {
				return false
			}
		}
		return name != ""
	}
	if strings.HasPrefix(c, "keyring:") {
		return secretAccountPattern.MatchString(name)
	}
	return envNamePattern.MatchString(name)
}

// resolveSecretRefValue 解析引用为真实密钥（只进请求头，不落日志）。
// 解析失败返回空串，调用方按无鉴权/认证失败如实呈现，不编造。
func resolveSecretRefValue(ctx context.Context, ref string) string {
	if strings.TrimSpace(ref) == "" {
		return ""
	}
	v, err := ResolveSecretRef(ctx, ref, DefaultSecretStore())
	if err != nil {
		return ""
	}
	return v
}
