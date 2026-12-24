package db

// API Key 加密落库（V4.0 9.1）：llm_profiles.api_key 只存 enc:v1: 密文。
// 主密钥来源：环境变量 ARTEX_MASTER_KEY（base64 32 字节或口令），
// 未设时在数据目录生成 0600 密钥文件（系统密钥库不可用时的本地兜底，
// 接口 SecretStore 可替换为 OS keyring 实现）。明文旧值读时兼容，
// 下次保存自动转密文；MigratePlaintextKeys 可批量迁移存量。

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

const encPrefix = "enc:v1:"

// SecretStore 系统密钥库接口（可注入 OS keyring 实现）。
type SecretStore interface {
	Get(name string) (string, error)
	Set(name, value string) error
}

// EnvSecretStore 环境变量密钥库（只读）。
type EnvSecretStore struct{}

func (EnvSecretStore) Get(name string) (string, error) { return os.Getenv(name), nil }
func (EnvSecretStore) Set(name, value string) error {
	return errors.New("db: 环境变量密钥库只读")
}

var (
	masterMu  sync.Mutex
	masterKey []byte
)

func loadMasterKey() ([]byte, error) {
	masterMu.Lock()
	defer masterMu.Unlock()
	if masterKey != nil {
		return masterKey, nil
	}
	if v := strings.TrimSpace(os.Getenv("ARTEX_MASTER_KEY")); v != "" {
		if raw, err := base64.StdEncoding.DecodeString(v); err == nil && len(raw) == 32 {
			masterKey = raw
			return masterKey, nil
		}
		h := sha256.Sum256([]byte(v))
		masterKey = h[:]
		return masterKey, nil
	}
	dir := os.Getenv("ARTEX_DATA_DIR")
	if dir == "" {
		home, _ := os.UserHomeDir()
		dir = filepath.Join(home, ".artex")
	}
	path := filepath.Join(dir, "master.key")
	if raw, err := os.ReadFile(path); err == nil {
		if key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(key) == 32 {
			masterKey = key
			return masterKey, nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, []byte(base64.StdEncoding.EncodeToString(key)), 0o600); err != nil {
		return nil, err
	}
	masterKey = key
	return masterKey, nil
}

// EncryptSecret 加密为 enc:v1: 形式；空值/已加密原样返回。
func EncryptSecret(plain string) (string, error) {
	if plain == "" || strings.HasPrefix(plain, encPrefix) {
		return plain, nil
	}
	if strings.HasPrefix(plain, "env:") {
		return plain, nil // 环境变量引用不落真实值
	}
	key, err := loadMasterKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	ct := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return encPrefix + base64.StdEncoding.EncodeToString(ct), nil
}

// DecryptSecret 解密；env:NAME 从环境变量取；旧明文原样返回（兼容存量）。
func DecryptSecret(stored string) (string, error) {
	if strings.HasPrefix(stored, "env:") {
		return os.Getenv(strings.TrimPrefix(stored, "env:")), nil
	}
	if !strings.HasPrefix(stored, encPrefix) {
		return stored, nil
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, encPrefix))
	if err != nil {
		return "", err
	}
	key, err := loadMasterKey()
	if err != nil {
		return "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(raw) < gcm.NonceSize() {
		return "", errors.New("db: 密文损坏")
	}
	pt, err := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
	if err != nil {
		return "", err
	}
	return string(pt), nil
}

// MigratePlaintextKeys 把 llm_profiles 存量明文 Key 批量转密文，返回条数。
func (d *DB) MigratePlaintextKeys() (int, error) {
	rows, err := d.Query(`SELECT id, COALESCE(api_key,'') FROM llm_profiles WHERE COALESCE(api_key,'') <> '' AND api_key NOT LIKE 'enc:v1:%' AND api_key NOT LIKE 'env:%'`)
	if err != nil {
		return 0, err
	}
	type row struct {
		id  int64
		key string
	}
	var list []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.key); err != nil {
			rows.Close()
			return 0, err
		}
		list = append(list, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, r := range list {
		enc, err := EncryptSecret(r.key)
		if err != nil {
			return 0, err
		}
		if _, err := d.Exec(`UPDATE llm_profiles SET api_key=$1 WHERE id=$2`, enc, r.id); err != nil {
			return 0, err
		}
	}
	return len(list), nil
}
