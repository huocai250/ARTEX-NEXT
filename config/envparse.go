package config

// Unified environment-variable value parsing (audit batch 3, items 39-42).
//
// One boolean dialect everywhere: on/true/1/yes = true,
// off/false/0/no = false (case-insensitive, surrounding space ignored).
// Anything else is invalid: callers fall back to their documented default
// and a warning is logged (once per key+value) instead of silently
// guessing — previously e.g. ARTEX_GATEWAY_APPLY_IPTABLES=on silently did
// not apply iptables and ARTEX_EMERGENCY_STOP=yes silently did nothing.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"sort"
	"strings"
	"sync"
)

// ParseBoolValue parses the unified boolean dialect. ok=false means the
// value is neither a recognised true nor false spelling (empty counts as
// unset: ok=false, and callers use their default without warning).
func ParseBoolValue(v string) (val bool, ok bool) {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "on", "true", "1", "yes":
		return true, true
	case "off", "false", "0", "no":
		return false, true
	}
	return false, false
}

var invalidEnvWarned sync.Map // "key\x00value" -> struct{}

// WarnInvalidEnv logs (once per key+value) that an env value was not
// understood and what fallback is in effect, so a typo is visible in the
// startup log instead of silently changing behaviour. Never pass secret
// values here; this is for switches/numbers/ports only.
func WarnInvalidEnv(key, raw, fallback string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	if _, dup := invalidEnvWarned.LoadOrStore(key+"\x00"+raw, struct{}{}); dup {
		return
	}
	log.Printf("[config] 警告: 环境变量 %s=%q 无法识别，已按 %s 处理（布尔值请用 on/off、true/false、1/0、yes/no）", key, raw, fallback)
}

// BoolFromEnv reads key in the unified dialect; unset/invalid -> def
// (invalid also warns).
func BoolFromEnv(key string, def bool) bool {
	raw := os.Getenv(key)
	if strings.TrimSpace(raw) == "" {
		return def
	}
	if v, ok := ParseBoolValue(raw); ok {
		return v
	}
	WarnInvalidEnv(key, raw, fmt.Sprintf("默认值 %v", def))
	return def
}

// BoolValueOr parses an already-read value in the unified dialect;
// unset/invalid -> def (invalid also warns under key).
func BoolValueOr(key, raw string, def bool) bool {
	if strings.TrimSpace(raw) == "" {
		return def
	}
	if v, ok := ParseBoolValue(raw); ok {
		return v
	}
	WarnInvalidEnv(key, raw, fmt.Sprintf("默认值 %v", def))
	return def
}

// FileWarnings reports config-file problems that Load() tolerates or that
// environment overrides may short-circuit: unreadable files, malformed JSON,
// a non-object document, unknown/misspelled fields, and known fields with
// the wrong JSON type. It never fails: startup logs these as prominent
// warnings and continues only where env/defaults make that safe. A present
// but broken file is never silently treated as a valid empty config.
func FileWarnings() []string {
	path := Path()
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil // missing file is a documented, non-error state
		}
		return []string{fmt.Sprintf("配置文件 %s 无法读取（%v）；请检查权限/路径。若已用环境变量 ARTEX_PG_DSN 与 ARTEX_SKILL_DIR 同时覆盖，文件内容不会生效，但仍应修正或删除", path, err)}
	}
	if len(strings.TrimSpace(string(b))) == 0 {
		return nil
	}
	var top map[string]json.RawMessage
	if err := json.Unmarshal(b, &top); err != nil {
		return []string{fmt.Sprintf("配置文件 %s JSON 格式错误（%v）；若已用环境变量 ARTEX_PG_DSN 与 ARTEX_SKILL_DIR 同时覆盖，文件内容不会生效，请修正或删除；否则启动会失败", path, err)}
	}
	if top == nil {
		return []string{fmt.Sprintf("配置文件 %s 顶层必须是 JSON 对象，不能是 null/数组/标量；请修正或删除", path)}
	}
	var warns []string
	knownTop := map[string]bool{"database": true, "skill_dir": true}
	for k := range top {
		if !knownTop[k] {
			warns = append(warns, fmt.Sprintf("配置文件 %s 含未知字段 %q（拼错？已知字段: database, skill_dir），该字段会被忽略", path, k))
		}
	}
	if raw, ok := top["skill_dir"]; ok && string(bytes.TrimSpace(raw)) != "null" {
		var skillDir string
		if err := json.Unmarshal(raw, &skillDir); err != nil {
			warns = append(warns, fmt.Sprintf("配置文件 %s 的 skill_dir 必须是字符串（当前 %s），会被忽略/导致启动失败", path, bytes.TrimSpace(raw)))
		}
	}
	if raw, ok := top["database"]; ok && string(bytes.TrimSpace(raw)) != "null" {
		var db map[string]json.RawMessage
		if err := json.Unmarshal(raw, &db); err != nil || db == nil {
			warns = append(warns, fmt.Sprintf("配置文件 %s 的 database 必须是对象，会被忽略/导致启动失败（不回显原值，避免 DSN/密码进日志）", path))
		} else {
			knownDB := map[string]bool{"dsn": true, "host": true, "port": true, "user": true, "password": true, "dbname": true, "sslmode": true}
			for k := range db {
				if !knownDB[k] {
					warns = append(warns, fmt.Sprintf("配置文件 %s 的 database 含未知字段 %q（拼错？），该字段会被忽略", path, k))
				}
			}
			for _, field := range []string{"dsn", "host", "user", "password", "dbname", "sslmode"} {
				rawField, ok := db[field]
				if !ok || string(bytes.TrimSpace(rawField)) == "null" {
					continue
				}
				var value string
				if err := json.Unmarshal(rawField, &value); err != nil {
					// Do not echo the value: password/dsn may be secrets.
					warns = append(warns, fmt.Sprintf("配置文件 %s 的 database.%s 必须是字符串，会被忽略/导致启动失败", path, field))
				}
			}
			if rawPort, ok := db["port"]; ok && string(bytes.TrimSpace(rawPort)) != "null" {
				var port int
				if err := json.Unmarshal(rawPort, &port); err != nil || port < 0 || port > 65535 {
					warns = append(warns, fmt.Sprintf("配置文件 %s 的 database.port=%s 不是有效端口（0 或 1-65535，0 表示默认 5432），连接会失败", path, bytes.TrimSpace(rawPort)))
				}
			}
		}
	}
	sort.Strings(warns)
	return warns
}
