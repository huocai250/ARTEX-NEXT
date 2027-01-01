package config

// Startup environment validation.
//
// Individual readers already fall back to documented defaults for values
// they cannot parse (see envparse.go), which keeps a typo from being fatal
// but also lets it hide until the affected subsystem misbehaves hours
// later. ValidateEnv walks the typed variables once at startup and reports
// every malformed one up front, aggregated, so the operator sees the full
// list in the boot log instead of discovering them one by one.
//
// It is advisory by design: it never changes a value, never blocks a
// subsystem, and secret values are never echoed (only the variable name
// and the expected shape). Callers log the issues as warnings; the existing
// per-reader fallbacks remain the behaviour.

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
)

// EnvIssue is one malformed environment variable found by ValidateEnv.
type EnvIssue struct {
	Name    string // variable name, e.g. ARTEX_PORT
	Problem string // what is wrong and the expected shape; never the secret value
}

func (i EnvIssue) String() string { return i.Name + ": " + i.Problem }

// boolEnvVars are read through the unified boolean dialect
// (on/off/true/false/1/0/yes/no). Keep in step with env_registry.go
// entries whose readers use BoolFromEnv/ParseBoolValue.
var boolEnvVars = []string{
	"ARTEX_EMERGENCY_STOP",
	"ARTEX_GATEWAY_APPLY_IPTABLES",
	"ARTEX_LLM_STREAM",
	"ARTEX_LOG_HTTP",
	"ARTEX_NEXT_AUTO_PIPELINE",
	"ARTEX_NEXT_DISCOVERY",
	"ARTEX_NEXT_EGRESS",
	"ARTEX_NEXT_EGRESS_ALLOW_PRIVATE",
	"ARTEX_NEXT_EGRESS_SNI",
	"ARTEX_NEXT_EGRESS_WAF",
	"ARTEX_NEXT_FOLLOWUP",
	"ARTEX_NEXT_MIGRATIONS",
	"ARTEX_NEXT_PROBE",
	"ARTEX_NEXT_SESSION",
	"ARTEX_NEXT_TOOL_EXEC",
	"ARTEX_NOTIFY_ALLOW_LOCAL",
	"ARTEX_PROXY_BLOCK_PRIVATE",
	"ARTEX_REPEATER_ALLOW_LOCAL",
	"ARTEX_SANDBOX_ALLOW_NET_RAW",
	"ARTEX_SANDBOX_AUTO_STOP",
	"ARTEX_SANDBOX_REQUIRE_DOCKER",
	"ARTEX_SANDBOX_TRANSPARENT",
}

// portEnvVars must be decimal TCP/UDP ports in 1..65535 when set.
var portEnvVars = []string{
	"ARTEX_GATEWAY_ADMIN_PORT",
	"ARTEX_GATEWAY_DNS_PORT",
	"ARTEX_GATEWAY_MITM_PORT",
	"ARTEX_GATEWAY_TCP_PORT",
	"ARTEX_GATEWAY_UDP_PORT",
	"ARTEX_PORT",
	"POSTGRES_PORT",
}

// positiveIntEnvVars must be positive integers when set (0 would disable or
// break the subsystem in ways its reader does not document). Variables
// whose reader documents 0 as "off" (ARTEX_TOOL_MEMORY_LIMIT_MB,
// ARTEX_TOOL_PIDS_LIMIT) live in nonNegativeIntEnvVars instead.
var positiveIntEnvVars = []string{
	"ARTEX_BTW_MAX_OUTPUT_TOKENS",
	"ARTEX_GATEWAY_DIAL_TIMEOUT_S",
	"ARTEX_NEXT_DISCOVERY_MAX_HOSTS",
	"ARTEX_NEXT_FOLLOWUP_MAX_DEPTH",
	"ARTEX_NEXT_MAX_ADVICE",
	"ARTEX_NEXT_MAX_ASSETS",
	"ARTEX_NEXT_MAX_FOLLOWUP_PER_RUN",
	"ARTEX_NEXT_BUDGET_BALANCED_TOKENS",
	"ARTEX_NEXT_BUDGET_SAVER_TOKENS",
	"ARTEX_NEXT_QUOTA_LIMIT",
	"ARTEX_NEXT_TOOL_MAX_OUTPUT",
	"ARTEX_SANDBOX_MEMORY_MB",
	"ARTEX_SANDBOX_PIDS_LIMIT",
	"ARTEX_SANDBOX_SESSION_IDLE_MIN",
	"ARTEX_SANDBOX_SHM_MB",
	"ARTEX_SANDBOX_TMP_MB",
	"ARTEX_SLOW_REQUEST_MS",
	"ARTEX_TOOL_TIMEOUT_S",
	"ARTEX_WORKER_CAPACITY",
}

var nonNegativeIntEnvVars = []string{
	"ARTEX_NEXT_EXEC_MAX_OUTPUT",
	"ARTEX_TOOL_MEMORY_LIMIT_MB",
	"ARTEX_TOOL_PIDS_LIMIT",
	"ARTEX_NEXT_BUDGET_SAVER_OUTPUT",
	"ARTEX_NEXT_BUDGET_BALANCED_OUTPUT",
}

var nonNegativeFloatEnvVars = []string{
	"ARTEX_NEXT_BUDGET_SAVER_COST",
	"ARTEX_NEXT_BUDGET_BALANCED_COST",
}

// addrEnvVars must be host:port when set.
var addrEnvVars = []string{
	"ARTEX_DOCKER_PROXY_LISTEN",
	"ARTEX_EMBEDDED_TRANSPARENT_DNS",
	"ARTEX_EMBEDDED_TRANSPARENT_TCP",
	"ARTEX_EMBEDDED_TRANSPARENT_UDP",
	"ARTEX_GATEWAY_MITM_ADDR",
	"ARTEX_NEXT_EGRESS_ADDR",
	"ARTEX_WORKER_ADDR",
}

// urlEnvVars must parse as absolute URLs with a host when set. Values may
// embed credentials (proxy URLs), so problems never echo the value.
var urlEnvVars = []string{
	"ARTEX_CLUSTER_CONTROL_URL",
	"ARTEX_GATEWAY_CONTROL_URL",
	"ARTEX_LLM_BASE_URL",
	"ARTEX_LLM_PROXY",
	"FOFA_API_URL",
	"ARTEX_NEXT_EGRESS_UPSTREAM",
	"ARTEX_NEXT_LLM_BASE_URL",
	"ARTEX_SANDBOX_PROXY_URL",
}

// enumEnvVars maps a variable to its accepted values (case-insensitive).
// Only variables whose reader truly branches on a closed set are listed;
// free-form values (models, providers, paths) are not second-guessed.
var enumEnvVars = map[string][]string{
	"ARTEX_GATEWAY_MODE":        {"tun", "redirect"},
	"ARTEX_NEXT_EXECUTION_MODE": {"approval", "scoped_auto"},
	"ARTEX_LOG_FORMAT":          {"json", "text"},
	"ARTEX_LOG_OUTPUT":          {"stderr", "log"},
	"ARTEX_SANDBOX_MODE":        {"docker", "local"},
	"POSTGRES_SSLMODE":          {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"},
}

// ValidateEnv checks the process environment; see ValidateEnvFrom.
func ValidateEnv() []EnvIssue { return ValidateEnvFrom(os.Getenv) }

// ValidateEnvFrom reports every set-but-malformed typed variable, sorted by
// name. Unset/empty variables are fine (defaults apply). getenv is injected
// for tests.
func ValidateEnvFrom(getenv func(string) string) []EnvIssue {
	var issues []EnvIssue
	for _, name := range typedEnvNames() {
		v := strings.TrimSpace(getenv(name))
		if v == "" {
			continue
		}
		if problem := ValidateEnvValue(name, v); problem != "" {
			issues = append(issues, EnvIssue{Name: name, Problem: problem})
		}
	}

	sort.Slice(issues, func(i, j int) bool { return issues[i].Name < issues[j].Name })
	return issues
}

// ValidateEnvValue validates one typed variable using the same rules as the
// startup audit. Unknown/free-form names and empty values are valid. Problems
// are safe to show to an authenticated operator and never include the value.
func ValidateEnvValue(name, raw string) string {
	v := strings.TrimSpace(raw)
	if v == "" {
		return ""
	}
	if containsRuntimeName(boolEnvVars, name) {
		if _, valid := ParseBoolValue(v); !valid {
			return "不是布尔值（请用 on/off、true/false、1/0、yes/no），运行时会按默认值处理"
		}
		return ""
	}
	if containsRuntimeName(portEnvVars, name) {
		if !validPortValue(v) {
			return "不是有效端口（1-65535），运行时会按默认值处理"
		}
		return ""
	}
	if containsRuntimeName(positiveIntEnvVars, name) {
		if n, err := strconv.Atoi(v); err != nil || n <= 0 {
			return "不是正整数，运行时会按默认值处理"
		}
		return ""
	}
	if containsRuntimeName(nonNegativeIntEnvVars, name) {
		if n, err := strconv.Atoi(v); err != nil || n < 0 {
			return "不是非负整数（0 表示关闭），运行时会按默认值处理"
		}
		return ""
	}
	if containsRuntimeName(nonNegativeFloatEnvVars, name) {
		if f, err := strconv.ParseFloat(v, 64); err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f < 0 {
			return "不是有限的非负数（不能为负、NaN 或无穷大）"
		}
		return ""
	}
	if containsRuntimeName(addrEnvVars, name) {
		if _, port, err := net.SplitHostPort(v); err != nil || !validPortValue(port) {
			return "不是 host:port 地址（端口 1-65535）"
		}
		return ""
	}
	if containsRuntimeName(urlEnvVars, name) {
		u, err := url.Parse(v)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return "不是带 scheme 与 host 的完整 URL（如 https://host:port）"
		}
		return ""
	}
	if allowed, ok := enumEnvVars[name]; ok {
		for _, a := range allowed {
			if strings.EqualFold(v, a) {
				return ""
			}
		}
		return fmt.Sprintf("不在可选值 %s 内", strings.Join(allowed, "/"))
	}
	switch name {
	case "ARTEX_PG_DSN":
		if u, err := url.Parse(v); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
			return "不是 postgres://… 形式的 DSN（值不回显）"
		}
	case "ARTEX_WORKER_STALE_SECONDS":
		// Any integer: 0 derives from the run budget; negative disables stale reaping.
		if _, err := strconv.Atoi(v); err != nil {
			return "不是整数秒"
		}
	case "ARTEX_SANDBOX_CPUS":
		if f, err := strconv.ParseFloat(v, 64); err != nil || math.IsNaN(f) || math.IsInf(f, 0) || f <= 0 {
			return "不是正数（可为小数，如 1.5）"
		}
	case "ARTEX_LOG_LEVEL":
		lower := strings.ToLower(v)
		switch lower {
		case "debug", "info", "warn", "warning", "error":
			return ""
		}
		if _, err := strconv.Atoi(v); err != nil {
			return "不是日志级别（debug/info/warn/error，或整数级别）"
		}
	case "ARTEX_MODEL_PRICES_JSON":
		if problem := validateModelPricesJSON(v); problem != "" {
			return problem
		}
	case "ARTEX_SANDBOX_USER":
		uid, gid, found := strings.Cut(v, ":")
		if !found || !isAllDigits(uid) || !isAllDigits(gid) {
			return "不是数字 uid:gid（如 1000:1000）"
		}
	}
	return ""
}

func typedEnvNames() []string {
	names := make([]string, 0, 64)
	names = append(names, boolEnvVars...)
	names = append(names, portEnvVars...)
	names = append(names, positiveIntEnvVars...)
	names = append(names, nonNegativeIntEnvVars...)
	names = append(names, nonNegativeFloatEnvVars...)
	names = append(names, addrEnvVars...)
	names = append(names, urlEnvVars...)
	for name := range enumEnvVars {
		names = append(names, name)
	}
	names = append(names, "ARTEX_PG_DSN", "ARTEX_WORKER_STALE_SECONDS", "ARTEX_SANDBOX_CPUS", "ARTEX_SANDBOX_USER", "ARTEX_LOG_LEVEL", "ARTEX_MODEL_PRICES_JSON")
	return names
}

// validateModelPricesJSON mirrors observability.ModelPrice so the settings
// center can reject a table that would otherwise turn into negative spend or
// unpriced models only after a restart. Unknown fields are rejected to catch
// typos such as output_per_token.
func validateModelPricesJSON(raw string) string {
	type price struct {
		Input      float64 `json:"input_per_million"`
		Output     float64 `json:"output_per_million"`
		CacheRead  float64 `json:"cache_read_per_million"`
		CacheWrite float64 `json:"cache_write_per_million"`
	}
	var models map[string]price
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&models); err != nil || models == nil {
		return "不是有效的模型价格 JSON 对象（键为模型名，值为每百万 Token 价格）"
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return "模型价格 JSON 后包含多余内容"
	}
	for model, p := range models {
		if strings.TrimSpace(model) == "" {
			return "模型名称不能为空"
		}
		for _, value := range []float64{p.Input, p.Output, p.CacheRead, p.CacheWrite} {
			if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
				return "模型价格必须是有限的非负数（单位为每百万 Token）"
			}
		}
	}
	return ""
}

func containsRuntimeName(names []string, name string) bool {
	for _, candidate := range names {
		if candidate == name {
			return true
		}
	}
	return false
}

func validPortValue(s string) bool {
	n, err := strconv.Atoi(s)
	return err == nil && n >= 1 && n <= 65535 && isAllDigits(s)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
