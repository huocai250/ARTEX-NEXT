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
	"fmt"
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
	"ARTEX_NEXT_QUOTA_LIMIT",
	"ARTEX_NEXT_TOOL_MAX_OUTPUT",
	"ARTEX_SANDBOX_MEMORY_MB",
	"ARTEX_SANDBOX_PIDS_LIMIT",
	"ARTEX_SANDBOX_SESSION_IDLE_MIN",
	"ARTEX_SANDBOX_SHM_MB",
	"ARTEX_SANDBOX_TMP_MB",
	"ARTEX_TOOL_TIMEOUT_S",
	"ARTEX_WORKER_CAPACITY",
}

var nonNegativeIntEnvVars = []string{
	"ARTEX_NEXT_EXEC_MAX_OUTPUT",
	"ARTEX_TOOL_MEMORY_LIMIT_MB",
	"ARTEX_TOOL_PIDS_LIMIT",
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
	add := func(name, problem string) {
		issues = append(issues, EnvIssue{Name: name, Problem: problem})
	}
	get := func(name string) (string, bool) {
		v := strings.TrimSpace(getenv(name))
		return v, v != ""
	}

	for _, name := range boolEnvVars {
		if v, ok := get(name); ok {
			if _, valid := ParseBoolValue(v); !valid {
				add(name, fmt.Sprintf("%q 不是布尔值（请用 on/off、true/false、1/0、yes/no），当前按默认值处理", v))
			}
		}
	}
	for _, name := range portEnvVars {
		if v, ok := get(name); ok && !validPortValue(v) {
			add(name, fmt.Sprintf("%q 不是有效端口（1-65535），当前按默认值处理", v))
		}
	}
	for _, name := range positiveIntEnvVars {
		if v, ok := get(name); ok {
			if n, err := strconv.Atoi(v); err != nil || n <= 0 {
				add(name, fmt.Sprintf("%q 不是正整数，当前按默认值处理", v))
			}
		}
	}
	for _, name := range nonNegativeIntEnvVars {
		if v, ok := get(name); ok {
			if n, err := strconv.Atoi(v); err != nil || n < 0 {
				add(name, fmt.Sprintf("%q 不是非负整数，当前按默认值处理", v))
			}
		}
	}
	for _, name := range addrEnvVars {
		if v, ok := get(name); ok {
			if _, port, err := net.SplitHostPort(v); err != nil || !validPortValue(port) {
				add(name, fmt.Sprintf("%q 不是 host:port 地址（端口 1-65535）", v))
			}
		}
	}
	for _, name := range urlEnvVars {
		if v, ok := get(name); ok {
			u, err := url.Parse(v)
			if err != nil || u.Scheme == "" || u.Host == "" {
				// No value echo: proxy URLs can carry credentials.
				add(name, "不是带 scheme 与 host 的完整 URL（如 https://host:port）")
			}
		}
	}
	for name, allowed := range enumEnvVars {
		if v, ok := get(name); ok {
			found := false
			for _, a := range allowed {
				if strings.EqualFold(v, a) {
					found = true
					break
				}
			}
			if !found {
				add(name, fmt.Sprintf("%q 不在可选值 %s 内，当前按默认值/原样处理", v, strings.Join(allowed, "/")))
			}
		}
	}
	// ARTEX_PG_DSN is a secret: validate shape only, never echo it.
	if v, ok := get("ARTEX_PG_DSN"); ok {
		if u, err := url.Parse(v); err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
			add("ARTEX_PG_DSN", "不是 postgres://… 形式的 DSN（值不回显），连接数据库时会失败")
		}
	}
	// ARTEX_WORKER_STALE_SECONDS: any integer (<=0 has documented meaning:
	// 0 = derive from run budget, negative = disable stale reaping).
	if v, ok := get("ARTEX_WORKER_STALE_SECONDS"); ok {
		if _, err := strconv.Atoi(v); err != nil {
			add("ARTEX_WORKER_STALE_SECONDS", fmt.Sprintf("%q 不是整数秒", v))
		}
	}
	// ARTEX_SANDBOX_CPUS accepts fractional CPUs ("1.5") in compose.
	if v, ok := get("ARTEX_SANDBOX_CPUS"); ok {
		if f, err := strconv.ParseFloat(v, 64); err != nil || f <= 0 {
			add("ARTEX_SANDBOX_CPUS", fmt.Sprintf("%q 不是正数（可为小数，如 1.5）", v))
		}
	}
	// ARTEX_SANDBOX_USER must be numeric uid:gid for the docker proxy.
	if v, ok := get("ARTEX_SANDBOX_USER"); ok {
		uid, gid, found := strings.Cut(v, ":")
		if !found || !isAllDigits(uid) || !isAllDigits(gid) {
			add("ARTEX_SANDBOX_USER", fmt.Sprintf("%q 不是数字 uid:gid（如 1000:1000）", v))
		}
	}

	sort.Slice(issues, func(i, j int) bool { return issues[i].Name < issues[j].Name })
	return issues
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
