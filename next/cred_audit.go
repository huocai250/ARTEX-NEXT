// 第四轮中低：凭据审计模式扩充。作者：火柴(huocai250)，AGPL-3.0。
// 私钥块/AWS/Bearer/URL basic auth/连接字符串/.env 形态/哈希/
// JWT/GitHub/Slack 令牌，一行多命中；只报位置/类型不回显明文。
package next

import "regexp"

var credAuditPatterns = []struct {
	Kind string
	Re   *regexp.Regexp
}{
	{"private-key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----`)},
	{"aws-access-key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{"github-token", regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b`)},
	{"slack-token", regexp.MustCompile(`\bxox[baprs]-[A-Za-z0-9-]{10,}\b`)},
	{"bearer-token", regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._\-]{16,}`)},
	{"jwt", regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\b`)},
	{"basic-auth-url", regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.\-]*://[^\s/:@]+:[^\s/@]+@`)},
	{"connection-string", regexp.MustCompile(`(?i)\b(?:Server|Data Source|Host)\s*=[^;\n]+;[^;\n]*(?:Password|Pwd)\s*=\s*[^;\s]+`)},
	{"password-hash", regexp.MustCompile(`\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}|\$6\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{43,}|\$1\$[./A-Za-z0-9]+\$[./A-Za-z0-9]{22}`)},
	{"env-secret", regexp.MustCompile(`(?m)^\s*(?:export\s+)?[A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL)[A-Z0-9_]*\s*=\s*\S+`)},
	{"assignment", credPattern},
}
