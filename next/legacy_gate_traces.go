// 第四轮修复 H4+H2：旧路径门收窄与 curl/wget 重定向/DNS 复查。
// 作者：火柴(huocai250)，AGPL-3.0。
// H4：纯本地命令放行（echo $HOME、ls $(pwd)、本地 python 脚本、
// grep 域名串）；变量/命令替换与解释器只在网络相关时拦（网络工具、
// 网络目标参数、代码含网络痕迹、动态/编码代码、容器逃逸面），
// 不加提示词外限制。网络相关执行仍 fail-closed 查 Scope。
// H2：curl/wget 等跟随重定向可跳出 Scope，无真实出口管控
// （Contained）时拒绝；域名目标同步 DNS 复查逐 IP 防 rebinding。
// 第八轮 H4：解析失败/无结果 fail-closed 拒绝（此前放行，
// 解析器被干扰时 rebinding 复查形同虚设）；本地名请写 IP 或
// 在 Scope Hosts 写 IP 字面并以 IP 为目标。
// 注（文档一致性修复）：LegacyGate.Check 现恒放行（见 legacy_gate.go），
// 本文件为历史门控判定代码，保留未删但执行路径不再调用；下述审批/Scope/
// CRITICAL 描述为历史行为，不代表当前执行会被拦截。
package next

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"
)

// networkTraces 代码文本中的网络能力痕迹（解释器内联代码/脚本参数）。
var networkTraces = []string{
	"socket", "urllib", "requests.", "requests(", "http.client", "httpx",
	"aiohttp", "fetch(", "axios", "net/http", "tcpclient", "webclient",
	"invoke-webrequest", "invoke-restmethod", "downloadstring", "downloadfile",
	"/inet/", "gethostbyname", "paramiko", "ftplib", "smtplib", "telnetlib",
	"curl ", "wget ", "nc ", "ncat", "ssh ", "ftp ", "ldap", "smb",
	"connect(", "dial(", "create_connection", "urlopen", "http.get",
	"http.post", "net.dial", "dns.lookup", "resolve(",
	// 第九轮 H1/S1：包拉取内联形态与 expect spawn。
	"pkg.add", "pkg.instantiate", "install.packages", "spawn ",
}

// dynamicCodeTraces 动态/编码代码痕迹：内容不可静态校验。
var dynamicCodeTraces = []string{
	"-enc ", "-encodedcommand", "--encoded", "frombase64string",
	"base64 -d", "base64 --decode", "eval(", "exec(", "iex ",
	"invoke-expression", "__import__", "importlib",
}

func hasAnyTrace(lower string, traces []string) bool {
	for _, t := range traces {
		// 第八轮 S1：短命令词痕迹（"nc "/"ssh "/"curl "）须词
		// 边界命中，防 Go 代码 "func main" 含 "nc " 子串误报
		// 网络脚本（运行器扫 .go 后暴露）。
		if strings.HasSuffix(t, " ") && !strings.ContainsAny(t, "./(") {
			word := strings.TrimSpace(t)
			for i := 0; ; {
				j := strings.Index(lower[i:], t)
				if j < 0 {
					break
				}
				pos := i + j
				if pos == 0 || !isWordByte(lower[pos-1]) {
					_ = word
					return true
				}
				i = pos + 1
			}
			continue
		}
		if strings.Contains(lower, t) {
			return true
		}
	}
	return false
}

func isWordByte(b byte) bool {
	return b == '_' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9'
}

// followsRedirects 检测 HTTP 工具跟随重定向：curl -L/--location、
// wget 默认跟随（--max-redirect=0 才关）、显式 follow-redirects 类 flag。
func followsRedirects(detail string) (string, bool) {
	lower := strings.ToLower(detail)
	for _, f := range []string{"--location", "--follow-redirects", "--follow_redirects",
		"--redirects", "-l,", "location-trusted"} {
		if strings.Contains(lower, f) {
			return f, true
		}
	}
	for _, words := range commandSegments(detail) {
		for i, w := range words {
			base := baseCommand(strings.ReplaceAll(w, "\\", "/"))
			if base == "curl" || base == "httpx" || base == "httpie" || base == "xh" {
				for _, a := range words[i+1:] {
					if a == "-L" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") &&
						strings.Contains(a, "L")) {
						return base + " -L", true
					}
				}
			}
			if base == "wget" || base == "wget2" || base == "aria2c" || base == "axel" {
				// wget/aria2 默认跟随重定向；显式 --max-redirect=0 关闭。
				if !strings.Contains(lower, "--max-redirect=0") &&
					!strings.Contains(lower, "--max-redirect 0") {
					return base + " 默认跟随重定向", true
				}
			}
		}
	}
	return "", false
}

// dnsRecheck 域名目标 DNS 复查：解析结果逐 IP 校验（排除名单、
// 私网未被 Scope 覆盖的 rebinding）。第八轮 H4 fail-closed：
// 解析失败/超时/无结果一律拒绝——无法复查就不能证明目标 IP
// 在授权内，放行等于 rebinding 防护可被解析干扰绕过。
// 通配/整段目标（*.example.com、区间）不是可解析主机名，跳过
// （整段已由 Scope 整段覆盖判定）。
func (g *LegacyGate) dnsRecheck(ctx context.Context, scope Scope, targets []string) error {
	resolver := g.Resolver
	if resolver == nil {
		resolver = lookupIPs
	}
	for _, target := range targets {
		if isSegmentTarget(target) {
			continue
		}
		host := hostOf(target)
		if host == "" || net.ParseIP(host) != nil {
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		ips, err := resolver(rctx, host)
		cancel()
		if err != nil || len(ips) == 0 {
			// 第九轮 M2：单标签内网主机已被 Scope 显式授权时
			// 解析失败不 fail-closed——授权对象即该主机本身
			// （内网短名常无 DNS 记录、靠 search domain/hosts
			// 解析）；多标签域名仍 fail-closed 防 rebinding。
			if singleLabelAuthorized(scope, host) &&
				!matchHostLists(host, scope.ExcludedHosts,
					scope.ExcludedDomains, scope.ExcludedCIDRs) {
				continue
			}
			if g.Logger != nil {
				g.Logger.WithCategory(LogAudit).Warn(ctx, "legacy dns recheck failed (fail-closed)",
					"host", host)
			}
			return fmt.Errorf("%w: 域名 %s DNS 复查失败（解析失败/无结果），fail-closed 拒绝", ErrOutOfScope, host)
		}
		for _, ip := range ips {
			if err := validateDialIP(scope, host, ip); err != nil {
				return fmt.Errorf("%w: 域名 %s 解析到 %s（DNS rebinding 复查）", ErrOutOfScope, host, ip)
			}
		}
	}
	return nil
}

// allLocalUtils 每段命令位都是已知本地工具（纯本地命令）。
func allLocalUtils(detail string) bool {
	if _, hasExec := execActionCommand(detail); hasExec {
		return false // tar/sed exec 动作不是纯本地命令（第五轮 H1）
	}
	segs := commandSegments(detail)
	if len(segs) == 0 {
		return false
	}
	for _, words := range segs {
		_, base, _, shell := parseSegmentHead(words)
		if shell || base == "" || !localUtils[base] {
			return false
		}
	}
	return true
}

// interpreterStdin 解释器从管道读代码（curl ... | python3、cat x | bash）：
// 代码内容不可静态校验。
func interpreterStdin(detail string) bool {
	segs := commandSegments(detail)
	for i, words := range segs {
		if i == 0 {
			continue
		}
		_, base, _, _ := parseSegmentHead(words)
		if interpreters[base] {
			// 带脚本文件/-c 内联代码时不是 stdin 代码。
			rest := strings.Join(words, " ")
			if strings.Contains(rest, " -c ") || strings.Contains(rest, " -e ") ||
				strings.Contains(rest, ".py") || strings.Contains(rest, ".sh") ||
				strings.Contains(rest, ".js") || strings.Contains(rest, ".pl") ||
				strings.Contains(rest, ".rb") {
				return false
			}
			return true
		}
	}
	return false
}
