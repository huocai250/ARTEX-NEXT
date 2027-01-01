package next

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

var (
	versionTokenPattern = regexp.MustCompile(`(?i)([a-z][a-z0-9_.-]*)(?:/| )[vV]?(\d+(?:\.\d+){1,3}(?:[a-z]+[0-9a-z]*)?)`)
	metaGeneratorName   = regexp.MustCompile(`(?is)<meta\s+[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']`)
	metaGeneratorValue  = regexp.MustCompile(`(?is)<meta\s+[^>]*content\s*=\s*["']([^"']+)["'][^>]*name\s*=\s*["']generator["']`)
	generatorVersion    = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9 ._-]{0,60}?)[ /][vV]?(\d+(?:\.\d+){1,3}(?:[a-z]+[0-9a-z]*)?)\b`)
	envAssignment       = regexp.MustCompile(`(?m)^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*\S`)
	gitHeadLine         = regexp.MustCompile(`^(ref:[ \t]+\S+|\[?[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?\]?)$`)
	robotsDirective     = regexp.MustCompile(`(?im)^[ \t]*(?:user-agent|disallow|allow|sitemap|crawl-delay)[ \t]*:`)
	securityContact     = regexp.MustCompile(`(?im)^[ \t]*contact[ \t]*:`)
)

// assessVulnFinding turns one directly observed HTTP fact into a triage record:
// what was seen, how to reproduce that observation, when it is exploitable, and
// what its loss of security would be. It deliberately does not turn a banner or
// a missing header into a claim that a particular CVE is exploitable.
func assessVulnFinding(f map[string]any, requestURL string, status int) {
	id, _ := f["id"].(string)
	title, _ := f["title"].(string)
	evidence, _ := f["evidence"].(string)
	target, _ := f["target"].(string)

	var preconditions []string
	var impact, level, rationale string
	verified := true
	switch {
	case id == "plain-http":
		level = "configuration_weakness"
		rationale = "本次 GET 实际由明文 HTTP 返回；同一网络路径上的攻击者可读取或修改未受 TLS 保护的流量。"
		impact = "可能导致会话凭据、敏感数据泄露或被中间人篡改。"
		preconditions = []string{"目标以明文 HTTP 提供该端点", "攻击者能够观察或篡改客户端到服务端的网络流量"}
	case strings.HasPrefix(id, "missing-header-"):
		level = "configuration_weakness"
		rationale = "本次响应实际缺少该安全响应头；这是防御纵深缺口，不等同于已存在可直接利用的漏洞。"
		switch {
		case title == "缺失安全响应头 Strict-Transport-Security":
			impact = "浏览器在首次访问或证书错误场景下缺少强制 HTTPS 策略，增加协议降级和会话劫持风险。"
			preconditions = []string{"站点通过 HTTPS 提供服务但未返回 HSTS", "用户浏览器支持并依赖 HSTS 策略", "攻击者处在可影响网络路径的位置"}
		case title == "缺失安全响应头 Content-Security-Policy":
			impact = "浏览器缺少站点级脚本来源限制，若页面存在注入点则会放大跨站脚本的影响。"
			preconditions = []string{"响应未设置 CSP", "页面中存在可利用的脚本注入点", "受害者访问受影响的页面"}
		case title == "缺失安全响应头 X-Content-Type-Options":
			impact = "旧浏览器可能进行 MIME 类型嗅探，把可控上传或响应内容误判为可执行脚本。"
			preconditions = []string{"响应缺少 X-Content-Type-Options", "攻击者可控制被浏览器访问的资源内容", "浏览器存在 MIME 嗅探行为"}
		default:
			impact = "旧浏览器可能允许其他站点将目标页面嵌入框架，增加点击劫持风险。"
			preconditions = []string{"响应缺少 X-Frame-Options", "站点未通过其他机制限制页面被嵌入", "受害者被诱导在嵌入页面中交互"}
		}
	case strings.HasPrefix(id, "cookie-flags-"):
		level = "configuration_weakness"
		rationale = "Set-Cookie 的 HttpOnly 或 Secure 标志缺失为本次响应直接观察结果；实际窃取仍需其他可利用条件。"
		impact = "脚本或明文信道可能读取 Cookie，增加会话劫持风险。"
		preconditions = []string{"响应实际设置 Cookie 且缺少 HttpOnly 或 Secure", "存在读取 Cookie 的脚本注入或可观察流量的攻击位置", "Cookie 被用于承载认证或敏感会话状态"}
	case id == "server-banner":
		level = "information_disclosure"
		rationale = "服务端响应头向未认证客户端暴露了产品名称或版本；版本是否受某个 CVE 影响需要另行按补丁号核对。"
		impact = "降低攻击者的指纹识别成本，并为版本相关漏洞检索提供线索。"
		preconditions = []string{"未认证请求即可获得该 Server 响应头", "攻击者掌握与所暴露产品版本匹配的漏洞资料"}
	case strings.Contains(id, "git/HEAD"):
		level = "confirmed_exposure"
		rationale = "目标以 HTTP 200 返回了符合 Git HEAD 结构的内容，而不是任意 200 错误页。"
		impact = "可能泄露 Git 分支引用，并可进一步尝试获取源码仓库对象；实际影响取决于后续可获取的文件范围。"
		preconditions = []string{"该路径返回 HTTP 200 且正文符合 Git HEAD 格式", "后续可访问仓库对象或源码"}
	case strings.HasSuffix(id, "-exposed-env") || id == "exposed-env":
		level = "confirmed_exposure"
		rationale = "目标以 HTTP 200 返回了符合环境变量赋值语法的非 HTML 文本，不是仅凭状态码推断。"
		impact = "可能暴露数据库口令、API 密钥或调试配置；实际可利用性取决于文件中键的业务权限和连通性。"
		preconditions = []string{"该路径返回 HTTP 200 且正文包含环境变量赋值结构", "其中的凭据或配置仍然有效"}
	case strings.HasPrefix(id, "exposed-"):
		level = "information_disclosure"
		rationale = "目标返回的文件正文符合该公开文件的语义特征；可复现的信息暴露不等同于命令执行。"
		impact = "可能向未认证访问者披露站点路径、接口或安全联系信息，为后续侦察提供线索。"
		preconditions = []string{"该路径返回 HTTP 200 且正文符合对应文件格式"}
	default:
		level = "observed_fact"
		rationale = "该结论直接来自本次响应，需结合具体环境判断进一步影响。"
		impact = "取决于目标组件的实际配置和访问边界。"
		preconditions = []string{"目标在测试时可返回与证据一致的响应"}
	}

	f["reproducible"] = verified
	f["preconditions"] = preconditions
	f["impact"] = impact
	f["exploitability"] = map[string]any{
		"level": level, "verified_in_current_response": verified, "rationale": rationale,
	}
	f["verification"] = map[string]any{
		"method": "direct_http_observation", "verified": true,
		"note": "已验证本次响应中可观察到的现象；不把版本线索或配置缺口自动等同于远程代码执行。",
	}
	f["reproduction"] = map[string]any{
		"method": http.MethodGet, "url": requestURL, "observed_status": status,
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%s|%s", target, requestURL, id, evidence)))
	f["observation_id"] = "obs-" + hex.EncodeToString(sum[:8])
}

// classifyExposedPath validates the body signature before standard profile
// requests become findings. A catch-all 200 HTML page must not masquerade as
// .env, .git or robots.txt. The final bool distinguishes a non-exposed path
// from a reachable path whose content could not be confirmed.
func classifyExposedPath(path string, resp *http.Response, body []byte) (confirmed bool, reason string) {
	trimmed := strings.TrimSpace(string(body))
	lower := strings.ToLower(trimmed)
	htmlLike := strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/html") ||
		strings.HasPrefix(lower, "<!doctype html") || strings.HasPrefix(lower, "<html")
	switch path {
	case "/.git/HEAD":
		first := strings.TrimSpace(strings.SplitN(trimmed, "\n", 2)[0])
		if first != "" && gitHeadLine.MatchString(first) {
			return true, "正文首行符合 Git HEAD 引用或对象 ID 格式"
		}
		return false, "状态为 200，但正文不符合 Git HEAD 格式，按软 404/误报处理"
	case "/.env":
		if htmlLike || strings.Contains(lower, "<script") {
			return false, "状态为 200，但返回 HTML/脚本而非 dotenv 文本，按软 404/误报处理"
		}
		if envAssignment.MatchString(trimmed) {
			return true, "非 HTML 正文包含 dotenv 键值赋值结构"
		}
		return false, "状态为 200，但正文没有环境变量赋值结构"
	case "/robots.txt":
		if !htmlLike && robotsDirective.MatchString(trimmed) {
			return true, "正文包含 robots.txt 抓取指令"
		}
		return false, "正文不是可识别的 robots.txt 规则"
	case "/.well-known/security.txt":
		if !htmlLike && securityContact.MatchString(trimmed) {
			return true, "正文包含 security.txt 的 Contact 字段"
		}
		return false, "正文不是可识别的 security.txt（缺少 Contact 字段或为 HTML）"
	default:
		return false, "未定义内容签名校验规则"
	}
}

// observedVersionHints only reports version strings that were actually present
// in response headers or the HTML generator meta tag. A missing version is not
// guessed and no CVE conclusion is attached.
func observedVersionHints(header http.Header, body []byte) []map[string]any {
	type hint struct {
		product, version, source, raw string
	}
	seen := map[string]bool{}
	var hints []hint
	addTokens := func(source, raw string) {
		for _, m := range versionTokenPattern.FindAllStringSubmatch(raw, -1) {
			product := strings.Trim(m[1], "._-")
			if product == "" {
				continue
			}
			h := hint{product: product, version: m[2], source: source, raw: strings.TrimSpace(raw)}
			key := strings.ToLower(source + "|" + product + "|" + h.version)
			if !seen[key] {
				seen[key] = true
				hints = append(hints, h)
			}
		}
	}
	for _, source := range []string{"Server", "X-Powered-By"} {
		for _, raw := range header.Values(source) {
			addTokens(source, raw)
		}
	}
	if raw := strings.TrimSpace(header.Get("X-AspNet-Version")); raw != "" {
		h := hint{product: "ASP.NET", version: raw, source: "X-AspNet-Version", raw: raw}
		key := strings.ToLower(h.source + "|" + h.product + "|" + h.version)
		if !seen[key] {
			seen[key] = true
			hints = append(hints, h)
		}
	}
	generator := ""
	if m := metaGeneratorName.FindSubmatch(body); len(m) == 2 {
		generator = string(m[1])
	} else if m := metaGeneratorValue.FindSubmatch(body); len(m) == 2 {
		generator = string(m[1])
	}
	if generator = strings.TrimSpace(generator); generator != "" {
		if len(generator) > 120 {
			generator = generator[:120]
		}
		h := hint{product: generator, source: "meta[name=generator]", raw: generator}
		if m := generatorVersion.FindStringSubmatch(generator); len(m) == 3 {
			h.product, h.version = strings.TrimSpace(m[1]), m[2]
		}
		key := strings.ToLower(h.source + "|" + h.product + "|" + h.version)
		if !seen[key] {
			seen[key] = true
			hints = append(hints, h)
		}
	}
	sort.SliceStable(hints, func(i, j int) bool {
		if hints[i].source != hints[j].source {
			return hints[i].source < hints[j].source
		}
		if hints[i].product != hints[j].product {
			return hints[i].product < hints[j].product
		}
		return hints[i].version < hints[j].version
	})
	out := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		out = append(out, map[string]any{
			"product": h.product, "version": h.version, "source": h.source,
			"observed_in": Redact(h.raw), "confidence": "banner",
			"conclusion": "observed_banner_only_not_vulnerability_proof",
		})
	}
	return out
}

func summarizeVulnFindings(findings []any) map[string]any {
	bySeverity := map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
	byExploitability := map[string]int{}
	reproducible := 0
	for _, item := range findings {
		f, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if sev, _ := f["severity"].(string); sev != "" {
			bySeverity[strings.ToLower(sev)]++
		}
		if ex, ok := f["exploitability"].(map[string]any); ok {
			if level, _ := ex["level"].(string); level != "" {
				byExploitability[level]++
			}
		}
		if ok, _ := f["reproducible"].(bool); ok {
			reproducible++
		}
	}
	return map[string]any{
		"total": len(findings), "by_severity": bySeverity,
		"reproducible": reproducible, "by_exploitability": byExploitability,
	}
}

func vulnerabilityAssessmentMetadata(checkedAt time.Time) map[string]any {
	return map[string]any{
		"engine": "ARTEX NEXT direct HTTP observation", "checked_at": checkedAt.UTC().Format(time.RFC3339),
		"method": "actual_response_evidence",
		"limits": "版本横幅仅表示观察到的产品/版本字符串，不自动声明 CVE 可利用性；配置缺口需结合前置条件判断影响。",
	}
}
