// 假适配器做实（第一轮复审 #6）：asset_import 真解析、report_generate
// 真渲染、vuln_scan 安全配置检查（能跑的跑：安全头/TLS/暴露路径探活，
// 证据完整呈现不打码）、credential_audit 只报位置不收明文、
// lateral_validation 经注入执行器（未注入明确 unavailable）。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// LateralExecutor 注入点：部署方注入受控横向验证执行器（session 层同接口）。
var LateralExecutor LateralExecutorFunc

func assetImportReal(_ context.Context, args map[string]any) (any, []any, error) {
	source := argString(args, "source")
	content := argString(args, "content")
	if strings.TrimSpace(content) == "" {
		return nil, nil, fmt.Errorf("%w: asset_import 需要 content（资产清单文本/JSON/CSV）", ErrParamInvalid)
	}
	var assets []Asset
	trimmed := strings.TrimSpace(content)
	if strings.HasPrefix(trimmed, "[") {
		var rows []map[string]any
		if err := json.Unmarshal([]byte(trimmed), &rows); err != nil {
			return nil, nil, fmt.Errorf("next: asset_import JSON 解析失败: %w", err)
		}
		for i, r := range rows {
			target, _ := r["target"].(string)
			if target == "" {
				target, _ = r["host"].(string)
			}
			if target == "" {
				continue
			}
			kind, _ := r["kind"].(string)
			if kind == "" {
				kind = string(AssetDomain)
			}
			assets = append(assets, Asset{
				ID: fmt.Sprintf("import-%d", i+1), Kind: AssetKind(kind),
				Target: target, Evidence: "asset_import:" + source,
			})
		}
	} else if strings.Contains(trimmed, ",") {
		r := csv.NewReader(strings.NewReader(trimmed))
		records, err := r.ReadAll()
		if err != nil {
			return nil, nil, fmt.Errorf("next: asset_import CSV 解析失败: %w", err)
		}
		for i, rec := range records {
			if len(rec) == 0 || strings.TrimSpace(rec[0]) == "" || strings.EqualFold(rec[0], "target") {
				continue
			}
			kind := string(AssetDomain)
			if len(rec) > 1 && strings.TrimSpace(rec[1]) != "" {
				kind = strings.TrimSpace(rec[1])
			}
			assets = append(assets, Asset{
				ID: fmt.Sprintf("import-%d", i+1), Kind: AssetKind(kind),
				Target: strings.TrimSpace(rec[0]), Evidence: "asset_import:" + source,
			})
		}
	} else {
		for i, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			assets = append(assets, Asset{
				ID: fmt.Sprintf("import-%d", i+1), Kind: AssetDomain,
				Target: line, Evidence: "asset_import:" + source,
			})
		}
	}
	// 去重
	seen := map[string]bool{}
	var uniq []Asset
	for _, a := range assets {
		k := string(a.Kind) + "|" + normalizeTarget(a.Target)
		if !seen[k] {
			seen[k] = true
			uniq = append(uniq, a)
		}
	}
	return map[string]any{"source": source, "count": len(uniq), "assets": uniq}, nil, nil
}

func reportGenerateReal(_ context.Context, args map[string]any) (any, []any, error) {
	format := argString(args, "format")
	if format == "" {
		format = "md"
	}
	title := argString(args, "title")
	if title == "" {
		title = "安全评估报告"
	}
	content := argString(args, "content")
	if strings.TrimSpace(content) == "" {
		return nil, nil, fmt.Errorf("%w: report_generate 需要 content（报告正文/发现汇总）", ErrParamInvalid)
	}
	now := time.Now().Format("2006-01-02 15:04:05")
	var rendered string
	switch format {
	case "md":
		rendered = "# " + title + "\n\n生成时间：" + now + "\n\n" + content + "\n"
	case "html":
		rendered = "<!doctype html><html><head><meta charset=\"utf-8\"><title>" +
			html.EscapeString(title) + "</title></head><body><h1>" + html.EscapeString(title) +
			"</h1><p>生成时间：" + now + "</p><pre>" + html.EscapeString(content) + "</pre></body></html>"
	case "json":
		raw, _ := json.Marshal(map[string]any{"title": title, "generated_at": now, "content": content})
		rendered = string(raw)
	default:
		return nil, nil, fmt.Errorf("%w: format %s", ErrParamInvalid, format)
	}
	return map[string]any{"format": format, "title": title, "bytes": len(rendered), "report": rendered}, nil, nil
}

// vulnScanReal 安全配置扫描：安全响应头、Cookie 标志、暴露路径、TLS。
// 只做常规识别类请求（GET），发现证据完整返回不打码。
func vulnScanReal(ctx context.Context, args map[string]any) (any, []any, error) {
	target := argString(args, "target")
	profile := argString(args, "profile")
	base := target
	if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
		base = "https://" + base
	}
	base = strings.TrimSuffix(base, "/")
	scope, err := scopeOrErr(ctx, "vuln_scan")
	if err != nil {
		return nil, nil, err
	}
	// H1：重定向逐跳查 Scope、拨号逐 IP 校验防 rebinding。
	client := SafeHTTPClient(scope, 0, 0)
	findings := make([]any, 0)
	pathChecks := make([]any, 0)
	get := func(path string) (*http.Response, []byte, bool, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			return nil, nil, false, err
		}
		resp, err := client.Do(req)
		if err != nil && strings.HasPrefix(base, "https://") && path == "/" {
			req2, err2 := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+strings.TrimPrefix(base, "https://")+path, nil)
			if err2 == nil {
				resp, err = client.Do(req2)
				if err == nil {
					base = "http://" + strings.TrimPrefix(base, "https://")
				}
			}
		}
		if err != nil {
			return nil, nil, false, err
		}
		defer resp.Body.Close()
		body, truncated, err := readHTTPBodyLimited(resp.Body, maxVulnScanBodyBytes)
		if err != nil {
			return nil, nil, false, fmt.Errorf("vuln_scan 读取 %s 响应体失败: %w", path, err)
		}
		return resp, body, truncated, nil
	}
	resp, body, bodyTruncated, err := get("/")
	if err != nil {
		return nil, nil, err
	}
	checkedAt := time.Now().UTC()
	add := func(id, title, sev, evidence, requestURL string, status int) {
		finding := map[string]any{
			"id": id, "title": title, "severity": sev, "target": base,
			"evidence": evidence, "confidence": "confirmed",
		}
		assessVulnFinding(finding, requestURL, status)
		findings = append(findings, finding)
	}
	type headerRule struct{ name, severity string }
	headerRules := []headerRule{
		{"Strict-Transport-Security", "medium"}, {"Content-Security-Policy", "medium"},
		{"X-Content-Type-Options", "low"}, {"X-Frame-Options", "low"},
	}
	for _, rule := range headerRules {
		if resp.Header.Get(rule.name) == "" && !(rule.name == "Strict-Transport-Security" && strings.HasPrefix(base, "http://")) {
			add("missing-header-"+strings.ToLower(rule.name), "缺失安全响应头 "+rule.name, rule.severity,
				fmt.Sprintf("GET %s/ -> HTTP %d，响应头无 %s", base, resp.StatusCode, rule.name),
				base+"/", resp.StatusCode)
		}
	}
	if strings.HasPrefix(base, "http://") {
		add("plain-http", "站点使用明文 HTTP", "medium", "GET "+base+"/ 成功，传输未加密", base+"/", resp.StatusCode)
	}
	for _, c := range resp.Header.Values("Set-Cookie") {
		lower := strings.ToLower(c)
		if !strings.Contains(lower, "httponly") || !strings.Contains(lower, "secure") {
			name := strings.SplitN(c, "=", 2)[0]
			add("cookie-flags-"+name, "Cookie 缺少 HttpOnly/Secure 标志", "low",
				"Set-Cookie: "+name+"=***（值已按凭据口径脱敏，标志位完整）; 原始标志段: "+cookieFlags(c),
				base+"/", resp.StatusCode)
		}
	}
	if server := resp.Header.Get("Server"); server != "" {
		add("server-banner", "Server 头泄露版本信息", "info", "Server: "+server, base+"/", resp.StatusCode)
	}
	if profile == "standard" {
		for _, path := range []string{"/.git/HEAD", "/.env", "/robots.txt", "/.well-known/security.txt"} {
			r, b, truncated, err := get(path)
			if err != nil {
				pathChecks = append(pathChecks, map[string]any{
					"path": path, "url": base + path, "classification": "not_fetched", "reason": err.Error(),
				})
				continue
			}
			check := map[string]any{
				"path": path, "url": base + path, "status": r.StatusCode, "body_bytes": len(b),
				"body_truncated": truncated,
			}
			if r.StatusCode == 200 && len(b) > 0 {
				confirmed, reason := classifyExposedPath(path, r, b)
				check["reason"] = reason
				if confirmed {
					sev := "info"
					if path == "/.git/HEAD" || path == "/.env" {
						sev = "high"
					}
					id := "exposed-" + strings.Trim(path, "/.")
					check["classification"] = "confirmed_exposure"
					check["finding_id"] = id
					// 证据仅真实凭据值经 Redact 脱敏；暴露判定已由独立正文签名确认。
					add(id, "暴露路径可访问 "+path, sev,
						fmt.Sprintf("GET %s%s -> HTTP 200，内容前 500 字节：%s", base, path, Redact(string(b[:min(len(b), 500)]))),
						base+path, r.StatusCode)
				} else {
					check["classification"] = "not_confirmed"
				}
			} else {
				check["classification"] = "not_exposed"
				check["reason"] = "响应状态不是带正文的 HTTP 200"
			}
			pathChecks = append(pathChecks, check)
		}
	}
	versions := observedVersionHints(resp.Header, body)
	return map[string]any{
		"target": base, "profile": profile, "status": resp.StatusCode, "findings": findings,
		"summary": summarizeVulnFindings(findings), "path_checks": pathChecks,
		"observed_versions": versions,
		"next_actions":      buildVulnFollowUps(findings, versions),
		"body_bytes_read":   len(body), "body_truncated": bodyTruncated,
		"body_limit_bytes": maxVulnScanBodyBytes,
		"assessment":       vulnerabilityAssessmentMetadata(checkedAt),
	}, findings, nil
}

// maxVulnScanBodyBytes 限定扫描分析的前缀。安全头来自响应头；路径正文签名、
// 版本线索与证据通常位于前部，超出部分只影响页面指纹和正文披露的检测。
const maxVulnScanBodyBytes int64 = 1 << 20

func cookieFlags(setCookie string) string {
	parts := strings.Split(setCookie, ";")
	if len(parts) <= 1 {
		return "(无标志)"
	}
	return strings.TrimSpace(strings.Join(parts[1:], ";"))
}

var credPattern = regexp.MustCompile(`(?i)["']?(password|passwd|pwd|secret|api[_-]?key|token)["']?\s*[:=]\s*["']?\S+`)

// credentialAuditReal 审计输入文本/目标描述中的凭据暴露位置：
// 只报行号/类型/账户引用，绝不回显明文值。
func credentialAuditReal(_ context.Context, args map[string]any) (any, []any, error) {
	target := argString(args, "target")
	content := argString(args, "content")
	if strings.TrimSpace(content) == "" {
		return map[string]any{
			"target": target, "findings": []any{},
			"note": "未提供 content（配置/清单文本），无可审计材料；提供后逐行查凭据暴露位置",
		}, nil, nil
	}
	var findings []any
	for i, line := range strings.Split(content, "\n") {
		for _, pat := range credAuditPatterns {
			if !pat.Re.MatchString(line) {
				continue
			}
			kind := pat.Kind
			if kind == "assignment" {
				if m := credPattern.FindStringSubmatch(line); m != nil {
					kind = strings.ToLower(m[1])
				}
			}
			findings = append(findings, map[string]any{
				"id": fmt.Sprintf("cred-line-%d-%s", i+1, kind), "kind": kind,
				"location":    fmt.Sprintf("%s 第 %d 行", target, i+1),
				"severity":    "high",
				"evidence":    "命中凭据模式 " + kind + "（明文不回显、不落库）",
				"remediation": "移入环境变量/系统密钥库并轮换该凭据",
			})
		}
	}
	return map[string]any{"target": target, "count": len(findings), "findings": findings}, findings, nil
}

func lateralValidationReal(ctx context.Context, args map[string]any) (any, []any, error) {
	target := argString(args, "target")
	if LateralExecutor == nil {
		return nil, nil, fmt.Errorf("%w: lateral_validation 执行器未注入（部署方注入 LateralExecutor 后可用）", ErrToolUnavailable)
	}
	scope, err := scopeOrErr(ctx, "lateral_validation")
	if err != nil {
		return nil, nil, err
	}
	res, err := LateralExecutor(ctx, LateralValidationPlan{Target: target, Risk: RiskCritical, Scope: scope})
	if err != nil {
		return nil, nil, err
	}
	return map[string]any{"target": target, "result": res}, nil, nil
}
