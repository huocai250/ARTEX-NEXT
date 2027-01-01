package next

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

// web_surface 是只读的静态线索采集：读取一个 HTML 页面及其同源外链脚本，
// 提取接口候选、查询参数、模板路径参数和命名表单控件。它不猜测压缩后的
// 对象字段，不请求提取出的接口，也不把候选路径当作已存在或可利用的漏洞。
const (
	webSurfaceDefaultMaxScripts = 20
	webSurfaceMaxScripts        = 100
	webSurfaceDefaultMaxBody    = 4 << 20
	webSurfaceMinBody           = 1024
	webSurfaceMaxBody           = 32 << 20
	webSurfaceMaxJSLiteral      = 4096
	webSurfaceMaxURLLiteral     = 2048
)

var (
	webSurfacePlaceholderRE = regexp.MustCompile(`__artex_ws_param_([0-9]+)__`)
	webSurfaceColonParamRE  = regexp.MustCompile(`(?:^|/):([A-Za-z_][A-Za-z0-9_]*)`)
	webSurfaceSimpleIdentRE = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	webSurfaceIdentRE       = regexp.MustCompile(`[A-Za-z_$][A-Za-z0-9_$]*`)
	webSurfaceStaticExt     = map[string]bool{
		".js": true, ".mjs": true, ".css": true, ".map": true,
		".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true,
		".webp": true, ".avif": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
		".mp4": true, ".webm": true, ".mp3": true, ".wav": true, ".pdf": true, ".zip": true, ".gz": true,
		".tar": true, ".wasm": true,
	}
)

type webSurfaceEndpoint struct {
	Path        string   `json:"path"`
	QueryParams []string `json:"query_params,omitempty"`
	PathParams  []string `json:"path_params,omitempty"`
	FormParams  []string `json:"form_params,omitempty"`
	Methods     []string `json:"methods,omitempty"`
	Sources     []string `json:"sources"`
}

type webSurfaceForm struct {
	Action      string   `json:"action"`
	Method      string   `json:"method"`
	Fields      []string `json:"fields,omitempty"`
	QueryParams []string `json:"query_params,omitempty"`
	Source      string   `json:"source"`
}

type webSurfaceIssue struct {
	URL   string `json:"url,omitempty"`
	Error string `json:"error"`
}

type webSurfaceResult struct {
	Target string `json:"target"`
	// NextActions 放在大型观察数组之前，确保共享提示的 8KiB 有界反馈截断后
	// 仍能把可执行路由交给下一轮规划，而不是只留下被截断的静态候选列表。
	NextActions            []vulnFollowUp       `json:"next_actions,omitempty"`
	FinalURL               string               `json:"final_url"`
	Status                 int                  `json:"status"`
	ContentType            string               `json:"content_type,omitempty"`
	Title                  string               `json:"title,omitempty"`
	PageBytesRead          int                  `json:"page_bytes_read"`
	PageTruncated          bool                 `json:"page_truncated"`
	BodyLimitBytes         int64                `json:"body_limit_bytes"`
	MaxScripts             int                  `json:"max_scripts"`
	ScriptsReferenced      int                  `json:"scripts_referenced"`
	ScriptsFetched         int                  `json:"scripts_fetched"`
	InlineScripts          int                  `json:"inline_scripts"`
	ScriptsSkippedExternal int                  `json:"scripts_skipped_external"`
	ScriptsSkippedLimit    int                  `json:"scripts_skipped_limit"`
	ScriptsSkippedNonJS    int                  `json:"scripts_skipped_non_js"`
	ScriptsTruncated       int                  `json:"scripts_truncated"`
	FormsSkippedExternal   int                  `json:"forms_skipped_external"`
	ScriptIssues           []webSurfaceIssue    `json:"script_issues,omitempty"`
	Endpoints              []webSurfaceEndpoint `json:"endpoints"`
	Forms                  []webSurfaceForm     `json:"forms"`
	Notes                  []string             `json:"notes"`
}

type webSurfaceFetchResult struct {
	status      int
	finalURL    *url.URL
	contentType string
	body        []byte
	truncated   bool
}

type webSurfaceInlineScript struct {
	code  string
	index int
}

type webSurfacePage struct {
	title           string
	baseURL         *url.URL
	scripts         []*url.URL
	inline          []webSurfaceInlineScript
	forms           []webSurfaceForm
	scriptsRef      int
	skippedExternal int
	formsExternal   int
}

type webSurfaceFormBuilder struct {
	action string
	method string
	fields map[string]bool
}

type webSurfaceEndpointAggregate struct {
	query  map[string]bool
	path   map[string]bool
	form   map[string]bool
	method map[string]bool
	source map[string]bool
}

var errWebSurfaceRedirectOffHost = errors.New("web_surface: 重定向离开目标主机")

func webSurfaceAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	maxScripts := argInt(args, "max_scripts", webSurfaceDefaultMaxScripts)
	if maxScripts < 1 || maxScripts > webSurfaceMaxScripts {
		return nil, nil, fmt.Errorf("%w: max_scripts 须在 1..%d", ErrParamInvalid, webSurfaceMaxScripts)
	}
	maxBody := argInt(args, "max_body_bytes", webSurfaceDefaultMaxBody)
	if maxBody < webSurfaceMinBody || maxBody > webSurfaceMaxBody {
		return nil, nil, fmt.Errorf("%w: max_body_bytes 须在 %d..%d", ErrParamInvalid, webSurfaceMinBody, webSurfaceMaxBody)
	}
	scope, err := scopeOrErr(ctx, "web_surface")
	if err != nil {
		return nil, nil, err
	}
	res, err := runWebSurface(ctx, scope, argString(args, "target"), maxScripts, int64(maxBody))
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func runWebSurface(ctx context.Context, scope Scope, target string, maxScripts int, maxBody int64) (*webSurfaceResult, error) {
	initial, explicitScheme, err := webSurfaceParseTarget(target)
	if err != nil {
		return nil, err
	}
	client := newWebSurfaceClient(scope, initial.Hostname())
	pageFetch, err := webSurfaceGet(ctx, client, initial.String(), "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1", maxBody)
	if err != nil && !explicitScheme {
		fallback, _, parseErr := webSurfaceParseTarget("http://" + strings.TrimSpace(target))
		if parseErr == nil {
			initial = fallback
			client = newWebSurfaceClient(scope, initial.Hostname())
			pageFetch, err = webSurfaceGet(ctx, client, initial.String(), "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1", maxBody)
		}
	}
	if err != nil {
		if errors.Is(err, errWebSurfaceRedirectOffHost) {
			return nil, fmt.Errorf("web_surface 获取页面失败: %w", err)
		}
		return nil, fmt.Errorf("web_surface 获取页面失败: %s", webSurfaceSafeError(err, initial))
	}

	page := parseWebSurfaceHTML(pageFetch.body, pageFetch.finalURL)
	result := &webSurfaceResult{
		Target:                 webSurfaceSanitizeURL(initial),
		FinalURL:               webSurfaceSanitizeURL(pageFetch.finalURL),
		Status:                 pageFetch.status,
		ContentType:            Redact(pageFetch.contentType),
		Title:                  Redact(page.title),
		PageBytesRead:          len(pageFetch.body),
		PageTruncated:          pageFetch.truncated,
		BodyLimitBytes:         maxBody,
		MaxScripts:             maxScripts,
		ScriptsReferenced:      page.scriptsRef,
		InlineScripts:          len(page.inline),
		ScriptsSkippedExternal: page.skippedExternal,
		FormsSkippedExternal:   page.formsExternal,
		Endpoints:              []webSurfaceEndpoint{},
		Forms:                  append([]webSurfaceForm{}, page.forms...),
	}
	aggregates := map[string]*webSurfaceEndpointAggregate{}
	add := func(path string, query, pathParams []string, source string) {
		agg := aggregates[path]
		if agg == nil {
			agg = &webSurfaceEndpointAggregate{
				query: map[string]bool{}, path: map[string]bool{}, form: map[string]bool{},
				method: map[string]bool{}, source: map[string]bool{},
			}
			aggregates[path] = agg
		}
		for _, v := range query {
			agg.query[v] = true
		}
		for _, v := range pathParams {
			agg.path[v] = true
		}
		if source != "" {
			agg.source[source] = true
		}
	}

	for _, inline := range page.inline {
		source := fmt.Sprintf("inline_script[%d]", inline.index)
		webSurfaceScanJavaScript(inline.code, pageFetch.finalURL, func(literal string) {
			if path, query, pathParams, ok := webSurfaceEndpointCandidate(literal, pageFetch.finalURL); ok {
				add(path, query, pathParams, source)
			}
		})
	}
	for _, form := range page.forms {
		agg := aggregates[form.Action]
		if agg == nil {
			agg = &webSurfaceEndpointAggregate{
				query: map[string]bool{}, path: map[string]bool{}, form: map[string]bool{},
				method: map[string]bool{}, source: map[string]bool{},
			}
			aggregates[form.Action] = agg
		}
		for _, v := range form.QueryParams {
			agg.query[v] = true
		}
		for _, v := range form.Fields {
			agg.form[v] = true
		}
		agg.method[form.Method] = true
		agg.source[form.Source] = true
	}

	if len(page.scripts) > maxScripts {
		result.ScriptsSkippedLimit = len(page.scripts) - maxScripts
	}
	for i, scriptURL := range page.scripts {
		if i >= maxScripts {
			break
		}
		scriptClient := newWebSurfaceClient(scope, pageFetch.finalURL.Hostname())
		fetched, fetchErr := webSurfaceGet(ctx, scriptClient, scriptURL.String(), "application/javascript,text/javascript,*/*;q=0.1", maxBody)
		if fetchErr != nil {
			result.ScriptIssues = append(result.ScriptIssues, webSurfaceIssue{
				URL: webSurfaceSanitizeURL(scriptURL), Error: webSurfaceSafeError(fetchErr, scriptURL),
			})
			continue
		}
		result.ScriptsFetched++
		if fetched.truncated {
			result.ScriptsTruncated++
			result.ScriptIssues = append(result.ScriptIssues, webSurfaceIssue{
				URL: webSurfaceSanitizeURL(fetched.finalURL), Error: fmt.Sprintf("脚本超过 %d 字节，仅分析有界前缀", maxBody),
			})
		}
		if fetched.status < 200 || fetched.status >= 300 {
			result.ScriptIssues = append(result.ScriptIssues, webSurfaceIssue{
				URL: webSurfaceSanitizeURL(fetched.finalURL), Error: fmt.Sprintf("HTTP 状态 %d", fetched.status),
			})
			continue
		}
		ct := strings.ToLower(fetched.contentType)
		if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/xhtml") || strings.Contains(ct, "json") || strings.Contains(ct, "xml") || strings.Contains(ct, "text/css") || strings.Contains(ct, "image/") || strings.Contains(ct, "font/") || strings.Contains(ct, "audio/") || strings.Contains(ct, "video/") {
			result.ScriptsSkippedNonJS++
			continue
		}
		source := webSurfaceSanitizeURL(fetched.finalURL)
		webSurfaceScanJavaScript(string(fetched.body), fetched.finalURL, func(literal string) {
			if path, query, pathParams, ok := webSurfaceEndpointCandidate(literal, fetched.finalURL); ok {
				add(path, query, pathParams, source)
			}
		})
	}

	paths := make([]string, 0, len(aggregates))
	for path := range aggregates {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	for _, path := range paths {
		agg := aggregates[path]
		result.Endpoints = append(result.Endpoints, webSurfaceEndpoint{
			Path: path, QueryParams: webSurfaceSortedKeys(agg.query), PathParams: webSurfaceSortedKeys(agg.path),
			FormParams: webSurfaceSortedKeys(agg.form), Methods: webSurfaceSortedKeys(agg.method),
			Sources: webSurfaceSortedKeys(agg.source),
		})
	}
	result.Notes = []string{
		"仅静态分析目标页面、同源外链脚本和表单；endpoints 是待验证的接口候选，不代表路由存在、可调用或存在漏洞。",
		"query_params/path_params/form_params 只来自脚本字面量、模板占位符和命名表单控件；不推断压缩代码中的对象字段，也未执行参数爆破或漏洞验证。",
	}
	if result.ScriptsSkippedExternal > 0 || result.FormsSkippedExternal > 0 {
		result.Notes = append(result.Notes, "跨域脚本或表单动作未获取，已计入 skipped_external。")
	}
	if result.PageTruncated || result.ScriptsTruncated > 0 {
		result.Notes = append(result.Notes, "存在超出 max_body_bytes 的响应，仅分析已读取的有界前缀。")
	}
	result.NextActions = buildWebSurfaceFollowUps(result)
	return result, nil
}

func webSurfaceParseTarget(raw string) (*url.URL, bool, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false, fmt.Errorf("%w: target 不能为空", ErrParamInvalid)
	}
	explicit := strings.Contains(raw, "://")
	if !explicit {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Hostname() == "" {
		return nil, explicit, fmt.Errorf("%w: target URL 无效", ErrParamInvalid)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, explicit, fmt.Errorf("%w: target 仅支持 http/https", ErrParamInvalid)
	}
	if u.User != nil {
		return nil, explicit, fmt.Errorf("%w: target 不允许携带 URL 用户信息", ErrParamInvalid)
	}
	u.Fragment = ""
	return u, explicit, nil
}

func newWebSurfaceClient(scope Scope, allowedHost string) *http.Client {
	client := SafeHTTPClient(scope, 0, 0)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		stripSensitiveOnCrossHostRedirect(req, via)
		if len(via) >= 5 {
			return errors.New("web_surface: 重定向超过 5 次")
		}
		if !webSurfaceSameHostname(req.URL.Hostname(), allowedHost) {
			return errWebSurfaceRedirectOffHost
		}
		return nil
	}
	return client
}

func webSurfaceSameHostname(a, b string) bool {
	a = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(a)), ".")
	b = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(b)), ".")
	if a == "" || b == "" {
		return false
	}
	return a == b || strings.TrimPrefix(a, "www.") == strings.TrimPrefix(b, "www.")
}

func webSurfaceOrigin(u *url.URL) string {
	if u == nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	port := u.Port()
	if port == "" {
		switch scheme {
		case "http":
			port = "80"
		case "https":
			port = "443"
		}
	}
	return scheme + "://" + strings.ToLower(u.Hostname()) + ":" + port
}

func webSurfaceSameOrigin(a, b *url.URL) bool {
	return a != nil && b != nil && webSurfaceOrigin(a) != "" && webSurfaceOrigin(a) == webSurfaceOrigin(b)
}

func webSurfaceSanitizeURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	clean := *u
	clean.User = nil
	clean.RawQuery = ""
	clean.ForceQuery = false
	clean.Fragment = ""
	return clean.String()
}

func webSurfaceSafeError(err error, u *url.URL) string {
	if err == nil {
		return ""
	}
	msg := Redact(err.Error())
	if u != nil {
		if raw := u.String(); raw != "" {
			msg = strings.ReplaceAll(msg, raw, webSurfaceSanitizeURL(u))
		}
		if u.RawQuery != "" {
			msg = strings.ReplaceAll(msg, u.RawQuery, "<redacted-query>")
		}
	}
	return msg
}

func webSurfaceGet(ctx context.Context, client *http.Client, rawURL, accept string, maxBytes int64) (*webSurfaceFetchResult, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, truncated, err := readHTTPBodyLimited(resp.Body, maxBytes)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %w", err)
	}
	finalURL := resp.Request.URL
	if finalURL == nil {
		finalURL = req.URL
	}
	return &webSurfaceFetchResult{
		status: resp.StatusCode, finalURL: finalURL, contentType: resp.Header.Get("Content-Type"), body: body, truncated: truncated,
	}, nil
}

func parseWebSurfaceHTML(body []byte, pageURL *url.URL) *webSurfacePage {
	page := &webSurfacePage{baseURL: pageURL}
	doc, err := html.Parse(strings.NewReader(string(body)))
	if err != nil || doc == nil {
		return page
	}
	baseHref := ""
	var titleText strings.Builder
	var findBaseTitle func(*html.Node)
	findBaseTitle = func(n *html.Node) {
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			if tag == "base" && baseHref == "" {
				baseHref = webSurfaceAttr(n, "href")
			}
			if tag == "title" && page.title == "" {
				var collect func(*html.Node)
				collect = func(child *html.Node) {
					if child.Type == html.TextNode {
						titleText.WriteString(child.Data)
					}
					for c := child.FirstChild; c != nil; c = c.NextSibling {
						collect(c)
					}
				}
				collect(n)
				page.title = strings.Join(strings.Fields(titleText.String()), " ")
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			findBaseTitle(c)
		}
	}
	findBaseTitle(doc)
	if baseHref != "" {
		if ref, err := url.Parse(strings.TrimSpace(baseHref)); err == nil {
			resolved := pageURL.ResolveReference(ref)
			if (resolved.Scheme == "http" || resolved.Scheme == "https") && resolved.Hostname() != "" {
				page.baseURL = resolved
			}
		}
	}

	seenScripts := map[string]bool{}
	inlineIndex := 0
	var walk func(*html.Node, *webSurfaceFormBuilder)
	walk = func(n *html.Node, currentForm *webSurfaceFormBuilder) {
		if n.Type == html.ElementNode {
			tag := strings.ToLower(n.Data)
			if tag == "script" {
				if webSurfaceScriptTypeAllowed(webSurfaceAttr(n, "type")) {
					if src := strings.TrimSpace(webSurfaceAttr(n, "src")); src != "" {
						if ref, err := url.Parse(src); err == nil {
							resolved := page.baseURL.ResolveReference(ref)
							if (resolved.Scheme == "http" || resolved.Scheme == "https") && resolved.Hostname() != "" {
								resolved.Fragment = ""
								key := resolved.String()
								if !seenScripts[key] {
									seenScripts[key] = true
									page.scriptsRef++
									if webSurfaceSameOrigin(resolved, pageURL) {
										page.scripts = append(page.scripts, resolved)
									} else {
										page.skippedExternal++
									}
								}
							}
						}
					} else if code := webSurfaceTextContent(n); strings.TrimSpace(code) != "" {
						page.inline = append(page.inline, webSurfaceInlineScript{code: code, index: inlineIndex})
						inlineIndex++
					}
				}
			}
			if tag == "form" {
				method := strings.ToUpper(strings.TrimSpace(webSurfaceAttr(n, "method")))
				if method != http.MethodGet && method != http.MethodPost {
					method = http.MethodGet
				}
				currentForm = &webSurfaceFormBuilder{action: webSurfaceAttr(n, "action"), method: method, fields: map[string]bool{}}
				actionRaw := strings.TrimSpace(currentForm.action)
				lowerAction := strings.ToLower(actionRaw)
				if actionRaw == "" {
					actionRaw = page.baseURL.String()
				}
				if strings.HasPrefix(lowerAction, "javascript:") || strings.HasPrefix(actionRaw, "#") {
					currentForm = nil
				} else if ref, err := url.Parse(actionRaw); err == nil {
					resolved := page.baseURL.ResolveReference(ref)
					resolved.Fragment = ""
					if (resolved.Scheme == "http" || resolved.Scheme == "https") && resolved.Hostname() != "" {
						if webSurfaceSameOrigin(resolved, pageURL) {
							currentForm.action = resolved.EscapedPath()
							if currentForm.action == "" {
								currentForm.action = "/"
							}
						} else {
							page.formsExternal++
							currentForm = nil
						}
					} else {
						currentForm = nil
					}
				} else {
					currentForm = nil
				}
			}
			if currentForm != nil {
				switch tag {
				case "input", "select", "textarea", "button":
					if _, disabled := webSurfaceAttrOK(n, "disabled"); !disabled {
						if name := strings.TrimSpace(webSurfaceAttr(n, "name")); name != "" && utf8.ValidString(name) && len(name) <= 128 {
							currentForm.fields[name] = true
						}
					}
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c, currentForm)
		}
		if n.Type == html.ElementNode && strings.ToLower(n.Data) == "form" && currentForm != nil {
			action := currentForm.action
			if action != "" {
				fields := webSurfaceSortedKeys(currentForm.fields)
				// action 查询参数在解析时单独保留，避免输出查询值。
				query := webSurfaceActionQuery(n, page.baseURL)
				page.forms = append(page.forms, webSurfaceForm{
					Action: action, Method: currentForm.method, Fields: fields, QueryParams: query, Source: webSurfaceSanitizeURL(pageURL),
				})
			}
		}
	}
	walk(doc, nil)
	page.forms = webSurfaceUniqueForms(page.forms)
	return page
}

func webSurfaceAttr(n *html.Node, name string) string {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val
		}
	}
	return ""
}

func webSurfaceAttrOK(n *html.Node, name string) (string, bool) {
	for _, a := range n.Attr {
		if strings.EqualFold(a.Key, name) {
			return a.Val, true
		}
	}
	return "", false
}

func webSurfaceTextContent(n *html.Node) string {
	var b strings.Builder
	var collect func(*html.Node)
	collect = func(cur *html.Node) {
		if cur.Type == html.TextNode {
			b.WriteString(cur.Data)
		}
		for c := cur.FirstChild; c != nil; c = c.NextSibling {
			collect(c)
		}
	}
	collect(n)
	return b.String()
}

func webSurfaceScriptTypeAllowed(raw string) bool {
	typ := strings.ToLower(strings.TrimSpace(raw))
	if i := strings.IndexByte(typ, ';'); i >= 0 {
		typ = strings.TrimSpace(typ[:i])
	}
	if typ == "" || typ == "module" || typ == "text/javascript" || typ == "application/javascript" || typ == "application/x-javascript" || typ == "text/ecmascript" || typ == "application/ecmascript" {
		return true
	}
	return false
}

func webSurfaceActionQuery(formNode *html.Node, base *url.URL) []string {
	raw := strings.TrimSpace(webSurfaceAttr(formNode, "action"))
	if raw == "" {
		return nil
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	resolved := base.ResolveReference(ref)
	return webSurfaceQueryNames(resolved.RawQuery)
}

func webSurfaceUniqueForms(in []webSurfaceForm) []webSurfaceForm {
	seen := map[string]bool{}
	out := make([]webSurfaceForm, 0, len(in))
	for _, f := range in {
		key := f.Method + "\x00" + f.Action + "\x00" + strings.Join(f.Fields, "\x00") + "\x00" + strings.Join(f.QueryParams, "\x00")
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Action != out[j].Action {
			return out[i].Action < out[j].Action
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func webSurfaceSortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// webSurfaceScanJavaScript 跳过注释，扫描单/双引号与模板字符串字面量。
// 它不执行 JavaScript；正则字面量可能产生少量误识别，因此最终候选还要经过
// URL 形状、同源和静态后缀过滤。
func webSurfaceScanJavaScript(src string, base *url.URL, add func(string)) {
	for i := 0; i < len(src); {
		c := src[i]
		if c == '/' && i+1 < len(src) {
			if src[i+1] == '/' {
				i += 2
				for i < len(src) && src[i] != '\n' && src[i] != '\r' {
					i++
				}
				continue
			}
			if src[i+1] == '*' {
				i += 2
				for i+1 < len(src) && !(src[i] == '*' && src[i+1] == '/') {
					i++
				}
				if i+1 < len(src) {
					i += 2
				} else {
					i = len(src)
				}
				continue
			}
			if webSurfaceRegexAllowed(src, i) {
				if end := webSurfaceRegexLiteralEnd(src, i); end > i {
					i = end
					continue
				}
			}
		}
		if c != '\'' && c != '"' && c != '`' {
			i++
			continue
		}
		quote := c
		j := i + 1
		var b strings.Builder
		oversized := false
		closed := false
		for j < len(src) {
			ch := src[j]
			if ch == '\\' {
				if j+1 >= len(src) {
					break
				}
				if quote == '`' && (src[j+1] == '\n' || src[j+1] == '\r') {
					j += 2
					continue
				}
				if !oversized {
					if b.Len() >= webSurfaceMaxJSLiteral {
						oversized = true
						b.Reset()
					} else {
						b.WriteByte(ch)
						b.WriteByte(src[j+1])
					}
				}
				j += 2
				continue
			}
			if ch == quote {
				closed = true
				j++
				break
			}
			if (ch == '\n' || ch == '\r') && quote != '`' {
				break
			}
			if !oversized {
				if b.Len() >= webSurfaceMaxJSLiteral {
					oversized = true
					b.Reset()
				} else {
					b.WriteByte(ch)
				}
			}
			j++
		}
		if closed && !oversized {
			if decoded := webSurfaceDecodeJSLiteral(b.String()); decoded != "" {
				add(decoded)
			}
		}
		if j > i {
			i = j
		} else {
			i++
		}
	}
}

// webSurfaceRegexAllowed 用前一个有效记号粗略区分正则字面量与除法。
// 这里只服务于字符串扫描：误把除法当正则最多跳过一段无字符串的表达式。
func webSurfaceRegexAllowed(src string, slash int) bool {
	j := slash - 1
	for j >= 0 && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r' || src[j] == '\n') {
		j--
	}
	if j < 0 {
		return true
	}
	switch src[j] {
	case '=', '(', '[', '{', ',', ';', ':', '!', '?', '&', '|', '+', '-', '*', '%', '^', '~', '<', '>':
		return true
	}
	if !webSurfaceIdentByte(src[j]) {
		return false
	}
	end := j + 1
	for j >= 0 && webSurfaceIdentByte(src[j]) {
		j--
	}
	switch src[j+1 : end] {
	case "return", "case", "throw", "typeof", "void", "delete", "in", "of", "yield", "await", "else", "do":
		return true
	}
	return false
}

func webSurfaceIdentByte(c byte) bool {
	return c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func webSurfaceRegexLiteralEnd(src string, slash int) int {
	j := slash + 1
	inClass := false
	for j < len(src) {
		switch src[j] {
		case '\\':
			j += 2
			continue
		case '\n', '\r':
			return -1
		case '[':
			inClass = true
		case ']':
			inClass = false
		case '/':
			if !inClass {
				j++
				for j < len(src) && (src[j] >= 'a' && src[j] <= 'z' || src[j] >= 'A' && src[j] <= 'Z') {
					j++
				}
				return j
			}
		}
		j++
	}
	return -1
}

func webSurfaceDecodeJSLiteral(raw string) string {
	var b strings.Builder
	b.Grow(len(raw))
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			b.WriteByte(raw[i])
			continue
		}
		if i+1 >= len(raw) {
			break
		}
		i++
		switch raw[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case '0':
			b.WriteByte(0)
		case 'x':
			if i+2 < len(raw) {
				if v, err := strconv.ParseUint(raw[i+1:i+3], 16, 8); err == nil {
					b.WriteByte(byte(v))
					i += 2
					continue
				}
			}
			b.WriteByte('x')
		case 'u':
			if i+1 < len(raw) && raw[i+1] == '{' {
				end := strings.IndexByte(raw[i+2:], '}')
				if end >= 0 {
					if v, err := strconv.ParseUint(raw[i+2:i+2+end], 16, 32); err == nil && v <= utf8.MaxRune {
						b.WriteRune(rune(v))
						i += 2 + end
						continue
					}
				}
				b.WriteString("u{")
			} else if i+4 < len(raw) {
				if v, err := strconv.ParseUint(raw[i+1:i+5], 16, 32); err == nil {
					b.WriteRune(rune(v))
					i += 4
					continue
				}
				b.WriteByte('u')
			} else {
				b.WriteByte('u')
			}
		default:
			b.WriteByte(raw[i])
		}
	}
	return b.String()
}

func webSurfaceEndpointCandidate(lit string, base *url.URL) (string, []string, []string, bool) {
	raw := strings.TrimSpace(lit)
	if raw == "" || len(raw) > webSurfaceMaxURLLiteral || strings.ContainsAny(raw, " \t\r\n\x00") {
		return "", nil, nil, false
	}
	lowerRaw := strings.ToLower(raw)
	for _, prefix := range []string{"data:", "blob:", "javascript:", "mailto:", "tel:", "about:", "file:"} {
		if strings.HasPrefix(lowerRaw, prefix) {
			return "", nil, nil, false
		}
	}

	var names []string
	if strings.Contains(raw, "${") {
		var b strings.Builder
		for i := 0; i < len(raw); {
			start := strings.Index(raw[i:], "${")
			if start < 0 {
				b.WriteString(raw[i:])
				break
			}
			start += i
			b.WriteString(raw[i:start])
			end := strings.IndexByte(raw[start+2:], '}')
			if end < 0 {
				return "", nil, nil, false
			}
			end += start + 2
			expr := strings.TrimSpace(raw[start+2 : end])
			if expr == "" {
				return "", nil, nil, false
			}
			names = append(names, webSurfaceTemplateParamName(expr))
			b.WriteString(fmt.Sprintf("__artex_ws_param_%d__", len(names)-1))
			i = end + 1
		}
		raw = b.String()
	}

	var resolved *url.URL
	var err error
	isRelativeRef := false
	switch {
	case strings.HasPrefix(raw, "//"):
		ref, parseErr := url.Parse(raw)
		if parseErr != nil {
			return "", nil, nil, false
		}
		resolved = base.ResolveReference(ref)
		isRelativeRef = true
	case strings.HasPrefix(raw, "/"):
		if strings.HasPrefix(raw, "/*") || raw == "/" {
			return "", nil, nil, false
		}
		ref, parseErr := url.Parse(raw)
		if parseErr != nil {
			return "", nil, nil, false
		}
		resolved = base.ResolveReference(ref)
	case strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../"):
		ref, parseErr := url.Parse(raw)
		if parseErr != nil {
			return "", nil, nil, false
		}
		resolved = base.ResolveReference(ref)
		isRelativeRef = true
	case strings.Contains(raw, "://"):
		resolved, err = url.Parse(raw)
		isRelativeRef = true
	default:
		return "", nil, nil, false
	}
	if err != nil || resolved == nil {
		return "", nil, nil, false
	}
	if isRelativeRef && !webSurfaceSameOrigin(resolved, base) {
		return "", nil, nil, false
	}
	if resolved.Scheme != "http" && resolved.Scheme != "https" {
		return "", nil, nil, false
	}

	path := resolved.EscapedPath()
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") || strings.Contains(path, "/../") {
		return "", nil, nil, false
	}
	lowerPath := strings.ToLower(path)
	if i := strings.LastIndexByte(lowerPath, '.'); i > strings.LastIndexByte(lowerPath, '/') {
		if webSurfaceStaticExt[lowerPath[i:]] {
			return "", nil, nil, false
		}
	}
	if strings.Contains(lowerPath, ".min.") {
		return "", nil, nil, false
	}
	pathParams := map[string]bool{}
	for _, match := range webSurfacePlaceholderRE.FindAllStringSubmatch(path, -1) {
		idx, convErr := strconv.Atoi(match[1])
		if convErr != nil || idx < 0 || idx >= len(names) {
			return "", nil, nil, false
		}
		pathParams[names[idx]] = true
		path = strings.ReplaceAll(path, match[0], "{"+names[idx]+"}")
	}
	for _, match := range webSurfaceColonParamRE.FindAllStringSubmatch(path, -1) {
		if len(match) > 1 && match[1] != "" {
			pathParams[match[1]] = true
		}
	}
	if path == "/" || path == "" || strings.Contains(path, "__artex_ws_param_") || len(path) > 512 {
		return "", nil, nil, false
	}
	query := webSurfaceQueryNames(resolved.RawQuery)
	return path, query, webSurfaceSortedKeys(pathParams), true
}

func webSurfaceTemplateParamName(expr string) string {
	expr = strings.TrimSpace(expr)
	if webSurfaceSimpleIdentRE.MatchString(expr) {
		return expr
	}
	fields := webSurfaceIdentRE.FindAllString(expr, -1)
	if len(fields) > 0 {
		name := fields[len(fields)-1]
		if len(name) <= 32 {
			return name
		}
	}
	return "param"
}

func webSurfaceQueryNames(rawQuery string) []string {
	if rawQuery == "" {
		return nil
	}
	seen := map[string]bool{}
	for _, part := range strings.Split(rawQuery, "&") {
		if part == "" {
			continue
		}
		key := part
		if i := strings.IndexByte(key, '='); i >= 0 {
			key = key[:i]
		}
		if decoded, err := url.QueryUnescape(key); err == nil {
			key = decoded
		}
		if key == "" || strings.HasPrefix(key, "__artex_ws_param_") || len(key) > 128 || strings.ContainsAny(key, "\r\n\x00") {
			continue
		}
		seen[key] = true
	}
	return webSurfaceSortedKeys(seen)
}
