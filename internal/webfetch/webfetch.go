// Adapted from github.com/Autumn-27/norma/tool/webfetch.go at v0.4.3.
// Keep the SDK tool metadata and fetch/render behavior; use ARTEX's explicit
// HTTP identity for both the proxy attempt and its direct fallback. This local
// adapter is needed until the SDK exposes request headers in actool.WebFetchConfig.
package webfetch

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/artex/internal/httpidentity"
	"github.com/Autumn-27/artex/internal/netguard"
	"github.com/Autumn-27/artex/internal/toolguard"
	actool "github.com/Autumn-27/norma/tool"
	"golang.org/x/net/html"
)

// New keeps the SDK's schema, permission checks and tool metadata.
func New(cfg actool.WebFetchConfig) actool.CoreTool {
	tool, _ := NewSessionTool(cfg)
	return tool
}

// NewSessionTool is New plus the idle-connection closer for the tool's
// HTTP clients. A fresh tool (and 1–2 Transports) is built per agent
// session; the session owner must call closeIdle when the session ends so
// pooled sockets/goroutines do not accumulate for the process lifetime.
// IdleConnTimeout bounds the leak for callers that cannot close, but
// explicit close releases them immediately at session end.
func NewSessionTool(cfg actool.WebFetchConfig) (actool.CoreTool, func()) {
	base := actool.NewWebFetch(cfg)
	run, closeIdle := webFetchRunner(cfg)
	return actool.Build(actool.Spec{
		Name: base.Name(), Description: base.Description(), Prompt: base.Prompt(),
		Schema: base.InputSchema(), Permissions: base.CheckPermissions,
		ReadOnly: base.IsReadOnly, Concurrent: base.IsConcurrencySafe,
		Run: run,
	}), closeIdle
}

const maxFetchBytes = 2 << 20 // 2 MiB

// fetchAttemptTimeout is the per-attempt budget: the proxied attempt and the
// direct fallback each get a fresh one, so a hanging proxy cannot eat the
// fallback's budget and make it time out on arrival. A var so tests can
// shrink it.
var fetchAttemptTimeout = 30 * time.Second

// newFetchClient returns an HTTP client honoring the proxy / TLS config.
// Configuration errors are returned, never silently degraded: a malformed
// proxy must not quietly become a direct connection (which would also drop
// the SSRF dial guard), and a bad CA must not quietly become system-roots
// verification that fails later with a misleading TLS error.
func newFetchClient(cfg actool.WebFetchConfig) (*http.Client, error) {
	// Not a zero-value Transport: idle connections must expire (the zero
	// value keeps them forever), and HTTP/2 must be attempted explicitly —
	// a custom DialContext/TLSClientConfig otherwise disables it silently
	// and h2-only sites fail in a way the direct fallback cannot fix.
	// Values mirror http.DefaultTransport where they overlap.
	tr := &http.Transport{
		ForceAttemptHTTP2:     true,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		// 响应头超时略小于单次尝试预算（fetchAttemptTimeout），挂死的上游
		// 不必等满整个预算才失败；直连路径的 DialContext 由 netguard 提供。
		ResponseHeaderTimeout: 25 * time.Second,
	}
	if cfg.Proxy == "" {
		// Direct dial from the control plane: enforce the SSRF policy per
		// connection (covers redirects and DNS rebinding).
		tr.DialContext = netguard.DialContext
	} else {
		pu, err := url.Parse(cfg.Proxy)
		if err != nil {
			return nil, fmt.Errorf("webfetch: 代理 URL 解析失败 %q: %w", cfg.Proxy, err)
		}
		switch pu.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return nil, fmt.Errorf("webfetch: 代理 URL scheme 不支持 %q（需 http/https/socks5）: %q", pu.Scheme, cfg.Proxy)
		}
		if pu.Host == "" {
			return nil, fmt.Errorf("webfetch: 代理 URL 缺少 host: %q", cfg.Proxy)
		}
		tr.Proxy = http.ProxyURL(pu)
	}
	// Validate the CA whenever one is configured, even under InsecureTLS:
	// a stale/unreadable CA path is a configuration error the operator
	// should see, not a silent no-op.
	var caPool *x509.CertPool
	if cfg.CACert != "" {
		pem, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("webfetch: 读取 CA 证书失败 %q: %w", cfg.CACert, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("webfetch: 读取系统证书池失败: %w", err)
		}
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("webfetch: CA 证书 PEM 解析失败（无有效证书）: %q", cfg.CACert)
		}
		caPool = pool
	}
	switch {
	case cfg.InsecureTLS:
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	case caPool != nil:
		// Trust the proxy's CA in addition to the system roots, so certs it
		// re-signs verify while every other connection stays fully checked.
		tr.TLSClientConfig = &tls.Config{RootCAs: caPool}
	}
	// Client.Timeout 是兜底上界（单次尝试另有 ctx 预算）；+5s 宽限让
	// ctx 先到期，错误信息保留 context deadline 语义。
	return &http.Client{Transport: tr, Timeout: fetchAttemptTimeout + 5*time.Second, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("webfetch: 重定向超过 10 跳")
		}
		// 每跳重定向经 CheckGate：现仅 ARTEX_EMERGENCY_STOP 可能拦截，不查 Scope。
		return toolguard.CheckGate(req.Context(), "webfetch", "GET "+req.URL.String())
	}}, nil
}

// proxyLikelyErr reports whether a fetch error is the kind a recording/MITM proxy
// introduces — a closed tunnel (EOF / connection reset), a failed CONNECT, or a
// TLS/HTTP2 mismatch — so a direct (no-proxy) retry may succeed. Name-resolution
// failures and caller cancellation/timeout are target- or caller-side problems a
// direct retry won't fix, so those return false (no retry).
func proxyLikelyErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	for _, n := range []string{"no such host", "context canceled", "context deadline", "timeout"} {
		if strings.Contains(s, n) {
			return false
		}
	}
	for _, p := range []string{
		"eof", "connection reset", "connection refused", "proxyconnect",
		"broken pipe", "forcibly closed", "malformed", "http2", "http/2",
		"tls:", "protocol error",
	} {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}

// staticAssetExts are file extensions WebFetch refuses: linked resources (scripts,
// styles, source maps, images, fonts, media, wasm) that are not page content.
var staticAssetExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".css": true, ".map": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true,
	".webp": true, ".avif": true, ".ico": true, ".bmp": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".wasm": true, ".mp4": true, ".webm": true, ".mp3": true, ".wav": true, ".ogg": true,
}

// staticAssetExt returns the offending extension (with dot) if rawURL points at a
// static asset, or "" otherwise. The query string and fragment are ignored, so
// "/app.js?v=3" is still caught.
func staticAssetExt(rawURL string) string {
	path := rawURL
	if u, err := url.Parse(rawURL); err == nil {
		path = u.Path
	}
	if i := strings.LastIndexByte(path, '/'); i >= 0 {
		path = path[i+1:] // last segment only
	}
	dot := strings.LastIndexByte(path, '.')
	if dot < 0 {
		return ""
	}
	if ext := strings.ToLower(path[dot:]); staticAssetExts[ext] {
		return ext
	}
	return ""
}

// fetchOutcome is one completed attempt: status/headers plus the body as
// read. readErr/truncated describe an incomplete body so the caller can
// annotate it instead of presenting a partial body as a clean success.
type fetchOutcome struct {
	statusCode int
	header     http.Header
	body       []byte
	readErr    error // body read failed mid-stream; body holds what arrived
	truncated  bool  // body exceeded maxFetchBytes and was cut
	attemptCtx context.Context
}

// logHost extracts just the host for server logs: full URLs can carry
// signed query strings/tokens that do not belong in the log file.
func logHost(rawURL string) string {
	if u, err := url.Parse(rawURL); err == nil && u.Host != "" {
		return u.Host
	}
	return "(unparseable)"
}

// loggableErr strips the *url.Error wrapper (which embeds the full URL)
// for server logs, keeping the underlying transport cause.
func loggableErr(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return err
}

// webFetchRunner builds the fetch closure plus closeIdle, which closes the
// pooled idle connections of both clients (proxied + direct fallback) at
// session end. Safe to call more than once and when cfgErr != nil.
func webFetchRunner(cfg actool.WebFetchConfig) (func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error), func()) {
	client, cfgErr := newFetchClient(cfg)
	// direct is the no-proxy fallback used when a proxied fetch fails for a
	// proxy-caused reason (closed tunnel / failed CONNECT / TLS or HTTP2
	// mismatch / proxy 502-504 / proxy attempt timeout): it bypasses the
	// configured proxy so a recording/MITM hiccup doesn't fail an
	// otherwise-reachable URL. nil when no proxy is configured (nothing to
	// bypass).
	var direct *http.Client
	if cfgErr == nil && cfg.Proxy != "" {
		direct, cfgErr = newFetchClient(actool.WebFetchConfig{InsecureTLS: cfg.InsecureTLS})
	}
	if cfgErr != nil {
		// Visible in the server log at construction and in every tool result;
		// no request is ever issued on a misconfigured client (in particular
		// a bad proxy never degrades into an unguarded direct fetch).
		log.Printf("[webfetch] 配置错误，抓取已禁用直至修正: %v", cfgErr)
	}
	closeIdle := func() {
		closed := 0
		for _, c := range []*http.Client{client, direct} {
			if c == nil {
				continue
			}
			if tr, ok := c.Transport.(*http.Transport); ok {
				tr.CloseIdleConnections()
				closed++
			}
		}
		if closed > 0 {
			log.Printf("[webfetch] session 结束，关闭 %d 个 client 的空闲连接", closed)
		}
	}
	return func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
		var in struct {
			URL     string `json:"url"`
			Extract bool   `json:"extract"`
		}
		if err := json.Unmarshal(input, &in); err != nil {
			return actool.Result{}, err
		}
		if cfgErr != nil {
			return actool.Errorf("Error: webfetch 配置错误，未发出请求: " + cfgErr.Error()), nil
		}
		if !strings.HasPrefix(in.URL, "http://") && !strings.HasPrefix(in.URL, "https://") {
			return actool.Errorf("Error: url must start with http:// or https://"), nil
		}
		if ext := staticAssetExt(in.URL); ext != "" {
			return actool.Errorf("Error: WebFetch does not fetch static assets (" + ext + " file). It reads HTML pages, documentation, and API responses — not linked resources like scripts, styles, images, or fonts. Fetch the page that references this asset instead."), nil
		}
		// 与 Bash/自定义工具/MCP 同走 CheckGate：不查 Scope，
		// 仅 ARTEX_EMERGENCY_STOP 环境变量可能拦截。
		if err := toolguard.CheckGate(ctx, "webfetch", "GET "+in.URL); err != nil {
			return actool.Errorf("Error: " + err.Error()), nil
		}
		userAgent := httpidentity.UserAgent()
		// attempt runs one fetch under its OWN fresh budget derived from the
		// caller's ctx, so the fallback never inherits a nearly-exhausted
		// deadline from the proxied attempt.
		attempt := func(c *http.Client) (*fetchOutcome, error) {
			cctx, cancel := context.WithTimeout(ctx, fetchAttemptTimeout)
			defer cancel()
			req, err := http.NewRequestWithContext(cctx, http.MethodGet, in.URL, nil)
			if err != nil {
				return nil, err
			}
			req.Header.Set("User-Agent", userAgent)
			resp, err := c.Do(req)
			if err != nil {
				return &fetchOutcome{attemptCtx: cctx}, err
			}
			defer resp.Body.Close()
			// +1 sentinel distinguishes "exactly at the cap" from "cut off".
			body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxFetchBytes+1))
			out := &fetchOutcome{statusCode: resp.StatusCode, header: resp.Header, body: body, readErr: readErr, attemptCtx: cctx}
			if len(body) > maxFetchBytes {
				out.body = body[:maxFetchBytes]
				out.truncated = true
			}
			return out, nil
		}
		out, err := attempt(client)
		fellBack := false
		if direct != nil && shouldFallback(ctx, out, err) {
			proxyStatus := 0
			if out != nil {
				proxyStatus = out.statusCode
			}
			// Server-side trace of the bypass (host only): a fetch that
			// skipped the recording proxy must not be an audit blind spot.
			if proxyStatus != 0 {
				log.Printf("[webfetch] host=%s 代理返回 %d，尝试直连回退", logHost(in.URL), proxyStatus)
			} else {
				log.Printf("[webfetch] host=%s 经代理失败，尝试直连回退: %v", logHost(in.URL), loggableErr(err))
			}
			if out2, err2 := attempt(direct); err2 == nil {
				out, err, fellBack = out2, nil, true
				log.Printf("[webfetch] host=%s 直连回退成功 status=%d（本次未经记录代理）", logHost(in.URL), out.statusCode)
			} else if proxyStatus != 0 {
				// The proxy answered 502/504 and direct failed too: report
				// both, not just the direct error.
				log.Printf("[webfetch] host=%s 代理返回 %d 且直连回退失败: %v", logHost(in.URL), proxyStatus, loggableErr(err2))
				return actool.Errorf(fmt.Sprintf("Error fetching URL: 代理返回 %d，直连回退亦失败: %v", proxyStatus, err2)), nil
			} else {
				log.Printf("[webfetch] host=%s 直连回退亦失败: %v", logHost(in.URL), loggableErr(err2))
				err = err2 // surface the direct failure (more representative of the target)
			}
		}
		if err != nil {
			log.Printf("[webfetch] host=%s 抓取失败: %v", logHost(in.URL), loggableErr(err))
			return actool.Errorf("Error fetching URL: " + err.Error()), nil
		}
		if out.readErr != nil {
			log.Printf("[webfetch] host=%s 响应体读取不完整（已读 %d 字节）: %v", logHost(in.URL), len(out.body), loggableErr(out.readErr))
		}
		body := out.body
		header := fmt.Sprintf("[%d %s] %s\n", out.statusCode, http.StatusText(out.statusCode), in.URL)
		if fellBack {
			header += "（经代理失败，已直连回退；本次抓取未经记录代理）\n"
		}
		if out.readErr != nil {
			header += fmt.Sprintf("（警告：响应体读取不完整，以下为已读到的 %d 字节残缺内容：%v）\n", len(body), out.readErr)
		}
		if out.truncated {
			header += fmt.Sprintf("（警告：响应体超过 %d 字节上限，已截断）\n", maxFetchBytes)
		}
		// Cheap fingerprint signal that HTML→Markdown would otherwise hide.
		if sv := out.header.Get("Server"); sv != "" {
			header += "Server: " + sv + "\n"
		}
		if xp := out.header.Get("X-Powered-By"); xp != "" {
			header += "X-Powered-By: " + xp + "\n"
		}

		var rendered string
		if strings.Contains(strings.ToLower(out.header.Get("content-type")), "html") {
			doc, perr := html.Parse(strings.NewReader(string(body)))
			if perr != nil { // html.Parse is lenient; this is effectively unreachable
				rendered = string(body)
			} else {
				rendered = htmlToMarkdown(doc)
				if in.Extract {
					if recon := extractRecon(doc); recon != "" {
						rendered += "\n\n" + recon
					}
				}
			}
		} else {
			rendered = string(body)
		}
		return actool.Text(truncate(header+strings.TrimSpace(rendered), 50000)), nil
	}, closeIdle
}

// shouldFallback reports whether a proxied attempt failed in a way a direct
// retry may fix: a proxy-caused transport error, a proxy HTTP-layer failure
// (502/504 — how MITM tunnel failures usually surface, as a response rather
// than a transport error), or the proxied attempt exhausting its own budget
// while the caller is still alive (a hanging proxy). Caller cancellation /
// deadline never falls back.
func shouldFallback(ctx context.Context, out *fetchOutcome, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	if err == nil {
		return out != nil && (out.statusCode == http.StatusBadGateway || out.statusCode == http.StatusGatewayTimeout)
	}
	if proxyLikelyErr(err) {
		return true
	}
	// Attempt-budget timeout with a live caller: the proxy hung. (A caller
	// deadline is excluded above; proxyLikelyErr alone would reject every
	// timeout, including this proxy-side one.)
	return out != nil && errors.Is(out.attemptCtx.Err(), context.DeadlineExceeded)
}

var (
	reWS         = regexp.MustCompile(`[ \t]+`)
	reLineTrim   = regexp.MustCompile(` *\n *`) // strip spaces hugging a newline
	reBlankLines = regexp.MustCompile(`\n{2,}`) // collapse blank lines → one newline
	// reEndpoint matches quoted absolute URLs and root-relative paths in inline JS.
	reEndpoint = regexp.MustCompile("[\"'`](https?://[^\"'`\\s]+|/[A-Za-z0-9._~$&'()*+,;=:@%/?#\\[\\]-]{2,})[\"'`]")
)

// skipMarkdown are elements whose subtree carries no readable prose.
var skipMarkdown = map[string]bool{"script": true, "style": true, "noscript": true, "svg": true, "template": true}

// htmlToMarkdown renders the visible content of a parsed document as Markdown.
// Text nodes are already entity-decoded by the parser, so no unescaping is needed.
func htmlToMarkdown(doc *html.Node) string {
	var b strings.Builder
	renderNode(&b, doc)
	s := reWS.ReplaceAllString(b.String(), " ")
	s = reLineTrim.ReplaceAllString(s, "\n")   // drop indentation / trailing spaces per line
	s = reBlankLines.ReplaceAllString(s, "\n") // no blank lines — compact, token-lean output
	return strings.TrimSpace(s)
}

func renderNode(b *strings.Builder, n *html.Node) {
	switch n.Type {
	case html.TextNode:
		b.WriteString(strings.ReplaceAll(n.Data, "\n", " "))
		return
	case html.ElementNode:
		if skipMarkdown[n.Data] {
			return
		}
	default:
		if n.Type != html.DocumentNode {
			return
		}
	}
	tag := ""
	if n.Type == html.ElementNode {
		tag = n.Data
	}
	switch tag {
	case "h1", "h2", "h3", "h4", "h5", "h6":
		b.WriteString("\n\n" + strings.Repeat("#", int(tag[1]-'0')) + " ")
		renderChildren(b, n)
		b.WriteString("\n\n")
	case "title":
		b.WriteString("\n\n# ")
		renderChildren(b, n)
		b.WriteString("\n\n")
	case "p", "div", "section", "article", "header", "footer", "main", "ul", "ol", "table", "tr", "blockquote":
		b.WriteString("\n\n")
		renderChildren(b, n)
		b.WriteString("\n\n")
	case "br":
		b.WriteString("\n")
	case "hr":
		b.WriteString("\n\n---\n\n")
	case "li":
		b.WriteString("\n- ")
		renderChildren(b, n)
	case "a":
		var inner strings.Builder
		renderChildren(&inner, n)
		text := strings.TrimSpace(inner.String())
		if href := attr(n, "href"); href != "" && text != "" {
			fmt.Fprintf(b, "[%s](%s)", text, href)
		} else {
			b.WriteString(text)
		}
	case "img":
		if src := attr(n, "src"); src != "" {
			fmt.Fprintf(b, "![%s](%s)", attr(n, "alt"), src)
		}
	case "strong", "b":
		b.WriteString("**")
		renderChildren(b, n)
		b.WriteString("**")
	case "em", "i":
		b.WriteString("*")
		renderChildren(b, n)
		b.WriteString("*")
	case "code":
		b.WriteString("`")
		renderChildren(b, n)
		b.WriteString("`")
	case "pre":
		var inner strings.Builder
		textOnly(&inner, n)
		b.WriteString("\n\n```\n" + strings.TrimSpace(inner.String()) + "\n```\n\n")
	default:
		renderChildren(b, n)
	}
}

func renderChildren(b *strings.Builder, n *html.Node) {
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		renderNode(b, c)
	}
}

// extractRecon walks the document for security-relevant signal that Markdown
// rendering drops: comments, script sources, inline endpoints, forms, meta, links.
func extractRecon(doc *html.Node) string {
	var comments, scriptSrcs, inlineEndpoints, forms, metas, links []string
	seenLink := map[string]bool{}

	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		switch n.Type {
		case html.CommentNode:
			if c := oneLine(n.Data, 300); c != "" {
				comments = append(comments, c)
			}
		case html.ElementNode:
			switch n.Data {
			case "script":
				if src := attr(n, "src"); src != "" {
					scriptSrcs = append(scriptSrcs, src)
				} else {
					var body strings.Builder
					textOnly(&body, n)
					for _, m := range reEndpoint.FindAllStringSubmatch(body.String(), 40) {
						inlineEndpoints = append(inlineEndpoints, m[1])
					}
				}
			case "form":
				forms = append(forms, describeForm(n))
			case "meta":
				name := attr(n, "name")
				if name == "" {
					name = attr(n, "property")
				}
				if content := attr(n, "content"); name != "" && content != "" {
					metas = append(metas, name+"="+oneLine(content, 120))
				}
			case "a", "link":
				if h := attr(n, "href"); h != "" && !seenLink[h] {
					seenLink[h] = true
					links = append(links, h)
				}
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(doc)

	var b strings.Builder
	b.WriteString("=== RECON ===")
	reconSection(&b, "COMMENTS", comments)
	reconSection(&b, "SCRIPTS (src)", dedup(scriptSrcs))
	reconSection(&b, "INLINE ENDPOINTS", dedup(inlineEndpoints))
	reconSection(&b, "FORMS", forms)
	reconSection(&b, "META", metas)
	reconSection(&b, "LINKS", capSlice(links, 100))
	if b.Len() == len("=== RECON ===") {
		return "" // nothing worth reporting
	}
	return b.String()
}

// describeForm summarizes a <form> as "METHOD action → name(type[=value]) …".
// Hidden inputs keep their value (CSRF tokens, parameter defaults matter in recon).
func describeForm(form *html.Node) string {
	method := strings.ToUpper(attr(form, "method"))
	if method == "" {
		method = "GET"
	}
	var inputs []string
	var walk func(n *html.Node)
	walk = func(n *html.Node) {
		if n.Type == html.ElementNode {
			switch n.Data {
			case "input", "textarea", "select":
				typ := attr(n, "type")
				if typ == "" {
					typ = n.Data
				}
				desc := attr(n, "name") + "(" + typ
				if typ == "hidden" {
					if v := attr(n, "value"); v != "" {
						desc += "=" + oneLine(v, 60)
					}
				}
				inputs = append(inputs, desc+")")
			}
		}
		for c := n.FirstChild; c != nil; c = c.NextSibling {
			walk(c)
		}
	}
	walk(form)
	return fmt.Sprintf("%s %s → %s", method, attr(form, "action"), strings.Join(inputs, " "))
}

// --- small helpers ---

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Key == key {
			return a.Val
		}
	}
	return ""
}

func textOnly(b *strings.Builder, n *html.Node) {
	if n.Type == html.TextNode {
		b.WriteString(n.Data)
		return
	}
	for c := n.FirstChild; c != nil; c = c.NextSibling {
		textOnly(b, c)
	}
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

func reconSection(b *strings.Builder, title string, items []string) {
	if len(items) == 0 {
		return
	}
	b.WriteString("\n\n## " + title + "\n")
	for _, it := range items {
		b.WriteString("- " + it + "\n")
	}
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	out := in[:0:0]
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func capSlice(in []string, n int) []string {
	if len(in) <= n {
		return in
	}
	return append(in[:n:n], fmt.Sprintf("… (%d more)", len(in)-n))
}

// truncate retains the SDK's head/tail output limit.
func truncate(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	half := max / 2
	return s[:half] + fmt.Sprintf("\n\n... [%d characters truncated] ...\n\n", len(s)-max) + s[len(s)-half:]
}
