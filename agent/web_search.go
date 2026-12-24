package agent

// 扩展网络搜索来源（作者：火柴(huocai250)，参考 ARTEX / ARTEX-Pro /
// 内网扩展版 / wpsec，AGPL-3.0）。
//
// norma 内置 web_search 只支持 ddgs / brave-free / tavily，DeepSeek 走
// deepseek_search.go。这里补齐其余来源，统一以同名 web_search 工具下发：
//   免 Key（公开搜索页解析）：bing / baidu / sogou / so360
//   需 Key：google（Custom Search，需 Key+搜索引擎 ID cx）/ serpapi /
//           serper / exa
// Google 官方无免 Key 搜索接口，网页抓取会被验证码拦截，故 Google 走
// Custom Search JSON API。免 Key 来源解析的是公开结果页，可能被对方限流/
// 验证码拦截，失败时返回明确错误，不伪造结果。

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// customSearchBackends 是本文件实现的来源（norma 内置工具需关闭，避免同名冲突）。
var customSearchBackends = map[string]bool{
	"bing": true, "baidu": true, "sogou": true, "so360": true,
	"google": true, "serpapi": true, "serper": true, "exa": true,
}

// keyedSearchBackends 需要 API Key（google 还需要 cx）。
var keyedSearchBackends = map[string]bool{
	"google": true, "serpapi": true, "serper": true, "exa": true,
}

// IsCustomSearchBackend 报告 backend 是否由本文件实现。
func IsCustomSearchBackend(backend string) bool {
	return customSearchBackends[strings.TrimSpace(backend)]
}

// SearchBackendNeedsKey 报告 backend 是否必须填 Key 才能用。
func SearchBackendNeedsKey(backend string) bool {
	return keyedSearchBackends[strings.TrimSpace(backend)]
}

// normaWebSearchEnabled：norma 内置 web_search 只在 ddgs/brave-free/tavily 时开；
// deepseek 与本文件来源用自有工具，关掉内置避免同名/未知 backend。
func normaWebSearchEnabled(ws WebSearchOpts) bool {
	return ws.Enabled && ws.Backend != "deepseek" && !IsCustomSearchBackend(ws.Backend)
}

// webSearchTools 返回自有搜索工具（DeepSeek + 扩展来源），供各 agent 挂载。
func webSearchTools(ws WebSearchOpts) []actool.CoreTool {
	tools := deepSeekTools(ws)
	if !ws.Enabled || !IsCustomSearchBackend(ws.Backend) {
		return tools
	}
	if SearchBackendNeedsKey(ws.Backend) && strings.TrimSpace(ws.SearchAPIKey) == "" {
		return tools
	}
	if ws.Backend == "google" && strings.TrimSpace(ws.SearchEngineID) == "" {
		return tools
	}
	backend := ws.Backend
	return append(tools, actool.Build(actool.Spec{
		Name:        "web_search",
		Description: "Search the web (" + backend + ") and return ranked titles, URLs, and snippets.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"query": map[string]any{"type": "string", "description": "Search query"},
			"count": map[string]any{"type": "integer", "description": "Maximum results (1-10)"},
		}, "required": []any{"query"}},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, input json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			var args struct {
				Query string `json:"query"`
				Count int    `json:"count"`
			}
			if err := json.Unmarshal(input, &args); err != nil || strings.TrimSpace(args.Query) == "" {
				return actool.Errorf("web_search: query is required"), nil
			}
			results, err := SearchWeb(ctx, ws, args.Query, args.Count)
			if err != nil {
				return actool.Errorf("web_search (" + backend + ") failed: " + err.Error()), nil
			}
			if len(results) == 0 {
				return actool.Text("No results for: " + args.Query), nil
			}
			var b strings.Builder
			for i, r := range results {
				fmt.Fprintf(&b, "%d. %s\n   %s\n   %s\n", i+1, r.Title, r.URL, r.Snippet)
			}
			return actool.Text(strings.TrimSpace(b.String())), nil
		},
	}))
}

// SearchResult 是一条搜索结果。
type SearchResult struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Snippet string `json:"snippet"`
}

func searchClient(proxy string) (*http.Client, error) {
	client := &http.Client{Timeout: 30 * time.Second}
	if p := strings.TrimSpace(proxy); p != "" {
		parsed, err := url.Parse(p)
		if err != nil || parsed.Scheme == "" || parsed.Host == "" {
			return nil, fmt.Errorf("invalid search proxy URL")
		}
		client.Transport = &http.Transport{Proxy: http.ProxyURL(parsed)}
	}
	return client, nil
}

const searchUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// SearchWeb 按 ws.Backend 执行一次搜索（扩展来源）。count 夹到 1-10。
func SearchWeb(ctx context.Context, ws WebSearchOpts, query string, count int) ([]SearchResult, error) {
	if count <= 0 {
		count = 5
	}
	if count > 10 {
		count = 10
	}
	client, err := searchClient(ws.Proxy)
	if err != nil {
		return nil, err
	}
	switch ws.Backend {
	case "bing":
		return searchBing(ctx, client, query, count)
	case "baidu":
		return searchHTML(ctx, client, "https://www.baidu.com/s?wd="+url.QueryEscape(query)+"&rn="+strconv.Itoa(count), parseBaidu, "百度")
	case "sogou":
		return searchHTML(ctx, client, "https://www.sogou.com/web?query="+url.QueryEscape(query), parseSogou, "搜狗")
	case "so360":
		return searchHTML(ctx, client, "https://www.so.com/s?q="+url.QueryEscape(query), parseSo360, "360搜索")
	case "google":
		return searchGoogleCSE(ctx, client, ws, query, count)
	case "serpapi":
		return searchSerpAPI(ctx, client, ws, query, count)
	case "serper":
		return searchSerper(ctx, client, ws, query, count)
	case "exa":
		return searchExa(ctx, client, ws, query, count)
	}
	return nil, fmt.Errorf("unsupported search backend %q", ws.Backend)
}

func fetchSearchPage(ctx context.Context, client *http.Client, rawURL string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", searchUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Header.Set("Accept-Language", "zh-CN,zh;q=0.9,en;q=0.8")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return string(body), nil
}

func searchHTML(ctx context.Context, client *http.Client, rawURL string, parse func(string, int) []SearchResult, name string) ([]SearchResult, error) {
	page, err := fetchSearchPage(ctx, client, rawURL)
	if err != nil {
		return nil, fmt.Errorf("%s搜索请求失败: %w", name, err)
	}
	if strings.Contains(page, "验证码") || strings.Contains(page, "wappass.baidu.com") || strings.Contains(page, "antispider") {
		return nil, fmt.Errorf("%s触发了验证码/反爬拦截，可换出口代理或改用其他来源", name)
	}
	results := parse(page, 10)
	if len(results) == 0 {
		return nil, fmt.Errorf("%s未解析到结果（页面结构变化或被限流）", name)
	}
	return results, nil
}

func searchBing(ctx context.Context, client *http.Client, query string, count int) ([]SearchResult, error) {
	// www.bing.com 优先，失败/无结果时退 cn.bing.com（国内直连更稳）。
	var lastErr error
	for _, host := range []string{"www.bing.com", "cn.bing.com"} {
		u := "https://" + host + "/search?q=" + url.QueryEscape(query) + "&count=" + strconv.Itoa(count) + "&setlang=zh-CN"
		page, err := fetchSearchPage(ctx, client, u)
		if err != nil {
			lastErr = err
			continue
		}
		if results := parseBing(page, count); len(results) > 0 {
			return results, nil
		}
		lastErr = fmt.Errorf("未解析到结果")
	}
	return nil, fmt.Errorf("Bing 搜索失败: %v（可能被限流，可配出口代理）", lastErr)
}

var (
	tagRe      = regexp.MustCompile(`(?s)<[^>]+>`)
	spaceRe    = regexp.MustCompile(`\s+`)
	bingItemRe = regexp.MustCompile(`(?s)<li class="b_algo".*?</li>`)
	bingLinkRe = regexp.MustCompile(`(?s)<h2[^>]*>\s*<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>`)
	bingSnipRe = regexp.MustCompile(`(?s)<p[^>]*>(.*?)</p>`)
	h3LinkRe   = regexp.MustCompile(`(?s)<h3[^>]*>.*?<a[^>]+href="([^"]+)"[^>]*>(.*?)</a>`)
	baiduAbsRe = regexp.MustCompile(`(?s)class="[^"]*c-abstract[^"]*"[^>]*>(.*?)</(?:div|span)>`)
	sogouSnip  = regexp.MustCompile(`(?s)class="[^"]*(?:txt-info|ft)[^"]*"[^>]*>(.*?)</(?:div|p)>`)
	soSnipRe   = regexp.MustCompile(`(?s)class="[^"]*res-desc[^"]*"[^>]*>(.*?)</p>`)
)

func cleanText(s string) string {
	return strings.TrimSpace(spaceRe.ReplaceAllString(html.UnescapeString(tagRe.ReplaceAllString(s, " ")), " "))
}

func parseBing(page string, count int) []SearchResult {
	var out []SearchResult
	for _, item := range bingItemRe.FindAllString(page, -1) {
		m := bingLinkRe.FindStringSubmatch(item)
		if m == nil {
			continue
		}
		r := SearchResult{Title: cleanText(m[2]), URL: unwrapBingURL(html.UnescapeString(m[1]))}
		if sm := bingSnipRe.FindStringSubmatch(item); sm != nil {
			r.Snippet = cleanText(sm[1])
		}
		if r.Title != "" && strings.HasPrefix(r.URL, "http") {
			out = append(out, r)
		}
		if len(out) >= count {
			break
		}
	}
	return out
}

// unwrapBingURL 把 Bing 跳转链接（/ck/a?...&u=a1<base64url>）还原为真实 URL。
func unwrapBingURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || !strings.Contains(u.Path, "/ck/a") {
		return raw
	}
	v := u.Query().Get("u")
	if !strings.HasPrefix(v, "a1") {
		return raw
	}
	decoded, err := base64.RawURLEncoding.DecodeString(v[2:])
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(v[2:])
		if err != nil {
			return raw
		}
	}
	if strings.HasPrefix(string(decoded), "http") {
		return string(decoded)
	}
	return raw
}

// parseH3 通用 h3>a 标题链接解析（百度/搜狗/360 结果页同构），snippet 用各站正则在标题后就近找。
func parseH3(page string, count int, snipRe *regexp.Regexp) []SearchResult {
	var out []SearchResult
	locs := h3LinkRe.FindAllStringSubmatchIndex(page, -1)
	for i, loc := range locs {
		title := cleanText(page[loc[4]:loc[5]])
		link := html.UnescapeString(page[loc[2]:loc[3]])
		if title == "" || !strings.HasPrefix(link, "http") {
			continue
		}
		end := len(page)
		if i+1 < len(locs) {
			end = locs[i+1][0]
		}
		if end-loc[1] > 4000 {
			end = loc[1] + 4000
		}
		r := SearchResult{Title: title, URL: link}
		if sm := snipRe.FindStringSubmatch(page[loc[1]:end]); sm != nil {
			r.Snippet = cleanText(sm[1])
		}
		out = append(out, r)
		if len(out) >= count {
			break
		}
	}
	return out
}

func parseBaidu(page string, count int) []SearchResult { return parseH3(page, count, baiduAbsRe) }
func parseSogou(page string, count int) []SearchResult { return parseH3(page, count, sogouSnip) }
func parseSo360(page string, count int) []SearchResult { return parseH3(page, count, soSnipRe) }

// ---- 需 Key 来源 ----

func searchJSON(ctx context.Context, client *http.Client, method, rawURL string, headers map[string]string, body []byte, name string) (map[string]any, error) {
	var reader io.Reader
	if body != nil {
		reader = strings.NewReader(string(body))
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s 请求失败: %w", name, err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(raw))
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return nil, fmt.Errorf("%s 返回 HTTP %d: %s", name, resp.StatusCode, msg)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("%s 返回了无效 JSON", name)
	}
	return out, nil
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func resultsFromItems(items []any, count int, titleKeys, urlKeys, snipKeys []string) []SearchResult {
	var out []SearchResult
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			continue
		}
		r := SearchResult{Title: strField(m, titleKeys...), URL: strField(m, urlKeys...), Snippet: strField(m, snipKeys...)}
		if r.Title == "" || r.URL == "" {
			continue
		}
		out = append(out, r)
		if len(out) >= count {
			break
		}
	}
	return out
}

func searchGoogleCSE(ctx context.Context, client *http.Client, ws WebSearchOpts, query string, count int) ([]SearchResult, error) {
	key := strings.TrimSpace(ws.SearchAPIKey)
	cx := strings.TrimSpace(ws.SearchEngineID)
	if key == "" || cx == "" {
		return nil, fmt.Errorf("Google Custom Search 需要 API Key 和搜索引擎 ID（cx）")
	}
	u := "https://www.googleapis.com/customsearch/v1?key=" + url.QueryEscape(key) +
		"&cx=" + url.QueryEscape(cx) + "&q=" + url.QueryEscape(query) + "&num=" + strconv.Itoa(count)
	data, err := searchJSON(ctx, client, http.MethodGet, u, nil, nil, "Google Custom Search")
	if err != nil {
		return nil, err
	}
	items, _ := data["items"].([]any)
	return resultsFromItems(items, count, []string{"title"}, []string{"link"}, []string{"snippet"}), nil
}

func searchSerpAPI(ctx context.Context, client *http.Client, ws WebSearchOpts, query string, count int) ([]SearchResult, error) {
	key := strings.TrimSpace(ws.SearchAPIKey)
	if key == "" {
		return nil, fmt.Errorf("SerpApi 需要 API Key")
	}
	u := "https://serpapi.com/search.json?engine=google&q=" + url.QueryEscape(query) +
		"&num=" + strconv.Itoa(count) + "&api_key=" + url.QueryEscape(key)
	data, err := searchJSON(ctx, client, http.MethodGet, u, nil, nil, "SerpApi")
	if err != nil {
		return nil, err
	}
	items, _ := data["organic_results"].([]any)
	return resultsFromItems(items, count, []string{"title"}, []string{"link"}, []string{"snippet"}), nil
}

func searchSerper(ctx context.Context, client *http.Client, ws WebSearchOpts, query string, count int) ([]SearchResult, error) {
	key := strings.TrimSpace(ws.SearchAPIKey)
	if key == "" {
		return nil, fmt.Errorf("Serper 需要 API Key")
	}
	body, _ := json.Marshal(map[string]any{"q": query, "num": count})
	data, err := searchJSON(ctx, client, http.MethodPost, "https://google.serper.dev/search",
		map[string]string{"X-API-KEY": key, "Content-Type": "application/json"}, body, "Serper")
	if err != nil {
		return nil, err
	}
	items, _ := data["organic"].([]any)
	return resultsFromItems(items, count, []string{"title"}, []string{"link"}, []string{"snippet"}), nil
}

func searchExa(ctx context.Context, client *http.Client, ws WebSearchOpts, query string, count int) ([]SearchResult, error) {
	key := strings.TrimSpace(ws.SearchAPIKey)
	if key == "" {
		return nil, fmt.Errorf("Exa 需要 API Key")
	}
	body, _ := json.Marshal(map[string]any{"query": query, "numResults": count, "contents": map[string]any{"text": map[string]any{"maxCharacters": 500}}})
	data, err := searchJSON(ctx, client, http.MethodPost, "https://api.exa.ai/search",
		map[string]string{"x-api-key": key, "Content-Type": "application/json"}, body, "Exa")
	if err != nil {
		return nil, err
	}
	items, _ := data["results"].([]any)
	out := resultsFromItems(items, count, []string{"title"}, []string{"url"}, []string{"text", "summary"})
	for i := range out {
		if len([]rune(out[i].Snippet)) > 300 {
			out[i].Snippet = string([]rune(out[i].Snippet)[:300]) + "…"
		}
		out[i].Snippet = cleanText(out[i].Snippet)
	}
	return out, nil
}
