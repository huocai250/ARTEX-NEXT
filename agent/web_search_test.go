package agent

import "testing"

func TestParseBing(t *testing.T) {
	page := `<ol><li class="b_algo"><h2><a href="https://example.com/a">标题 <strong>一</strong></a></h2><div><p>摘要一 &amp; more</p></div></li>` +
		`<li class="b_algo"><h2><a href="https://example.com/b">标题二</a></h2><p>摘要二</p></li></ol>`
	got := parseBing(page, 10)
	if len(got) != 2 || got[0].Title != "标题 一" || got[0].URL != "https://example.com/a" || got[0].Snippet != "摘要一 & more" {
		t.Fatalf("parseBing = %+v", got)
	}
	if got := parseBing(page, 1); len(got) != 1 {
		t.Fatalf("count limit: %+v", got)
	}
}

func TestUnwrapBingURL(t *testing.T) {
	// u=a1 + base64url("https://go.dev/")
	got := unwrapBingURL("https://www.bing.com/ck/a?!&&p=abc&u=a1aHR0cHM6Ly9nby5kZXYv&ntb=1")
	if got != "https://go.dev/" {
		t.Fatalf("unwrapBingURL = %q", got)
	}
	if got := unwrapBingURL("https://example.com/a"); got != "https://example.com/a" {
		t.Fatalf("plain URL changed: %q", got)
	}
}

func TestParseBaiduSogouSo360(t *testing.T) {
	baidu := `<div><h3 class="t"><a href="https://example.com/x">百度标题</a></h3><div class="c-abstract">百度摘要</div></div>`
	if got := parseBaidu(baidu, 5); len(got) != 1 || got[0].Snippet != "百度摘要" {
		t.Fatalf("parseBaidu = %+v", got)
	}
	sogou := `<div><h3><a href="https://example.com/y">搜狗标题</a></h3><div class="txt-info">搜狗摘要</div></div>`
	if got := parseSogou(sogou, 5); len(got) != 1 || got[0].Title != "搜狗标题" || got[0].Snippet != "搜狗摘要" {
		t.Fatalf("parseSogou = %+v", got)
	}
	so := `<li><h3><a href="https://example.com/z">360标题</a></h3><p class="res-desc">360摘要</p></li>`
	if got := parseSo360(so, 5); len(got) != 1 || got[0].Snippet != "360摘要" {
		t.Fatalf("parseSo360 = %+v", got)
	}
}

func TestSearchBackendClassification(t *testing.T) {
	for _, b := range []string{"bing", "baidu", "sogou", "so360"} {
		if !IsCustomSearchBackend(b) || SearchBackendNeedsKey(b) {
			t.Fatalf("%s 应为免Key自定义来源", b)
		}
	}
	for _, b := range []string{"google", "serpapi", "serper", "exa"} {
		if !IsCustomSearchBackend(b) || !SearchBackendNeedsKey(b) {
			t.Fatalf("%s 应为需Key自定义来源", b)
		}
	}
	if IsCustomSearchBackend("ddgs") || IsCustomSearchBackend("deepseek") {
		t.Fatal("ddgs/deepseek 不应是自定义来源")
	}
	if normaWebSearchEnabled(WebSearchOpts{Enabled: true, Backend: "bing"}) {
		t.Fatal("bing 时 norma 内置 web_search 应关闭")
	}
	if !normaWebSearchEnabled(WebSearchOpts{Enabled: true, Backend: "ddgs"}) {
		t.Fatal("ddgs 时 norma 内置 web_search 应开启")
	}
	// 需 Key 来源没 Key 时不下发工具；免 Key 来源下发 web_search。
	if tools := webSearchTools(WebSearchOpts{Enabled: true, Backend: "exa"}); len(tools) != 0 {
		t.Fatalf("exa 无 Key 不应下发工具: %d", len(tools))
	}
	if tools := webSearchTools(WebSearchOpts{Enabled: true, Backend: "bing"}); len(tools) != 1 {
		t.Fatalf("bing 应下发 1 个工具: %d", len(tools))
	}
	if tools := webSearchTools(WebSearchOpts{Enabled: true, Backend: "google", SearchAPIKey: "k"}); len(tools) != 0 {
		t.Fatalf("google 无 cx 不应下发工具: %d", len(tools))
	}
}
