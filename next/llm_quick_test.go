package next

// 连接测试 quick 模式单测（作者：火柴(huocai250)）：默认只发一次
// 最小 completion，detailed 才逐项，非法 mode 拒绝。

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestProviderQuickSingleMinimalRequest(t *testing.T) {
	calls := 0
	var got Request
	client := FuncClient(func(ctx context.Context, req Request) (Response, error) {
		calls++
		got = req
		return Response{Text: "p", Usage: Usage{InputTokens: 3, OutputTokens: 1}}, nil
	})
	p := ProviderEntry{Name: "mock", Kind: "openai", BaseURL: "http://127.0.0.1:1", Enabled: true}
	m := ModelEntry{ID: "m1", Provider: "mock", UpstreamModel: "upstream-1"}
	out := TestProviderQuick(context.Background(), p, m, client)
	if calls != 1 {
		t.Fatalf("quick 应只发一次请求，实际 %d", calls)
	}
	if got.MaxTokens != 1 || got.Model != "upstream-1" {
		t.Fatalf("quick 请求应 max_tokens=1 且用上游模型名: %+v", got)
	}
	if !out.OK || len(out.Items) != 1 || out.Items[0].Name != "text" ||
		!out.Items[0].OK || out.Usage.InputTokens != 3 {
		t.Fatalf("out=%+v", out)
	}
	if out.LatencyMS != out.Items[0].LatencyMS {
		t.Fatalf("latency_ms 应为单次真实延迟: out=%d item=%d",
			out.LatencyMS, out.Items[0].LatencyMS)
	}
	// 正文为空（推理模型 max_tokens=1）仍判连通。
	empty := FuncClient(func(ctx context.Context, req Request) (Response, error) {
		return Response{}, nil
	})
	if out := TestProviderQuick(context.Background(), p, m, empty); !out.OK {
		t.Fatalf("空正文成功响应应 ok: %+v", out)
	}
	// 失败：ok=false、单项、error/kind 齐全。
	boom := FuncClient(func(ctx context.Context, req Request) (Response, error) {
		return Response{}, errors.New("dial tcp: connection refused")
	})
	out = TestProviderQuick(context.Background(), p, m, boom)
	if out.OK || len(out.Items) != 1 || out.Items[0].OK ||
		!strings.Contains(out.Error, "connection refused") || out.Kind == "" {
		t.Fatalf("失败 out=%+v", out)
	}
}

func TestTestConnectionModeDefaultQuick(t *testing.T) {
	var posts, gets atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			posts.Add(1)
			var req map[string]any
			_ = json.NewDecoder(r.Body).Decode(&req)
			if req["stream"] == true {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = w.Write([]byte("data: {\"choices\":[{\"delta\":{\"content\":\"ok\"}}]}\n\ndata: [DONE]\n\n"))
				return
			}
			_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"{\"ok\":true}"}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
			return
		}
		gets.Add(1)
		if strings.HasSuffix(r.URL.Path, "/models") {
			_, _ = w.Write([]byte(`{"data":[{"id":"m1"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	t.Setenv("TEST_LLM_KEY", "test-key")
	cfg := LLMConfig{
		Providers: []ProviderEntry{{Name: "mock", Kind: "openai",
			BaseURL: srv.URL, APIKeyEnv: "TEST_LLM_KEY", Enabled: true}},
		Models: []ModelEntry{{ID: "m1", Provider: "mock", UpstreamModel: "m1",
			Capabilities: []string{"chat", "json"}, Enabled: true}},
		DefaultModel: "m1",
	}
	api := &LLMAdminAPI{Stack: &LLMStack{Config: cfg}}
	h := api.Handler()
	call := func(body string) (int, map[string]any) {
		req := httptest.NewRequest("POST", "/api/next/llm/test", strings.NewReader(body))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// 默认（不带 mode）= quick：恰好一次 POST、零 GET、items 单项。
	code, out := call(`{"provider":"mock","model":"m1"}`)
	if code != 200 || out["ok"] != true || out["mode"] != "quick" ||
		out["provider"] != "mock" || out["model"] != "m1" {
		t.Fatalf("quick code=%d out=%v", code, out)
	}
	if items, _ := out["items"].([]any); len(items) != 1 {
		t.Fatalf("quick items 应单项: %v", out["items"])
	}
	if _, ok := out["latency_ms"]; !ok {
		t.Fatalf("quick 缺 latency_ms: %v", out)
	}
	if posts.Load() != 1 || gets.Load() != 0 {
		t.Fatalf("quick 应 1 POST 0 GET，实际 posts=%d gets=%d", posts.Load(), gets.Load())
	}

	// detailed：逐项多请求（GET base/models + 多次 POST）。
	code, out = call(`{"provider":"mock","model":"m1","mode":"detailed"}`)
	if code != 200 || out["mode"] != "detailed" {
		t.Fatalf("detailed code=%d out=%v", code, out)
	}
	if items, _ := out["items"].([]any); len(items) < 5 {
		t.Fatalf("detailed items 应逐项多项: %v", out["items"])
	}
	if gets.Load() == 0 || posts.Load() <= 1 {
		t.Fatalf("detailed 应多请求，posts=%d gets=%d", posts.Load(), gets.Load())
	}

	// 非法 mode：400 且不发请求。
	before := posts.Load() + gets.Load()
	code, _ = call(`{"provider":"mock","model":"m1","mode":"full"}`)
	if code != 400 || posts.Load()+gets.Load() != before {
		t.Fatalf("非法 mode code=%d 请求数变化=%d", code, posts.Load()+gets.Load()-before)
	}
}
