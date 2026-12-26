package llmcore_test

// 三栈 conformance：同一逻辑用量/同一错误，经 agent 栈（norma +
// 原生 Gemini）、next 栈（自研三协议适配器）、llmpool 包装层后，
// 必须落到同一 llmcore 口径。全部 httptest mock，不发真实请求。
//
// 已知且刻意钉住的差异（外部 SDK 限制，本仓无法改）：
//   - norma 的 openai 解析不读 prompt_tokens_details.cache_write_tokens，
//     agent 栈 openai 格式的缓存写入恒为 0；next 栈如实记录。
//     输入总量与缓存读两栈一致，成本差异只在缓存写价一桶。

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/llmcore"
	"github.com/Autumn-27/artex/llmpool"
	"github.com/Autumn-27/artex/next"
	"github.com/Autumn-27/norma/llm"
)

// 逻辑用量：输入总量 150（普通 100 + 缓存读 40 + 缓存写 10），输出 20。
var (
	wantFull    = llmcore.Usage{InputTokens: 150, OutputTokens: 20, CacheReadTokens: 40, CacheWriteTokens: 10}
	wantNoWrite = llmcore.Usage{InputTokens: 150, OutputTokens: 20, CacheReadTokens: 40}
)

func mockUpstream(t *testing.T, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// agentUsage 经 agent 栈（ConfigFrom + provider.Complete）取用量。
func agentUsage(t *testing.T, provider, baseURL string) llmcore.Usage {
	t.Helper()
	prov, err := agent.ConfigFrom(provider, "test-model", baseURL, "test-key", "").NewProvider()
	if err != nil {
		t.Fatalf("agent NewProvider(%s): %v", provider, err)
	}
	_, _, u, err := prov.Complete(context.Background(), llm.CompletionRequest{
		Messages: []llm.Message{llm.UserText("ping")},
	})
	if err != nil {
		t.Fatalf("agent Complete(%s): %v", provider, err)
	}
	// norma llm.Usage 与 llmcore.Usage 字段同名同义（统一口径）。
	return llmcore.NewUsage(u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens)
}

// nextUsage 经 next 栈 HTTPAdapter.Complete 取用量。
func nextUsage(t *testing.T, kind, baseURL string) llmcore.Usage {
	t.Helper()
	a, err := next.NewHTTPAdapter(next.ProviderConfig{Name: "p", Kind: kind, BaseURL: baseURL})
	if err != nil {
		t.Fatalf("next NewHTTPAdapter(%s): %v", kind, err)
	}
	resp, err := a.Complete(context.Background(), next.Request{
		Model:    "test-model",
		Messages: []next.Message{{Role: next.RoleUser, Content: "ping"}},
	})
	if err != nil {
		t.Fatalf("next Complete(%s): %v", kind, err)
	}
	return resp.Usage.Core()
}

func TestConformanceUsageAcrossStacks(t *testing.T) {
	cases := []struct {
		name      string
		body      string
		agentProv string // 空 = agent 栈无此格式
		nextKind  string // 空 = next 栈无此格式
		wantAgent llmcore.Usage
		wantNext  llmcore.Usage
	}{
		{
			name: "anthropic",
			body: `{"id":"msg_1","type":"message","role":"assistant","model":"test-model",` +
				`"content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn",` +
				`"usage":{"input_tokens":100,"output_tokens":20,` +
				`"cache_read_input_tokens":40,"cache_creation_input_tokens":10}}`,
			agentProv: "anthropic", nextKind: "anthropic",
			wantAgent: wantFull, wantNext: wantFull,
		},
		{
			name: "openai",
			body: `{"id":"chatcmpl-1","choices":[{"message":{"role":"assistant","content":"ok"},` +
				`"finish_reason":"stop"}],` +
				`"usage":{"prompt_tokens":150,"completion_tokens":20,"total_tokens":170,` +
				`"prompt_tokens_details":{"cached_tokens":40,"cache_write_tokens":10}}}`,
			agentProv: "openai", nextKind: "openai",
			// norma 不解析 cache_write_tokens（见文件头已知差异）。
			wantAgent: wantNoWrite, wantNext: wantFull,
		},
		{
			name: "openai-responses",
			body: `{"id":"resp_1","status":"completed",` +
				`"output":[{"type":"message","role":"assistant",` +
				`"content":[{"type":"output_text","text":"ok"}]}],` +
				`"usage":{"input_tokens":150,"output_tokens":20,` +
				`"input_tokens_details":{"cached_tokens":40}}}`,
			agentProv: "openai-responses",
			wantAgent: wantNoWrite,
		},
		{
			name: "gemini",
			body: `{"candidates":[{"content":{"role":"model","parts":[{"text":"ok"}]},` +
				`"finishReason":"STOP"}],` +
				`"usageMetadata":{"promptTokenCount":150,"candidatesTokenCount":8,` +
				`"thoughtsTokenCount":12,"cachedContentTokenCount":40,"totalTokenCount":170}}`,
			agentProv: "gemini", nextKind: "gemini",
			// 输出 = 候选 8 + 思考 12，两栈一致（next 此前漏记思考）。
			wantAgent: wantNoWrite, wantNext: wantNoWrite,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := mockUpstream(t, tc.body)
			if tc.agentProv != "" {
				if got := agentUsage(t, tc.agentProv, srv.URL); got != tc.wantAgent {
					t.Errorf("agent 栈 usage=%+v, want %+v", got, tc.wantAgent)
				}
			}
			if tc.nextKind != "" {
				if got := nextUsage(t, tc.nextKind, srv.URL); got != tc.wantNext {
					t.Errorf("next 栈 usage=%+v, want %+v", got, tc.wantNext)
				}
			}
		})
	}
}

// next 流式三协议的 usage 与非流式同口径（anthropic message_start
// 三桶合并、openai 尾帧 usage、gemini usageMetadata 含思考）。
func TestConformanceNextStreamingUsage(t *testing.T) {
	cases := []struct {
		kind   string
		events []string
		want   llmcore.Usage
	}{
		{"anthropic", []string{
			`{"type":"message_start","message":{"usage":{"input_tokens":100,"cache_read_input_tokens":40,"cache_creation_input_tokens":10}}}`,
			`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"ok"}}`,
			`{"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":20}}`,
		}, wantFull},
		{"openai", []string{
			`{"choices":[{"delta":{"content":"ok"}}]}`,
			`{"choices":[],"usage":{"prompt_tokens":150,"completion_tokens":20,"prompt_tokens_details":{"cached_tokens":40,"cache_write_tokens":10}}}`,
			`[DONE]`,
		}, wantFull},
		{"gemini", []string{
			`{"candidates":[{"content":{"parts":[{"text":"ok"}]}}],"usageMetadata":{"promptTokenCount":150,"candidatesTokenCount":8,"thoughtsTokenCount":12,"cachedContentTokenCount":40}}`,
		}, wantNoWrite},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("content-type", "text/event-stream")
				for _, ev := range tc.events {
					fmt.Fprintf(w, "data: %s\n\n", ev)
				}
			}))
			defer srv.Close()
			a, err := next.NewHTTPAdapter(next.ProviderConfig{Name: "p", Kind: tc.kind, BaseURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			var got *next.Usage
			err = a.StreamComplete(context.Background(), next.Request{
				Model:    "test-model",
				Messages: []next.Message{{Role: next.RoleUser, Content: "ping"}},
			}, func(c next.StreamChunk) error {
				if c.Usage != nil {
					got = c.Usage
				}
				return nil
			})
			if err != nil {
				t.Fatalf("StreamComplete: %v", err)
			}
			if got == nil || got.Core() != tc.want {
				t.Fatalf("流式 usage=%+v, want %+v", got, tc.want)
			}
		})
	}
}

type scriptedProvider struct {
	usage llm.Usage
	err   error
	calls int
}

func (p *scriptedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		if p.err != nil {
			yield(llm.StreamEvent{}, p.err)
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func (p *scriptedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.calls++
	if p.err != nil {
		return llm.Message{}, "", llm.Usage{}, p.err
	}
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock("ok")}},
		"end_turn", p.usage, nil
}

// llmpool 包装层：成功成员的 usage 原样透传；确定性 400 不转移、
// 额度 402 转移到下一成员且用量取成功成员的。
func TestConformancePoolUsageAndFailover(t *testing.T) {
	okUsage := llm.Usage{InputTokens: 150, OutputTokens: 20, CacheReadTokens: 40, CacheWriteTokens: 10}
	req := llm.CompletionRequest{Messages: []llm.Message{llm.UserText("ping")}}

	bad := &scriptedProvider{err: errors.New("anthropic: status 400: bad request")}
	good := &scriptedProvider{usage: okUsage}
	pool := llmpool.New([]*llmpool.Member{
		{ID: 1, Name: "bad", Model: "m", Rank: 2, Prov: bad},
		{ID: 2, Name: "good", Model: "m", Rank: 1, Prov: good},
	}, nil)
	if _, _, _, err := pool.Complete(context.Background(), req); err == nil {
		t.Fatal("400 应原样返回不转移")
	}
	if good.calls != 0 {
		t.Fatalf("400 不应调用下一成员, calls=%d", good.calls)
	}

	quota := &scriptedProvider{err: errors.New("openai: status 402: insufficient_quota")}
	good2 := &scriptedProvider{usage: okUsage}
	pool = llmpool.New([]*llmpool.Member{
		{ID: 1, Name: "quota", Model: "m", Rank: 2, Prov: quota},
		{ID: 2, Name: "good", Model: "m", Rank: 1, Prov: good2},
	}, nil)
	_, _, u, err := pool.Complete(context.Background(), req)
	if err != nil {
		t.Fatalf("402 应转移成功: %v", err)
	}
	if u != okUsage {
		t.Fatalf("转移后 usage=%+v, want 成功成员的 %+v", u, okUsage)
	}
}

// 同一错误文本在三栈入口的分类一致：next.ClassifyError 与
// agent.IsQuotaExhaustedMessage 都是 llmcore 的薄委托，
// 不得各自漂移。
func TestConformanceErrorClassificationAcrossStacks(t *testing.T) {
	msgs := []string{
		"next: provider x HTTP 401: bad key",
		"openai: status 429: rate limit exceeded",
		"openai: status 402: insufficient_quota",
		"anthropic: status 503: overloaded_error",
		"context length exceeded",
		"dial tcp: connection reset by peer",
		"账户余额不足，请充值",
	}
	for _, msg := range msgs {
		err := errors.New(msg)
		if got, want := next.ClassifyError(err), llmcore.Classify(err); got != want {
			t.Errorf("%q: next.ClassifyError=%q, llmcore=%q", msg, got, want)
		}
		if got, want := next.Retryable(next.ClassifyError(err)), llmcore.Retryable(llmcore.Classify(err)); got != want {
			t.Errorf("%q: next.Retryable=%v, llmcore=%v", msg, got, want)
		}
		if got, want := agent.IsQuotaExhaustedMessage(msg), llmcore.IsQuotaExhaustedMessage(msg); got != want {
			t.Errorf("%q: agent.IsQuotaExhaustedMessage=%v, llmcore=%v", msg, got, want)
		}
	}
	// next.Usage 与 llmcore.Usage 互转往返不丢缓存子集。
	u := next.Usage{InputTokens: 150, OutputTokens: 20, CachedTokens: 40, CacheWriteTokens: 10}
	if back := next.UsageFromCore(u.Core()); back != u {
		t.Errorf("next<->llmcore 往返: %+v -> %+v", u, back)
	}
	if u.Core() != wantFull {
		t.Errorf("next Usage.Core()=%+v, want %+v", u.Core(), wantFull)
	}
}
