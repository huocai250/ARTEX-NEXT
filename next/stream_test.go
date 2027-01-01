// 流式 + Tool Calling 协议适配测试。作者：火柴(huocai250)，AGPL-3.0。
// 全部 httptest mock，不发真实请求。
package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

var probeTool = LLMTool{
	Name:        "probe",
	Description: "探测目标",
	Parameters:  json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}},"required":["url"]}`),
}

// toolHistory 是带工具调用与结果回填的历史，三协议翻译都要正确编码。
func toolHistory() []Message {
	return []Message{
		{Role: RoleSystem, Content: "你是助手"},
		{Role: RoleUser, Content: "查一下"},
		{Role: RoleAssistant, ToolCalls: []ToolCall{
			{ID: "call_1", Name: "probe", Arguments: json.RawMessage(`{"url":"https://example.com"}`)},
		}},
		{Role: RoleTool, Content: "200 OK", ToolCallID: "call_1"},
	}
}

type chunkSink struct {
	chunks []StreamChunk
	text   strings.Builder
	calls  []ToolCall
	done   int
	usage  *Usage
}

func (s *chunkSink) onChunk(c StreamChunk) error {
	s.chunks = append(s.chunks, c)
	s.text.WriteString(c.Text)
	s.calls = append(s.calls, c.ToolCalls...)
	if c.Done {
		s.done++
		s.usage = c.Usage
	}
	return nil
}

func sseServer(t *testing.T, check func(r *http.Request, body string), events ...string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if check != nil {
			check(r, string(raw))
		}
		w.Header().Set("Content-Type", "text/event-stream")
		for _, ev := range events {
			fmt.Fprintf(w, "data: %s\n\n", ev)
		}
	}))
}

func TestStreamOpenAIToolCalls(t *testing.T) {
	srv := sseServer(t, func(r *http.Request, body string) {
		if r.URL.Path != "/chat/completions" {
			t.Errorf("路径错误: %s", r.URL.Path)
		}
		for _, want := range []string{`"stream":true`, `"type":"function"`, `"name":"probe"`,
			`"tool_call_id":"call_1"`, `"arguments":"{\"url\":\"https://example.com\"}"`} {
			if !strings.Contains(body, want) {
				t.Errorf("请求体缺 %s: %s", want, body)
			}
		}
	},
		`{"choices":[{"delta":{"content":"Hel"}}]}`,
		`{"choices":[{"delta":{"content":"lo"}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_9","type":"function","function":{"name":"probe","arguments":"{\"url\":"}}]}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"https://a.example.com\"}"}}]},"finish_reason":"tool_calls"}]}`,
		`{"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":4}}}`,
		`[DONE]`,
	)
	defer srv.Close()
	a, err := NewHTTPAdapter(ProviderConfig{Name: "gw", Kind: "openai", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	sink := &chunkSink{}
	err = a.StreamComplete(context.Background(), Request{
		Model: "u", Messages: toolHistory(), Tools: []LLMTool{probeTool},
	}, sink.onChunk)
	if err != nil {
		t.Fatal(err)
	}
	if sink.text.String() != "Hello" || sink.done != 1 {
		t.Fatalf("文本/Done 错误: %q done=%d", sink.text.String(), sink.done)
	}
	if len(sink.calls) != 1 || sink.calls[0].ID != "call_9" || sink.calls[0].Name != "probe" ||
		string(sink.calls[0].Arguments) != `{"url":"https://a.example.com"}` {
		t.Fatalf("工具调用拼装错误: %+v", sink.calls)
	}
	if sink.usage == nil || sink.usage.InputTokens != 10 || sink.usage.OutputTokens != 5 || sink.usage.CachedTokens != 4 {
		t.Fatalf("用量错误: %+v", sink.usage)
	}
	if !sink.chunks[len(sink.chunks)-1].Done {
		t.Fatal("最后一个片段应为 Done")
	}
}

func TestStreamAnthropicToolUse(t *testing.T) {
	srv := sseServer(t, func(r *http.Request, body string) {
		if r.URL.Path != "/v1/messages" || r.Header.Get("anthropic-version") == "" {
			t.Errorf("路径/版本头错误: %s", r.URL.Path)
		}
		for _, want := range []string{`"stream":true`, `"input_schema"`, `"type":"tool_use"`,
			`"type":"tool_result"`, `"tool_use_id":"call_1"`, `"system":"你是助手"`} {
			if !strings.Contains(body, want) {
				t.Errorf("请求体缺 %s: %s", want, body)
			}
		}
	},
		`{"type":"message_start","message":{"usage":{"input_tokens":20,"cache_read_input_tokens":6}}}`,
		`{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		`{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"好"}}`,
		`{"type":"content_block_stop","index":0}`,
		`{"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_1","name":"probe","input":{}}}`,
		`{"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"url\":\"https://b.example.com\"}"}}`,
		`{"type":"content_block_stop","index":1}`,
		`{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":7}}`,
		`{"type":"message_stop"}`,
	)
	defer srv.Close()
	a, err := NewHTTPAdapter(ProviderConfig{Name: "an", Kind: "anthropic", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	sink := &chunkSink{}
	err = a.StreamComplete(context.Background(), Request{
		Model: "claude-x", Messages: toolHistory(), Tools: []LLMTool{probeTool},
	}, sink.onChunk)
	if err != nil {
		t.Fatal(err)
	}
	if sink.text.String() != "好" || sink.done != 1 {
		t.Fatalf("文本/Done 错误: %q done=%d", sink.text.String(), sink.done)
	}
	if len(sink.calls) != 1 || sink.calls[0].ID != "toolu_1" || sink.calls[0].Name != "probe" ||
		string(sink.calls[0].Arguments) != `{"url":"https://b.example.com"}` {
		t.Fatalf("tool_use 拼装错误: %+v", sink.calls)
	}
	// Anthropic 原始 input=20、cache_read=6，统一口径 Input 为总量 26。
	if sink.usage == nil || sink.usage.InputTokens != 26 || sink.usage.OutputTokens != 7 || sink.usage.CachedTokens != 6 {
		t.Fatalf("用量错误: %+v", sink.usage)
	}
}

func TestStreamGeminiFunctionCall(t *testing.T) {
	srv := sseServer(t, func(r *http.Request, body string) {
		if r.URL.Path != "/v1beta/models/gem-x:streamGenerateContent" || r.URL.Query().Get("alt") != "sse" {
			t.Errorf("流式 URL 错误: %s?%s", r.URL.Path, r.URL.RawQuery)
		}
		for _, want := range []string{`"functionDeclarations"`, `"functionCall"`,
			`"functionResponse"`, `"systemInstruction"`, `"role":"model"`} {
			if !strings.Contains(body, want) {
				t.Errorf("请求体缺 %s: %s", want, body)
			}
		}
	},
		`{"candidates":[{"content":{"parts":[{"text":"查"}]}}]}`,
		`{"candidates":[{"content":{"parts":[{"functionCall":{"name":"probe","args":{"url":"https://c.example.com"}}}]}}],"usageMetadata":{"promptTokenCount":8,"candidatesTokenCount":3,"cachedContentTokenCount":2}}`,
	)
	defer srv.Close()
	a, err := NewHTTPAdapter(ProviderConfig{Name: "gm", Kind: "gemini", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	sink := &chunkSink{}
	err = a.StreamComplete(context.Background(), Request{
		Model: "gem-x", Messages: toolHistory(), Tools: []LLMTool{probeTool},
	}, sink.onChunk)
	if err != nil {
		t.Fatal(err)
	}
	if sink.text.String() != "查" || sink.done != 1 {
		t.Fatalf("文本/Done 错误: %q done=%d", sink.text.String(), sink.done)
	}
	if len(sink.calls) != 1 || sink.calls[0].ID == "" || sink.calls[0].Name != "probe" ||
		string(sink.calls[0].Arguments) != `{"url":"https://c.example.com"}` {
		t.Fatalf("functionCall 解析错误: %+v", sink.calls)
	}
	if sink.usage == nil || sink.usage.Total() != 11 || sink.usage.CachedTokens != 2 {
		t.Fatalf("用量错误: %+v", sink.usage)
	}
}

func TestCompleteWithToolsAllKinds(t *testing.T) {
	cases := []struct {
		kind     string
		respBody string
		wantIn   []string // 请求体必须含
		wantID   string
	}{
		{"openai",
			`{"choices":[{"message":{"role":"assistant","content":"稍等","tool_calls":[{"id":"call_2","type":"function","function":{"name":"probe","arguments":"{\"url\":\"https://d.example.com\"}"}}]}}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`,
			[]string{`"tools"`, `"name":"probe"`, `"tool_call_id":"call_1"`}, "call_2"},
		{"anthropic",
			`{"content":[{"type":"text","text":"稍等"},{"type":"tool_use","id":"toolu_2","name":"probe","input":{"url":"https://d.example.com"}}],"usage":{"input_tokens":1,"output_tokens":2}}`,
			[]string{`"tools"`, `"input_schema"`, `"tool_use_id":"call_1"`}, "toolu_2"},
		{"gemini",
			`{"candidates":[{"content":{"parts":[{"text":"稍等"},{"functionCall":{"name":"probe","args":{"url":"https://d.example.com"}}}]}}],"usageMetadata":{"promptTokenCount":1,"candidatesTokenCount":2}}`,
			[]string{`"functionDeclarations"`, `"functionResponse"`}, "gemini-call-0"},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				for _, want := range tc.wantIn {
					if !strings.Contains(string(raw), want) {
						t.Errorf("请求体缺 %s: %s", want, raw)
					}
				}
				if strings.Contains(string(raw), `"stream":true`) {
					t.Error("非流式不应带 stream:true")
				}
				_, _ = w.Write([]byte(tc.respBody))
			}))
			defer srv.Close()
			a, err := NewHTTPAdapter(ProviderConfig{Name: "p", Kind: tc.kind, BaseURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			resp, err := a.Complete(context.Background(), Request{
				Model: "m", Messages: toolHistory(), Tools: []LLMTool{probeTool},
			})
			if err != nil {
				t.Fatal(err)
			}
			if resp.Text != "稍等" || resp.Usage.Total() != 3 {
				t.Fatalf("文本/用量错误: %+v", resp)
			}
			if len(resp.ToolCalls) != 1 || resp.ToolCalls[0].ID != tc.wantID ||
				resp.ToolCalls[0].Name != "probe" ||
				string(resp.ToolCalls[0].Arguments) != `{"url":"https://d.example.com"}` {
				t.Fatalf("工具调用解析错误: %+v", resp.ToolCalls)
			}
		})
	}
}

func TestStreamHTTPErrorRedactsKey(t *testing.T) {
	t.Setenv("NEXT_STREAM_KEY", "sk-live-secret-value")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		// 模拟上游把密钥回显进错误体，且错误体超长。
		fmt.Fprintf(w, `{"error":"bad key sk-live-secret-value %s"}`, strings.Repeat("x", 1000))
	}))
	defer srv.Close()
	a, err := NewHTTPAdapter(ProviderConfig{
		Name: "gw", Kind: "openai", BaseURL: srv.URL, APIKeyEnv: "NEXT_STREAM_KEY",
	})
	if err != nil {
		t.Fatal(err)
	}
	err = a.StreamComplete(context.Background(), Request{
		Model: "u", Messages: []Message{{Role: RoleUser, Content: "hi"}},
	}, func(StreamChunk) error { return nil })
	if err == nil || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("应明确报 HTTP 401: %v", err)
	}
	if strings.Contains(err.Error(), "sk-live-secret-value") {
		t.Fatalf("错误信息泄漏密钥: %v", err)
	}
	// 未达到配置上限的错误体保留完整上下文；只有超限才追加截断标记。
	if !strings.Contains(err.Error(), strings.Repeat("x", 1000)) {
		t.Fatalf("未超限错误信息不应被截断: %d 字节", len(err.Error()))
	}
	// Complete 同样不泄漏。
	if _, err := a.Complete(context.Background(), Request{
		Model: "u", Messages: []Message{{Role: RoleUser, Content: "hi"}},
	}); err == nil || strings.Contains(err.Error(), "sk-live-secret-value") {
		t.Fatalf("Complete 错误应脱敏: %v", err)
	}
}

func TestStreamCallbackErrorAndValidation(t *testing.T) {
	srv := sseServer(t, nil,
		`{"choices":[{"delta":{"content":"x"}}]}`,
		`[DONE]`,
	)
	defer srv.Close()
	a, err := NewHTTPAdapter(ProviderConfig{Name: "gw", Kind: "openai", BaseURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	sentinel := errors.New("stop here")
	err = a.StreamComplete(context.Background(), Request{
		Model: "u", Messages: []Message{{Role: RoleUser, Content: "hi"}},
	}, func(StreamChunk) error { return sentinel })
	if !errors.Is(err, sentinel) {
		t.Fatalf("回调错误应原样返回: %v", err)
	}
	if err := a.StreamComplete(context.Background(), Request{Model: "u"}, nil); err == nil {
		t.Fatal("nil 回调应报错")
	}
	if err := a.StreamComplete(context.Background(), Request{}, func(StreamChunk) error { return nil }); err == nil {
		t.Fatal("空 model 应报错")
	}
}

// V4.0 8.4：Temperature/Top P/Max Tokens/API 路径/自定义请求头可配置。
func TestWireConfigSamplingPathHeaders(t *testing.T) {
	temp, topP := 0.3, 0.9
	cases := []struct {
		kind string
		want []string
	}{
		{"openai", []string{`"temperature":0.3`, `"top_p":0.9`, `"max_tokens":128`}},
		{"anthropic", []string{`"temperature":0.3`, `"top_p":0.9`, `"max_tokens":128`}},
		{"gemini", []string{`"temperature":0.3`, `"topP":0.9`, `"maxOutputTokens":128`}},
	}
	for _, tc := range cases {
		t.Run(tc.kind, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				for _, want := range tc.want {
					if !strings.Contains(string(raw), want) {
						t.Errorf("请求体缺 %s: %s", want, raw)
					}
				}
				_, _ = w.Write([]byte(`{}`))
			}))
			defer srv.Close()
			a, err := NewHTTPAdapter(ProviderConfig{Name: "p", Kind: tc.kind, BaseURL: srv.URL})
			if err != nil {
				t.Fatal(err)
			}
			_, _ = a.Complete(context.Background(), Request{
				Model: "m", MaxTokens: 128, Temperature: &temp, TopP: &topP,
				Messages: []Message{{Role: RoleUser, Content: "hi"}},
			})
		})
	}
	// 自定义 API 路径 + 自定义头；密钥非空时协议鉴权头覆盖同名自定义头。
	t.Setenv("NEXT_WIRE_KEY", "real-key")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/custom/chat" {
			t.Errorf("自定义路径未生效: %s", r.URL.Path)
		}
		if r.Header.Get("X-Gateway-Tag") != "gw1" {
			t.Errorf("自定义头缺失: %v", r.Header)
		}
		if r.Header.Get("Authorization") != "Bearer real-key" {
			t.Errorf("鉴权头应覆盖自定义 Authorization: %s", r.Header.Get("Authorization"))
		}
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer srv.Close()
	a, err := NewHTTPAdapter(ProviderConfig{
		Name: "gw", Kind: "openai", BaseURL: srv.URL, APIKeyEnv: "NEXT_WIRE_KEY",
		APIPath:       "/custom/chat",
		CustomHeaders: map[string]string{"X-Gateway-Tag": "gw1", "Authorization": "Bearer stale"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := a.Complete(context.Background(), Request{
		Model: "m", Messages: []Message{{Role: RoleUser, Content: "hi"}},
	})
	if err != nil || resp.Text != "ok" {
		t.Fatalf("自定义路径/头请求失败: %+v %v", resp, err)
	}
}
