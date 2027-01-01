// 流式输出 + Tool Calling 协议适配。作者：火柴(huocai250)
// 参考项目：ARTEX（llmpool/provider 协议翻译思路）、ARTEX-Pro；
// 三协议线缆格式按 OpenAI Chat Completions / Anthropic Messages /
// Gemini generateContent 官方文档重写，AGPL-3.0。
//
// 设计：统一 Request/Response/Message 只表达语义（Tools/ToolCalls/ToolCallID），
// 各协议的线缆差异（openai tool_calls、anthropic tool_use/tool_result、
// gemini functionCall/functionResponse）全部收敛在本文件的翻译层，
// Complete 与 StreamComplete 共用同一套请求构造，避免两条路径漂移。
package next

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/llmcore"
)

// LLMTool 是提供给模型调用的工具声明。Parameters 为 JSON Schema 原文，
// 为空时翻译层补 {"type":"object","properties":{}}。
type LLMTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// ToolCall 是模型发起的一次工具调用。Arguments 为 JSON 原文（对象）。
// Gemini 协议无调用 ID，翻译层合成 "gemini-call-N" 以便上层回填结果时对齐。
type ToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments,omitempty"`
}

// StreamChunk 是流式输出的一个片段。
// Text 为增量文本；ToolCalls 为已拼装完整的工具调用（openai 按 index
// 累积 arguments 分片后在结束时一次给出，anthropic 在 tool_use 块结束时
// 给出，gemini 的 functionCall 本身完整、即到即给）；
// Usage 出现在最后一个 Done 片段（供应商未回报用量时为 nil）；
// Err 为流中途的协议错误事件，此时 StreamComplete 同时返回同一错误。
type StreamChunk struct {
	Text      string
	ToolCalls []ToolCall
	Usage     *Usage
	Done      bool
	Err       error
}

// StreamClient 是流式补全接口。回调返回错误即中止流并原样返回该错误。
type StreamClient interface {
	StreamComplete(ctx context.Context, req Request, onChunk func(StreamChunk) error) error
}

var (
	_ Client       = (*HTTPAdapter)(nil)
	_ StreamClient = (*HTTPAdapter)(nil)
)

// --- 请求翻译（Complete / StreamComplete 共用） ---

func toolSchema(t LLMTool) json.RawMessage {
	if len(t.Parameters) == 0 {
		return json.RawMessage(`{"type":"object","properties":{}}`)
	}
	return t.Parameters
}

func argsOrEmpty(args json.RawMessage) json.RawMessage {
	if len(args) == 0 {
		return json.RawMessage(`{}`)
	}
	return args
}

// normalizeArgs 把 openai 的 arguments 字符串转回 JSON 原文；
// 不是合法 JSON 时按 JSON 字符串包装，保证 ToolCall.Arguments 恒可序列化。
func normalizeArgs(s string) json.RawMessage {
	if strings.TrimSpace(s) == "" {
		return json.RawMessage(`{}`)
	}
	if json.Valid([]byte(s)) {
		return json.RawMessage(s)
	}
	raw, _ := json.Marshal(s)
	return raw
}

// normalizeProviderBasePath 把 BaseURL/APIPath 归一到与系统「模型接入」
// 相同的约定，避免镜像过来的配置在管理中心连接测试 404：
//   - 完整端点 URL 容忍：BaseURL 已含 /chat/completions、/responses、
//     /v1/messages、/models/{model}:generateContent 时剥掉再拼，不重复；
//   - anthropic：BaseURL 不以 /v1 结尾时默认路径 /v1/messages（如
//     https://api.deepseek.com/anthropic → /anthropic/v1/messages，
//     与旧系统 norma 拼法一致），以 /v1 结尾时 /messages；
//   - gemini：剥 /models 后缀，无版本段时补 /v1beta（同旧系统）；
//   - openai：默认 /chat/completions。
func normalizeProviderBasePath(kind, base, path string) (string, string) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	path = strings.TrimSpace(path)
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if path != "" && strings.HasSuffix(base, path) {
		base = strings.TrimRight(strings.TrimSuffix(base, path), "/")
	}
	strip := func(suffixes ...string) {
		for _, s := range suffixes {
			if strings.HasSuffix(base, s) {
				base = strings.TrimRight(strings.TrimSuffix(base, s), "/")
				return
			}
		}
	}
	switch kind {
	case "anthropic":
		if path == "" {
			strip("/v1/messages", "/messages")
			if strings.HasSuffix(base, "/v1") {
				path = "/messages"
			} else {
				path = "/v1/messages"
			}
		}
	case "gemini":
		if idx := strings.Index(base, "/models/"); idx >= 0 {
			base = strings.TrimRight(base[:idx], "/")
		}
		strip("/models")
		if path == "" {
			seg := base
			if i := strings.LastIndexByte(base, '/'); i >= 0 {
				seg = base[i+1:]
			}
			switch strings.ToLower(seg) {
			case "v1", "v1beta", "v1alpha", "v1beta1":
			default:
				base += "/v1beta"
			}
		}
	default: // openai
		if path == "" {
			strip("/chat/completions", "/responses")
			path = "/chat/completions"
		}
	}
	return base, path
}

// wireRequest 构造某协议的 URL、请求头与请求体。密钥只进请求头，永不进 body/日志。
// API 路径与自定义请求头按 V4.0 8.1/8.4 可配置，默认值见 ProviderConfig。
func (a *HTTPAdapter) wireRequest(req Request, stream bool) (string, map[string]string, map[string]any) {
	headers := map[string]string{"Content-Type": "application/json"}
	for k, v := range a.cfg.CustomHeaders {
		headers[k] = v
	}
	key := a.apiKey()
	// 插件真协议鉴权声明（第五轮 M3）：NoAuth 不发；AuthHeader 覆盖默认头。
	applyAuth := func(defHeader, defPrefix string) {
		if key == "" || a.cfg.NoAuth {
			return
		}
		if a.cfg.AuthHeader != "" {
			headers[a.cfg.AuthHeader] = a.cfg.AuthPrefix + key
			return
		}
		headers[defHeader] = defPrefix + key
	}
	base, path := normalizeProviderBasePath(a.cfg.Kind, a.cfg.BaseURL, a.cfg.APIPath)
	switch a.cfg.Kind {
	case "gemini":
		applyAuth("x-goog-api-key", "")
		if path == "" {
			action := ":generateContent"
			if stream {
				action = ":streamGenerateContent?alt=sse"
			}
			path = "/models/" + req.Model + action
		} else {
			path = strings.ReplaceAll(path, "{model}", req.Model)
			if stream {
				path = strings.Replace(path, ":generateContent", ":streamGenerateContent", 1)
				if strings.Contains(path, "?") {
					path += "&alt=sse"
				} else {
					path += "?alt=sse"
				}
			}
		}
		return base + path, headers, geminiBody(req)
	case "anthropic":
		applyAuth("x-api-key", "")
		if _, ok := headers["anthropic-version"]; !ok {
			headers["anthropic-version"] = "2023-06-01"
		}
		if path == "" {
			path = "/messages"
		}
		return base + path, headers, anthropicBody(req, stream)
	default: // openai
		applyAuth("Authorization", "Bearer ")
		if path == "" {
			path = "/chat/completions"
		}
		return base + path, headers, openaiBody(req, stream)
	}
}

func openaiBody(req Request, stream bool) map[string]any {
	msgs := make([]map[string]any, 0, len(req.Messages))
	for _, m := range req.Messages {
		wm := map[string]any{"role": string(m.Role), "content": m.Content}
		if m.Role == RoleTool && m.ToolCallID != "" {
			wm["tool_call_id"] = m.ToolCallID
		}
		if len(m.ToolCalls) > 0 {
			calls := make([]map[string]any, 0, len(m.ToolCalls))
			for _, tc := range m.ToolCalls {
				calls = append(calls, map[string]any{
					"id": tc.ID, "type": "function",
					"function": map[string]any{"name": tc.Name, "arguments": string(argsOrEmpty(tc.Arguments))},
				})
			}
			wm["tool_calls"] = calls
		}
		msgs = append(msgs, wm)
	}
	// 第十三轮 M4：图片/音频空消息建 user 空消息承接，不静默丢。
	if (len(req.Images) > 0 || len(req.Audios) > 0) && len(msgs) == 0 {
		msgs = append(msgs, map[string]any{"role": "user", "content": ""})
	}
	if (len(req.Images) > 0 || len(req.Audios) > 0) && len(msgs) > 0 {
		parts := []map[string]any{{"type": "text", "text": msgs[len(msgs)-1]["content"]}}
		for _, img := range req.Images {
			parts = append(parts, map[string]any{"type": "image_url", "image_url": map[string]any{"url": img}})
		}
		for _, au := range req.Audios {
			data, format := audioDataFormat(au)
			parts = append(parts, map[string]any{"type": "input_audio",
				"input_audio": map[string]any{"data": data, "format": format}})
		}
		msgs[len(msgs)-1]["content"] = parts
	}
	body := map[string]any{"model": req.Model, "messages": msgs}
	if strings.HasPrefix(req.ResponseFormat, "json") {
		body["response_format"] = map[string]any{"type": "json_object"}
	}
	if req.MaxTokens > 0 {
		body["max_tokens"] = req.MaxTokens
	}
	if req.Temperature != nil {
		body["temperature"] = *req.Temperature
	}
	if req.TopP != nil {
		body["top_p"] = *req.TopP
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			tools = append(tools, map[string]any{"type": "function", "function": map[string]any{
				"name": t.Name, "description": t.Description, "parameters": toolSchema(t),
			}})
		}
		body["tools"] = tools
	}
	if stream {
		body["stream"] = true
		body["stream_options"] = map[string]any{"include_usage": true}
	}
	return body
}

func anthropicBody(req Request, stream bool) map[string]any {
	var system strings.Builder
	msgs := make([]map[string]any, 0, len(req.Messages))
	for _, m := range req.Messages {
		switch {
		case m.Role == RoleSystem:
			system.WriteString(m.Content + "\n")
		case m.Role == RoleTool:
			msgs = append(msgs, map[string]any{"role": "user", "content": []map[string]any{
				{"type": "tool_result", "tool_use_id": m.ToolCallID, "content": m.Content},
			}})
		case len(m.ToolCalls) > 0:
			blocks := make([]map[string]any, 0, len(m.ToolCalls)+1)
			if m.Content != "" {
				blocks = append(blocks, map[string]any{"type": "text", "text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				blocks = append(blocks, map[string]any{
					"type": "tool_use", "id": tc.ID, "name": tc.Name, "input": argsOrEmpty(tc.Arguments),
				})
			}
			msgs = append(msgs, map[string]any{"role": string(m.Role), "content": blocks})
		default:
			msgs = append(msgs, map[string]any{"role": string(m.Role), "content": m.Content})
		}
	}
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 4096
	}
	if len(req.Images) > 0 && len(msgs) == 0 {
		msgs = append(msgs, map[string]any{"role": "user", "content": ""})
	}
	if len(req.Images) > 0 && len(msgs) > 0 {
		blocks := []map[string]any{}
		for _, img := range req.Images {
			blocks = append(blocks, map[string]any{"type": "image", "source": map[string]any{"type": "url", "url": img}})
		}
		if txt, ok := msgs[len(msgs)-1]["content"].(string); ok && txt != "" {
			blocks = append(blocks, map[string]any{"type": "text", "text": txt})
		}
		msgs[len(msgs)-1]["content"] = blocks
	}
	body := map[string]any{
		"model": req.Model, "system": strings.TrimSpace(system.String()),
		"messages": msgs, "max_tokens": maxTok,
	}
	if req.Temperature != nil {
		body["temperature"] = *req.Temperature
	}
	if req.TopP != nil {
		body["top_p"] = *req.TopP
	}
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			tools = append(tools, map[string]any{
				"name": t.Name, "description": t.Description, "input_schema": toolSchema(t),
			})
		}
		body["tools"] = tools
	}
	if stream {
		body["stream"] = true
	}
	return body
}

func geminiBody(req Request) map[string]any {
	// 工具结果回填需要函数名：从历史 assistant 消息的 ToolCalls 按 ID 反查。
	nameByID := map[string]string{}
	for _, m := range req.Messages {
		for _, tc := range m.ToolCalls {
			nameByID[tc.ID] = tc.Name
		}
	}
	var system strings.Builder
	contents := make([]map[string]any, 0, len(req.Messages))
	for _, m := range req.Messages {
		switch {
		case m.Role == RoleSystem:
			system.WriteString(m.Content + "\n")
		case m.Role == RoleTool:
			name := nameByID[m.ToolCallID]
			if name == "" {
				name = m.ToolCallID
			}
			contents = append(contents, map[string]any{"role": "user", "parts": []map[string]any{
				{"functionResponse": map[string]any{"name": name, "response": map[string]any{"result": m.Content}}},
			}})
		case m.Role == RoleAssistant:
			parts := make([]map[string]any, 0, len(m.ToolCalls)+1)
			if m.Content != "" {
				parts = append(parts, map[string]any{"text": m.Content})
			}
			for _, tc := range m.ToolCalls {
				parts = append(parts, map[string]any{"functionCall": map[string]any{
					"name": tc.Name, "args": argsOrEmpty(tc.Arguments),
				}})
			}
			if len(parts) == 0 {
				parts = append(parts, map[string]any{"text": ""})
			}
			contents = append(contents, map[string]any{"role": "model", "parts": parts})
		default:
			contents = append(contents, map[string]any{"role": "user",
				"parts": []map[string]any{{"text": m.Content}}})
		}
	}
	if len(contents) == 0 {
		contents = append(contents, map[string]any{"role": "user",
			"parts": []map[string]any{{"text": strings.TrimSpace(system.String())}}})
		system.Reset()
	}
	if (len(req.Images) > 0 || len(req.Audios) > 0) && len(contents) > 0 {
		last := contents[len(contents)-1]
		if parts, ok := last["parts"].([]map[string]any); ok {
			for _, img := range req.Images {
				parts = append(parts, map[string]any{"fileData": map[string]any{"fileUri": img}})
			}
			for _, au := range req.Audios {
				data, format := audioDataFormat(au)
				if strings.HasPrefix(au.URL, "http://") || strings.HasPrefix(au.URL, "https://") {
					parts = append(parts, map[string]any{"fileData": map[string]any{
						"fileUri": au.URL, "mimeType": audioMIME(format)}})
				} else {
					parts = append(parts, map[string]any{"inlineData": map[string]any{
						"mimeType": audioMIME(format), "data": data}})
				}
			}
			last["parts"] = parts
		}
	}
	body := map[string]any{"contents": contents}
	genCfg := map[string]any{}
	if req.MaxTokens > 0 {
		genCfg["maxOutputTokens"] = req.MaxTokens
	}
	if req.Temperature != nil {
		genCfg["temperature"] = *req.Temperature
	}
	if req.TopP != nil {
		genCfg["topP"] = *req.TopP
	}
	if len(genCfg) > 0 {
		body["generationConfig"] = genCfg
	}
	if s := strings.TrimSpace(system.String()); s != "" {
		body["systemInstruction"] = map[string]any{"parts": []map[string]any{{"text": s}}}
	}
	if len(req.Tools) > 0 {
		decls := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			decls = append(decls, map[string]any{
				"name": t.Name, "description": t.Description, "parameters": toolSchema(t),
			})
		}
		body["tools"] = []map[string]any{{"functionDeclarations": decls}}
	}
	return body
}

// validateAudioInputs 音频输入协议校验（第六轮低1）：anthropic
// 无音频输入；openai input_audio.data 必须是 base64，http(s) URL
// 原样塞进 data 会损坏请求，明确拒绝（改传 Data/data: URI，
// 或用 gemini fileData）；空音频拒绝。
func validateAudioInputs(kind string, audios []AudioInput) error {
	if len(audios) == 0 {
		return nil
	}
	if kind == "anthropic" {
		return fmt.Errorf("next: anthropic 协议不支持音频输入，拒绝静默丢失（改用声明 audio 能力的模型）")
	}
	for _, au := range audios {
		if au.Data == "" && au.URL == "" {
			return fmt.Errorf("next: 音频输入为空（Data 或 URL 必填）")
		}
		if kind == "openai" && au.Data == "" &&
			(strings.HasPrefix(au.URL, "http://") || strings.HasPrefix(au.URL, "https://")) {
			return fmt.Errorf("next: openai input_audio 不支持音频 URL（data 须 base64），请传 Data/data: URI 或改用 gemini fileData")
		}
	}
	return nil
}

// audioDataFormat 归一音频输入：data: URI 拆 base64 与格式，
// http(s) URL 原样作 data（网关形态），格式缺省按扩展名/mime 推导。
func audioDataFormat(au AudioInput) (data, format string) {
	format = strings.ToLower(strings.TrimSpace(au.Format))
	data = au.Data
	if data == "" && strings.HasPrefix(au.URL, "data:") {
		rest := strings.TrimPrefix(au.URL, "data:")
		if i := strings.Index(rest, ","); i >= 0 {
			meta, payload := rest[:i], rest[i+1:]
			data = payload
			if format == "" {
				format = strings.TrimPrefix(strings.Split(meta, ";")[0], "audio/")
			}
		}
	}
	if data == "" {
		data = au.URL
	}
	if format == "" {
		// 第六轮低1：扩展名推导先剥 query/fragment（x.mp3?token=
		// 此前把 query 当格式）。
		u := au.URL
		if i := strings.IndexAny(u, "?#"); i >= 0 {
			u = u[:i]
		}
		if i := strings.LastIndex(u, "."); i >= 0 && len(u)-i <= 6 {
			format = strings.ToLower(u[i+1:])
		}
	}
	switch format {
	case "mpeg":
		format = "mp3"
	case "x-wav", "wave":
		format = "wav"
	case "mp4", "x-m4a":
		format = "m4a"
	}
	if format == "" {
		format = "wav"
	}
	return data, format
}

func audioMIME(format string) string {
	switch format {
	case "mp3":
		return "audio/mpeg"
	case "m4a":
		return "audio/mp4"
	case "wav", "ogg", "flac", "aac":
		return "audio/" + format
	default:
		return "audio/" + format
	}
}

// httpError 构造非 2xx 错误：保留完整错误体并抹掉可能被回显的密钥。
func (a *HTTPAdapter) httpError(status int, data []byte) error {
	msg := string(data)
	if key := a.apiKey(); key != "" {
		msg = strings.ReplaceAll(msg, key, "***")
	}
	return fmt.Errorf("next: provider %s HTTP %d: %s", a.cfg.Name, status, Redact(msg))
}

// --- 非流式响应解析（Complete 用） ---

func parseCompleteResponse(kind string, data []byte, out *Response) error {
	switch kind {
	case "gemini":
		var r struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text         string `json:"text"`
						FunctionCall *struct {
							Name string          `json:"name"`
							Args json.RawMessage `json:"args"`
						} `json:"functionCall"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
			UsageMetadata geminiUsage `json:"usageMetadata"`
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return err
		}
		if len(r.Candidates) > 0 {
			for _, part := range r.Candidates[0].Content.Parts {
				out.Text += part.Text
				if part.FunctionCall != nil {
					out.ToolCalls = append(out.ToolCalls, ToolCall{
						ID:        fmt.Sprintf("gemini-call-%d", len(out.ToolCalls)),
						Name:      part.FunctionCall.Name,
						Arguments: argsOrEmpty(part.FunctionCall.Args),
					})
				}
			}
		}
		out.Usage = r.UsageMetadata.usage()
	case "anthropic":
		var r struct {
			Content []struct {
				Type  string          `json:"type"`
				Text  string          `json:"text"`
				ID    string          `json:"id"`
				Name  string          `json:"name"`
				Input json.RawMessage `json:"input"`
			} `json:"content"`
			Usage struct {
				InputTokens              int `json:"input_tokens"`
				OutputTokens             int `json:"output_tokens"`
				CacheReadInputTokens     int `json:"cache_read_input_tokens"`
				CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return err
		}
		var sb strings.Builder
		for _, c := range r.Content {
			switch c.Type {
			case "text":
				sb.WriteString(c.Text)
			case "tool_use":
				out.ToolCalls = append(out.ToolCalls, ToolCall{ID: c.ID, Name: c.Name, Arguments: argsOrEmpty(c.Input)})
			}
		}
		out.Text = sb.String()
		// Anthropic 三桶分开报，经 llmcore 合并为统一口径。
		out.Usage = UsageFromCore(llmcore.FromAnthropic(
			r.Usage.InputTokens, r.Usage.OutputTokens,
			r.Usage.CacheReadInputTokens, r.Usage.CacheCreationInputTokens))
	default: // openai
		var r struct {
			Choices []struct {
				Message struct {
					Content   string `json:"content"`
					ToolCalls []struct {
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"message"`
			} `json:"choices"`
			Usage struct {
				PromptTokens        int `json:"prompt_tokens"`
				CompletionTokens    int `json:"completion_tokens"`
				PromptTokensDetails struct {
					CachedTokens     int `json:"cached_tokens"`
					CacheWriteTokens int `json:"cache_write_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return err
		}
		if len(r.Choices) > 0 {
			out.Text = r.Choices[0].Message.Content
			for _, tc := range r.Choices[0].Message.ToolCalls {
				out.ToolCalls = append(out.ToolCalls, ToolCall{
					ID: tc.ID, Name: tc.Function.Name, Arguments: normalizeArgs(tc.Function.Arguments),
				})
			}
		}
		out.Usage = UsageFromCore(llmcore.FromOpenAIChat(
			r.Usage.PromptTokens, r.Usage.CompletionTokens,
			r.Usage.PromptTokensDetails.CachedTokens,
			r.Usage.PromptTokensDetails.CacheWriteTokens))
	}
	return nil
}

type geminiUsage struct {
	PromptTokenCount        int `json:"promptTokenCount"`
	CandidatesTokenCount    int `json:"candidatesTokenCount"`
	ThoughtsTokenCount      int `json:"thoughtsTokenCount"`
	CachedContentTokenCount int `json:"cachedContentTokenCount"`
}

func (g geminiUsage) usage() Usage {
	return UsageFromCore(llmcore.FromGemini(
		g.PromptTokenCount, g.CandidatesTokenCount,
		g.ThoughtsTokenCount, g.CachedContentTokenCount))
}

// --- 流式 ---

// StreamComplete 实现 StreamClient。流式连接不套用适配器的整体 Timeout
// （那会截断长流），生命周期由 ctx 控制，调用方应给 ctx 设截止时间。
func (a *HTTPAdapter) StreamComplete(ctx context.Context, req Request, onChunk func(StreamChunk) error) error {
	if onChunk == nil {
		return errors.New("next: StreamComplete 回调必填")
	}
	if req.Model == "" {
		return errors.New("next: StreamComplete model 必填")
	}
	if err := validateAudioInputs(a.cfg.Kind, req.Audios); err != nil {
		return err
	}
	url, headers, body := a.wireRequest(req, true)
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	for k, v := range headers {
		httpReq.Header.Set(k, v)
	}
	httpReq.Header.Set("Accept", "text/event-stream")
	client := &http.Client{Transport: a.client.Transport, CheckRedirect: a.client.CheckRedirect}
	resp, err := client.Do(httpReq)
	if err != nil {
		return fmt.Errorf("next: provider %s 请求失败: %w", a.cfg.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		data, truncated, _ := readProviderResponse(resp.Body)
		return a.httpError(resp.StatusCode, providerErrorBody(data, truncated))
	}
	stream := newBoundedProviderStream(resp.Body)
	var streamErr error
	switch a.cfg.Kind {
	case "anthropic":
		streamErr = streamAnthropic(ctx, stream, onChunk)
	case "gemini":
		streamErr = streamGemini(ctx, stream, onChunk)
	default:
		streamErr = streamOpenAI(ctx, stream, onChunk)
	}
	if errors.Is(streamErr, errProviderStreamTooLarge) {
		return providerStreamTooLargeError(a.cfg.Name)
	}
	return streamErr
}

// readSSE 按 SSE 规范读事件：data: 行累积、空行派发、EOF 派发残余。
// handler 返回错误即中止并原样返回。
func readSSE(r io.Reader, handler func(payload string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), int(^uint(0)>>1))
	var data strings.Builder
	flush := func() error {
		if data.Len() == 0 {
			return nil
		}
		payload := data.String()
		data.Reset()
		return handler(payload)
	}
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		switch {
		case line == "":
			if err := flush(); err != nil {
				return err
			}
		case strings.HasPrefix(line, "data:"):
			if data.Len() > 0 {
				data.WriteByte('\n')
			}
			data.WriteString(strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		default:
			// event:/id:/注释行忽略，事件类型以 data 内的 type 字段为准。
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return flush()
}

type toolCallAcc struct {
	id, name string
	args     strings.Builder
}

func streamOpenAI(ctx context.Context, body io.Reader, onChunk func(StreamChunk) error) error {
	accs := map[int]*toolCallAcc{}
	var lastUsage *Usage
	flushed := false
	flushTools := func() error {
		if flushed || len(accs) == 0 {
			return nil
		}
		idx := make([]int, 0, len(accs))
		for i := range accs {
			idx = append(idx, i)
		}
		sort.Ints(idx)
		calls := make([]ToolCall, 0, len(idx))
		for _, i := range idx {
			acc := accs[i]
			calls = append(calls, ToolCall{ID: acc.id, Name: acc.name, Arguments: normalizeArgs(acc.args.String())})
		}
		flushed = true
		return onChunk(StreamChunk{ToolCalls: calls})
	}
	err := readSSE(body, func(payload string) error {
		if payload == "[DONE]" {
			return flushTools()
		}
		var ev struct {
			Choices []struct {
				Delta struct {
					Content   string `json:"content"`
					ToolCalls []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
				FinishReason *string `json:"finish_reason"`
			} `json:"choices"`
			Usage *struct {
				PromptTokens        int `json:"prompt_tokens"`
				CompletionTokens    int `json:"completion_tokens"`
				PromptTokensDetails struct {
					CachedTokens     int `json:"cached_tokens"`
					CacheWriteTokens int `json:"cache_write_tokens"`
				} `json:"prompt_tokens_details"`
			} `json:"usage"`
			Error *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(payload), &ev); err != nil {
			return fmt.Errorf("next: openai 流事件解析失败: %w", err)
		}
		if ev.Error != nil && ev.Error.Message != "" {
			e := fmt.Errorf("next: openai 流错误: %s", Redact(truncate(ev.Error.Message, 300)))
			_ = onChunk(StreamChunk{Err: e})
			return e
		}
		if ev.Usage != nil {
			u := UsageFromCore(llmcore.FromOpenAIChat(
				ev.Usage.PromptTokens, ev.Usage.CompletionTokens,
				ev.Usage.PromptTokensDetails.CachedTokens,
				ev.Usage.PromptTokensDetails.CacheWriteTokens))
			lastUsage = &u
		}
		for _, ch := range ev.Choices {
			if ch.Delta.Content != "" {
				if err := onChunk(StreamChunk{Text: ch.Delta.Content}); err != nil {
					return err
				}
			}
			for _, tc := range ch.Delta.ToolCalls {
				acc := accs[tc.Index]
				if acc == nil {
					acc = &toolCallAcc{}
					accs[tc.Index] = acc
				}
				if tc.ID != "" {
					acc.id = tc.ID
				}
				if tc.Function.Name != "" {
					acc.name = tc.Function.Name
				}
				acc.args.WriteString(tc.Function.Arguments)
			}
			if ch.FinishReason != nil && *ch.FinishReason != "" {
				if err := flushTools(); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := flushTools(); err != nil {
		return err
	}
	return onChunk(StreamChunk{Usage: lastUsage, Done: true})
}

func streamAnthropic(ctx context.Context, body io.Reader, onChunk func(StreamChunk) error) error {
	accs := map[int]*toolCallAcc{}
	var usage Usage
	usageSeen := false
	err := readSSE(body, func(payload string) error {
		var ev struct {
			Type  string `json:"type"`
			Index int    `json:"index"`
			Delta struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				PartialJSON string `json:"partial_json"`
			} `json:"delta"`
			ContentBlock struct {
				Type string `json:"type"`
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"content_block"`
			Message struct {
				Usage struct {
					InputTokens              int `json:"input_tokens"`
					CacheReadInputTokens     int `json:"cache_read_input_tokens"`
					CacheCreationInputTokens int `json:"cache_creation_input_tokens"`
				} `json:"usage"`
			} `json:"message"`
			Usage struct {
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
			Error struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(payload), &ev); err != nil {
			return fmt.Errorf("next: anthropic 流事件解析失败: %w", err)
		}
		switch ev.Type {
		case "message_start":
			// message_start 只报输入三桶，输出在 message_delta 补；
			// 先经 llmcore 合并输入口径，保留已累积的输出量。
			merged := UsageFromCore(llmcore.FromAnthropic(
				ev.Message.Usage.InputTokens, usage.OutputTokens,
				ev.Message.Usage.CacheReadInputTokens,
				ev.Message.Usage.CacheCreationInputTokens))
			usage = merged
			usageSeen = true
		case "content_block_start":
			if ev.ContentBlock.Type == "tool_use" {
				accs[ev.Index] = &toolCallAcc{id: ev.ContentBlock.ID, name: ev.ContentBlock.Name}
			}
		case "content_block_delta":
			switch ev.Delta.Type {
			case "text_delta":
				if ev.Delta.Text != "" {
					return onChunk(StreamChunk{Text: ev.Delta.Text})
				}
			case "input_json_delta":
				if acc := accs[ev.Index]; acc != nil {
					acc.args.WriteString(ev.Delta.PartialJSON)
				}
			}
		case "content_block_stop":
			if acc := accs[ev.Index]; acc != nil {
				delete(accs, ev.Index)
				return onChunk(StreamChunk{ToolCalls: []ToolCall{
					{ID: acc.id, Name: acc.name, Arguments: normalizeArgs(acc.args.String())},
				}})
			}
		case "message_delta":
			usage.OutputTokens = ev.Usage.OutputTokens
			usageSeen = true
		case "error":
			e := fmt.Errorf("next: anthropic 流错误: %s", Redact(truncate(ev.Error.Message, 300)))
			_ = onChunk(StreamChunk{Err: e})
			return e
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// 流被截断时未收到 content_block_stop 的工具调用不丢弃，按 index 序补发。
	if len(accs) > 0 {
		idx := make([]int, 0, len(accs))
		for i := range accs {
			idx = append(idx, i)
		}
		sort.Ints(idx)
		calls := make([]ToolCall, 0, len(idx))
		for _, i := range idx {
			acc := accs[i]
			calls = append(calls, ToolCall{ID: acc.id, Name: acc.name, Arguments: normalizeArgs(acc.args.String())})
		}
		if err := onChunk(StreamChunk{ToolCalls: calls}); err != nil {
			return err
		}
	}
	done := StreamChunk{Done: true}
	if usageSeen {
		u := usage
		done.Usage = &u
	}
	return onChunk(done)
}

func streamGemini(ctx context.Context, body io.Reader, onChunk func(StreamChunk) error) error {
	var lastUsage *Usage
	callSeq := 0
	err := readSSE(body, func(payload string) error {
		var ev struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text         string `json:"text"`
						FunctionCall *struct {
							Name string          `json:"name"`
							Args json.RawMessage `json:"args"`
						} `json:"functionCall"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
			UsageMetadata *geminiUsage `json:"usageMetadata"`
			Error         *struct {
				Message string `json:"message"`
			} `json:"error"`
		}
		if err := json.Unmarshal([]byte(payload), &ev); err != nil {
			return fmt.Errorf("next: gemini 流事件解析失败: %w", err)
		}
		if ev.Error != nil && ev.Error.Message != "" {
			e := fmt.Errorf("next: gemini 流错误: %s", Redact(truncate(ev.Error.Message, 300)))
			_ = onChunk(StreamChunk{Err: e})
			return e
		}
		if ev.UsageMetadata != nil {
			u := ev.UsageMetadata.usage()
			lastUsage = &u
		}
		if len(ev.Candidates) == 0 {
			return nil
		}
		for _, part := range ev.Candidates[0].Content.Parts {
			if part.Text != "" {
				if err := onChunk(StreamChunk{Text: part.Text}); err != nil {
					return err
				}
			}
			if part.FunctionCall != nil {
				call := ToolCall{
					ID:        fmt.Sprintf("gemini-call-%d", callSeq),
					Name:      part.FunctionCall.Name,
					Arguments: argsOrEmpty(part.FunctionCall.Args),
				}
				callSeq++
				if err := onChunk(StreamChunk{ToolCalls: []ToolCall{call}}); err != nil {
					return err
				}
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return onChunk(StreamChunk{Usage: lastUsage, Done: true})
}
