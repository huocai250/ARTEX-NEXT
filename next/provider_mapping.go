// 第十一轮修复 M3：Provider 插件异构协议支持。作者：火柴(huocai250)，AGPL-3.0。
// 此前插件只能套 openai/anthropic/gemini 三种线缆。现支持：
//   - base_kind=ollama：Ollama 原生 /api/chat（NDJSON 流式、
//     message.content、prompt_eval_count/eval_count 用量）；
//   - base_kind=azure：Azure OpenAI（api-key 头、
//     /openai/deployments/{model}/chat/completions?api-version=）；
//   - base_kind=custom：声明式字段映射（protocol.mapping），
//     请求字段名/响应 JSON 路径/流式形态（sse|ndjson）全可配，
//     适配任意异构 JSON 协议，无需改代码。
//
// 工具/图片等能力：azure 走 openai 形态下发；ollama/custom
// 未声明映射时明确拒绝不静默丢失（能力声明另行门控）。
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
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/llmcore"
)

// ProviderMappingSpec custom 异构协议声明式映射。字段名支持
// 点路径（options.num_predict）；响应路径支持 a.b[0].c。
type ProviderMappingSpec struct {
	ModelField       string         `json:"model_field,omitempty"`       // 默认 model
	MessagesField    string         `json:"messages_field,omitempty"`    // 默认 messages（[{role,content}]）
	PromptField      string         `json:"prompt_field,omitempty"`      // 非空时消息压平为单 prompt 字符串写入该字段
	SystemField      string         `json:"system_field,omitempty"`      // system 消息单独字段（空=留在 messages）
	MaxTokensField   string         `json:"max_tokens_field,omitempty"`  // 默认 max_tokens
	TemperatureField string         `json:"temperature_field,omitempty"` // 默认 temperature
	StreamField      string         `json:"stream_field,omitempty"`      // 默认 stream
	Extra            map[string]any `json:"extra,omitempty"`             // 固定请求字段
	TextPath         string         `json:"text_path"`                   // 响应文本路径（必填）
	InputTokensPath  string         `json:"input_tokens_path,omitempty"`
	OutputTokensPath string         `json:"output_tokens_path,omitempty"`
	ModelPath        string         `json:"model_path,omitempty"`
	StreamFormat     string         `json:"stream_format,omitempty"` // sse|ndjson（空=非流式，StreamComplete 降级整段）
	StreamTextPath   string         `json:"stream_text_path,omitempty"`
	// 第十二轮 H2：能力字段映射（空=未声明，请求带该能力时明确拒绝）。
	TopPField           string            `json:"top_p_field,omitempty"`
	ResponseFormatField string            `json:"response_format_field,omitempty"`
	ToolsField          string            `json:"tools_field,omitempty"`
	ImagesField         string            `json:"images_field,omitempty"`
	ToolCallsPath       string            `json:"tool_calls_path,omitempty"`        // 响应 tool_calls 路径
	StreamToolCallsPath string            `json:"stream_tool_calls_path,omitempty"` // 流式 tool_calls 路径
	Query               map[string]string `json:"query,omitempty"`                  // 固定查询参数（如 api-version）
}

func (m *ProviderMappingSpec) validate() error {
	if m == nil || strings.TrimSpace(m.TextPath) == "" {
		return errors.New("next: custom 协议 mapping.text_path 必填")
	}
	switch m.StreamFormat {
	case "", "sse", "ndjson":
	default:
		return fmt.Errorf("next: custom 协议 stream_format %q 无效（sse|ndjson）", m.StreamFormat)
	}
	return nil
}

// presetMapping 异构预设映射（ollama/azure）。
func presetMapping(baseKind string) (*ProviderMappingSpec, string, string) {
	switch baseKind {
	case "ollama":
		return &ProviderMappingSpec{
			ModelField: "model", MessagesField: "messages",
			MaxTokensField:   "options.num_predict",
			TemperatureField: "options.temperature",
			StreamField:      "stream",
			TextPath:         "message.content",
			InputTokensPath:  "prompt_eval_count",
			OutputTokensPath: "eval_count",
			ModelPath:        "model",
			StreamFormat:     "ndjson", StreamTextPath: "message.content",
			TopPField: "options.top_p", ResponseFormatField: "format",
			ToolsField: "tools", ToolCallsPath: "message.tool_calls",
			StreamToolCallsPath: "message.tool_calls",
		}, "/api/chat", ""
	case "azure":
		return &ProviderMappingSpec{
			ModelField: "", MessagesField: "messages", // 模型在 URL deployment
			MaxTokensField: "max_tokens", TemperatureField: "temperature",
			StreamField:      "stream",
			TextPath:         "choices[0].message.content",
			InputTokensPath:  "usage.prompt_tokens",
			OutputTokensPath: "usage.completion_tokens",
			ModelPath:        "model",
			StreamFormat:     "sse", StreamTextPath: "choices[0].delta.content",
			TopPField: "top_p", ResponseFormatField: "response_format",
			ToolsField: "tools", ToolCallsPath: "choices[0].message.tool_calls",
			StreamToolCallsPath: "choices[0].delta.tool_calls",
			Query:               map[string]string{"api-version": "2024-10-21"},
		}, "/openai/deployments/{model}/chat/completions", "api-key"
	}
	return nil, "", ""
}

// mappedAdapter 异构协议适配器（Complete + StreamComplete）。
type mappedAdapter struct {
	cfg     ProviderConfig
	mapping *ProviderMappingSpec
	path    string // 默认路径（cfg.APIPath 优先，{model} 占位）
	client  *http.Client
	sem     chan struct{}
	azure   bool
}

var (
	_ Client       = (*mappedAdapter)(nil)
	_ StreamClient = (*mappedAdapter)(nil)
)

func newMappedAdapter(cfg ProviderConfig, mapping *ProviderMappingSpec, defPath string) (*mappedAdapter, error) {
	if cfg.Name == "" || cfg.BaseURL == "" {
		return nil, errors.New("next: provider name/base_url 必填")
	}
	if err := mapping.validate(); err != nil {
		return nil, err
	}
	to := cfg.Timeout
	if to <= 0 {
		to = 120 * time.Second
	}
	a := &mappedAdapter{cfg: cfg, mapping: mapping, path: defPath,
		client: providerHTTPClient(to), azure: cfg.Kind == "azure"}
	if cfg.MaxConcurrent > 0 {
		a.sem = make(chan struct{}, cfg.MaxConcurrent)
	}
	return a, nil
}

func (a *mappedAdapter) Name() string { return a.cfg.Name }

func setPath(body map[string]any, path string, val any) {
	if path == "" {
		return
	}
	parts := strings.Split(path, ".")
	cur := body
	for i, p := range parts {
		if i == len(parts)-1 {
			cur[p] = val
			return
		}
		next, ok := cur[p].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[p] = next
		}
		cur = next
	}
}

// jsonPath 按 a.b[0].c 取值。
func jsonPath(v any, path string) (any, bool) {
	if path == "" {
		return nil, false
	}
	cur := v
	for _, part := range strings.Split(path, ".") {
		name := part
		var idxs []int
		for {
			i := strings.Index(name, "[")
			if i < 0 {
				break
			}
			j := strings.Index(name[i:], "]")
			if j < 0 {
				return nil, false
			}
			n, err := strconv.Atoi(name[i+1 : i+j])
			if err != nil {
				return nil, false
			}
			idxs = append(idxs, n)
			name = name[:i] + name[i+j+1:]
		}
		if name != "" {
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, false
			}
			cur, ok = m[name]
			if !ok {
				return nil, false
			}
		}
		for _, idx := range idxs {
			arr, ok := cur.([]any)
			if !ok || idx < 0 || idx >= len(arr) {
				return nil, false
			}
			cur = arr[idx]
		}
	}
	return cur, true
}

func jsonPathString(v any, path string) string {
	got, ok := jsonPath(v, path)
	if !ok {
		return ""
	}
	if s, ok := got.(string); ok {
		return s
	}
	return ""
}

func jsonPathInt(v any, path string) int {
	got, ok := jsonPath(v, path)
	if !ok {
		return 0
	}
	if f, ok := got.(float64); ok {
		return int(f)
	}
	return 0
}

func (a *mappedAdapter) buildBody(req Request, stream bool) (map[string]any, error) {
	if len(req.Audios) > 0 {
		return nil, fmt.Errorf("next: provider %s 异构协议不支持音频输入", a.cfg.Name)
	}
	m := a.mapping
	ollama := a.cfg.Kind == "ollama"
	// 第十二轮 H2：能力未声明映射明确拒绝，不静默丢弃。
	if len(req.Images) > 0 && !a.azure && !ollama && m.ImagesField == "" {
		return nil, fmt.Errorf("next: provider %s 异构协议未声明图片映射（images_field），拒绝静默丢失", a.cfg.Name)
	}
	if len(req.Tools) > 0 && m.ToolsField == "" {
		return nil, fmt.Errorf("next: provider %s 异构协议未声明工具映射（tools_field），拒绝静默丢失", a.cfg.Name)
	}
	if req.TopP != nil && m.TopPField == "" {
		return nil, fmt.Errorf("next: provider %s 异构协议未声明 top_p 映射（top_p_field），拒绝静默丢失", a.cfg.Name)
	}
	if req.ResponseFormat != "" && m.ResponseFormatField == "" {
		return nil, fmt.Errorf("next: provider %s 异构协议未声明结构化输出映射（response_format_field），拒绝静默丢失", a.cfg.Name)
	}
	historyTools := false
	for _, msg := range req.Messages {
		if len(msg.ToolCalls) > 0 || msg.ToolCallID != "" {
			historyTools = true
		}
	}
	if historyTools && m.ToolsField == "" && !a.azure && !ollama {
		return nil, fmt.Errorf("next: provider %s 异构协议未声明工具映射，历史 tool_calls 拒绝静默丢失", a.cfg.Name)
	}
	body := map[string]any{}
	for k, v := range m.Extra {
		setPath(body, k, v)
	}
	modelField := m.ModelField
	if modelField == "" && !a.azure {
		modelField = "model"
	}
	setPath(body, modelField, req.Model)
	var system strings.Builder
	msgs := make([]map[string]any, 0, len(req.Messages))
	for _, msg := range req.Messages {
		if msg.Role == RoleSystem && m.SystemField != "" {
			system.WriteString(msg.Content + "\n")
			continue
		}
		wm := map[string]any{"role": string(msg.Role), "content": msg.Content}
		if len(msg.ToolCalls) > 0 {
			calls := make([]map[string]any, 0, len(msg.ToolCalls))
			for _, tc := range msg.ToolCalls {
				if ollama {
					var args any = map[string]any{}
					_ = json.Unmarshal(argsOrEmpty(tc.Arguments), &args)
					calls = append(calls, map[string]any{"function": map[string]any{
						"name": tc.Name, "arguments": args}})
				} else {
					calls = append(calls, map[string]any{
						"id": tc.ID, "type": "function",
						"function": map[string]any{"name": tc.Name,
							"arguments": string(argsOrEmpty(tc.Arguments))}})
				}
			}
			wm["tool_calls"] = calls
		}
		if msg.ToolCallID != "" && !ollama {
			wm["tool_call_id"] = msg.ToolCallID
		}
		msgs = append(msgs, wm)
	}
	if m.SystemField != "" && system.Len() > 0 {
		setPath(body, m.SystemField, strings.TrimSpace(system.String()))
	}
	// 第十三轮 M4：图片空消息——无消息（或仅 system 被抽走）
	// 时建一条 user 空消息承接图片，不再静默丢弃。
	if len(req.Images) > 0 && len(msgs) == 0 && (a.azure || ollama) {
		msgs = append(msgs, map[string]any{"role": "user", "content": ""})
	}
	// 图片下发：azure OpenAI content parts / ollama message.images
	// base64 / custom images_field 列表。
	if len(req.Images) > 0 && len(msgs) > 0 {
		switch {
		case a.azure:
			last := msgs[len(msgs)-1]
			parts := []map[string]any{{"type": "text", "text": last["content"]}}
			for _, img := range req.Images {
				parts = append(parts, map[string]any{"type": "image_url",
					"image_url": map[string]any{"url": img}})
			}
			last["content"] = parts
		case ollama:
			imgs := make([]string, 0, len(req.Images))
			for _, img := range req.Images {
				b64, err := imageBase64(img)
				if err != nil {
					return nil, fmt.Errorf("next: provider %s %w", a.cfg.Name, err)
				}
				imgs = append(imgs, b64)
			}
			msgs[len(msgs)-1]["images"] = imgs
		}
	}
	if m.PromptField != "" {
		if historyTools {
			return nil, fmt.Errorf("next: provider %s prompt 压平形态不支持历史 tool_calls，拒绝静默丢失", a.cfg.Name)
		}
		var sb strings.Builder
		for _, msg := range req.Messages {
			sb.WriteString(string(msg.Role) + ": " + msg.Content + "\n")
		}
		setPath(body, m.PromptField, strings.TrimSpace(sb.String()))
	} else {
		field := m.MessagesField
		if field == "" {
			field = "messages"
		}
		setPath(body, field, msgs)
	}
	if len(req.Images) > 0 && !a.azure && !ollama && m.ImagesField != "" {
		setPath(body, m.ImagesField, req.Images)
	}
	if req.MaxTokens > 0 {
		f := m.MaxTokensField
		if f == "" {
			f = "max_tokens"
		}
		setPath(body, f, req.MaxTokens)
	}
	if req.Temperature != nil {
		f := m.TemperatureField
		if f == "" {
			f = "temperature"
		}
		setPath(body, f, *req.Temperature)
	}
	if req.TopP != nil {
		setPath(body, m.TopPField, *req.TopP)
	}
	if req.ResponseFormat != "" {
		schema, isSchema, err := responseFormatSchema(req.ResponseFormat)
		if err != nil {
			return nil, err
		}
		switch {
		case a.azure:
			if isSchema {
				setPath(body, m.ResponseFormatField, map[string]any{
					"type":        "json_schema",
					"json_schema": map[string]any{"name": "response", "schema": schema}})
			} else {
				setPath(body, m.ResponseFormatField, map[string]any{"type": "json_object"})
			}
		case ollama:
			if isSchema {
				setPath(body, m.ResponseFormatField, schema)
			} else {
				setPath(body, m.ResponseFormatField, "json")
			}
		default:
			if isSchema {
				setPath(body, m.ResponseFormatField, schema)
			} else {
				setPath(body, m.ResponseFormatField, "json")
			}
		}
	}
	sf := m.StreamField
	if sf == "" {
		sf = "stream"
	}
	setPath(body, sf, stream)
	if len(req.Tools) > 0 {
		tools := make([]map[string]any, 0, len(req.Tools))
		for _, t := range req.Tools {
			tools = append(tools, map[string]any{"type": "function", "function": map[string]any{
				"name": t.Name, "description": t.Description, "parameters": toolSchema(t),
			}})
		}
		setPath(body, m.ToolsField, tools)
	}
	return body, nil
}

func (a *mappedAdapter) newHTTPRequest(ctx context.Context, req Request, stream bool) (*http.Request, error) {
	body, err := a.buildBody(req, stream)
	if err != nil {
		return nil, err
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	path := a.cfg.APIPath
	if path == "" {
		path = a.path
	}
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	path = strings.ReplaceAll(path, "{model}", req.Model)
	base := strings.TrimRight(strings.TrimSpace(a.cfg.BaseURL), "/")
	if strings.HasSuffix(base, path) { // 完整端点 URL 容忍，不重复拼
		base = strings.TrimRight(strings.TrimSuffix(base, path), "/")
	}
	u := base + path
	if len(a.mapping.Query) > 0 {
		sep := "?"
		if strings.Contains(u, "?") {
			sep = "&"
		}
		var pairs []string
		for k, v := range a.mapping.Query {
			pairs = append(pairs, k+"="+v)
		}
		u += sep + strings.Join(pairs, "&")
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	for k, v := range a.cfg.CustomHeaders {
		httpReq.Header.Set(k, v)
	}
	key := resolveSecretRefValue(ctx, a.cfg.APIKeyEnv)
	if key != "" && !a.cfg.NoAuth {
		if a.cfg.AuthHeader != "" {
			httpReq.Header.Set(a.cfg.AuthHeader, a.cfg.AuthPrefix+key)
		} else if a.azure {
			httpReq.Header.Set("api-key", key)
		} else if a.cfg.Kind != "ollama" {
			httpReq.Header.Set("Authorization", "Bearer "+key)
		}
	}
	return httpReq, nil
}

// Complete 第十二轮 H2：并发门内按 MaxRetries 重试瞬时
// 错误（与 HTTPAdapter 同口径），RetryCount 回告实际重试数。
func (a *mappedAdapter) Complete(ctx context.Context, req Request) (Response, error) {
	if a.sem != nil {
		select {
		case a.sem <- struct{}{}:
			defer func() { <-a.sem }()
		case <-ctx.Done():
			return Response{}, ctx.Err()
		}
	}
	maxRetries := a.cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<uint(attempt-1)) * 200 * time.Millisecond
			if backoff > 5*time.Second {
				backoff = 5 * time.Second
			}
			if err := retrySleep(ctx, backoff); err != nil {
				return Response{}, err
			}
		}
		out, err := a.completeOnce(ctx, req)
		if err == nil {
			out.RetryCount = attempt
			return out, nil
		}
		lastErr = err
		if ctx.Err() != nil || !Retryable(ClassifyError(err)) {
			return Response{}, err
		}
	}
	return Response{}, lastErr
}

func (a *mappedAdapter) completeOnce(ctx context.Context, req Request) (Response, error) {
	start := time.Now()
	httpReq, err := a.newHTTPRequest(ctx, req, false)
	if err != nil {
		return Response{}, err
	}
	resp, err := a.client.Do(httpReq)
	if err != nil {
		return Response{}, fmt.Errorf("next: provider %s 请求失败: %w", a.cfg.Name, err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return Response{}, err
	}
	if resp.StatusCode/100 != 2 {
		return Response{}, fmt.Errorf("next: provider %s HTTP %d: %s",
			a.cfg.Name, resp.StatusCode, Redact(truncate(string(data), 300)))
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return Response{}, fmt.Errorf("next: provider %s 响应非 JSON: %w", a.cfg.Name, err)
	}
	out := Response{Text: jsonPathString(v, a.mapping.TextPath),
		Model: req.Model, Provider: a.cfg.Name, Latency: time.Since(start)}
	if mp := jsonPathString(v, a.mapping.ModelPath); mp != "" {
		out.Model = mp
	}
	out.ToolCalls = toolCallsFromPath(v, a.mapping.ToolCallsPath)
	// 映射路径报的即统一口径的输入总量/输出（无缓存子集声明）。
	out.Usage = UsageFromCore(llmcore.NewUsage(
		jsonPathInt(v, a.mapping.InputTokensPath),
		jsonPathInt(v, a.mapping.OutputTokensPath), 0, 0))
	return out, nil
}

// StreamComplete sse/ndjson 逐行解析 StreamTextPath；未声明
// 流式形态时降级整段 Complete 一次下发（不假装真流式）。
// 第十二轮 H2：同受 MaxConcurrent 并发门；首 chunk 前瞬时
// 失败按 MaxRetries 重试，已下发 chunk 后不重试；流式
// tool_calls 组装下发（azure delta 分片按 index 累积，
// ollama/custom 完整数组直接解析），不静默丢弃。
func (a *mappedAdapter) StreamComplete(ctx context.Context, req Request,
	onChunk func(StreamChunk) error) error {
	if a.mapping.StreamFormat == "" {
		out, err := a.Complete(ctx, req)
		if err != nil {
			return err
		}
		return onChunk(StreamChunk{Text: out.Text, ToolCalls: out.ToolCalls,
			Usage: &out.Usage, Done: true})
	}
	if a.sem != nil {
		select {
		case a.sem <- struct{}{}:
			defer func() { <-a.sem }()
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	maxRetries := a.cfg.MaxRetries
	if maxRetries < 0 {
		maxRetries = 0
	}
	var lastErr error
	for attempt := 0; attempt <= maxRetries; attempt++ {
		if attempt > 0 {
			backoff := time.Duration(1<<uint(attempt-1)) * 200 * time.Millisecond
			if backoff > 5*time.Second {
				backoff = 5 * time.Second
			}
			if err := retrySleep(ctx, backoff); err != nil {
				return err
			}
		}
		sent, err := a.streamOnce(ctx, req, onChunk)
		if err == nil {
			return nil
		}
		lastErr = err
		if sent || ctx.Err() != nil || !Retryable(ClassifyError(err)) {
			return err
		}
	}
	return lastErr
}

// streamOnce 单次流式请求；sent 表示已向 onChunk 下发过
// 内容（重试会重复输出，调用方据此禁止重试）。
func (a *mappedAdapter) streamOnce(ctx context.Context, req Request,
	onChunk func(StreamChunk) error) (bool, error) {
	httpReq, err := a.newHTTPRequest(ctx, req, true)
	if err != nil {
		return false, err
	}
	resp, err := a.client.Do(httpReq)
	if err != nil {
		return false, fmt.Errorf("next: provider %s 请求失败: %w", a.cfg.Name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return false, fmt.Errorf("next: provider %s HTTP %d: %s",
			a.cfg.Name, resp.StatusCode, Redact(truncate(string(data), 300)))
	}
	textPath := a.mapping.StreamTextPath
	if textPath == "" {
		textPath = a.mapping.TextPath
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	var usage *Usage
	sent := false
	// azure delta tool_calls 分片累积（index -> 部分调用）。
	type partialCall struct {
		id, name string
		args     strings.Builder
	}
	partials := map[int]*partialCall{}
	var completeCalls []ToolCall
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if a.mapping.StreamFormat == "sse" {
			if !strings.HasPrefix(line, "data:") {
				continue
			}
			line = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if line == "[DONE]" {
				break
			}
		}
		if line == "" {
			continue
		}
		var v any
		if err := json.Unmarshal([]byte(line), &v); err != nil {
			continue
		}
		if in := jsonPathInt(v, a.mapping.InputTokensPath); in > 0 {
			if usage == nil {
				usage = &Usage{}
			}
			usage.InputTokens = in
		}
		if out := jsonPathInt(v, a.mapping.OutputTokensPath); out > 0 {
			if usage == nil {
				usage = &Usage{}
			}
			usage.OutputTokens = out
		}
		if a.mapping.StreamToolCallsPath != "" {
			if got, ok := jsonPath(v, a.mapping.StreamToolCallsPath); ok {
				if arr, ok := got.([]any); ok {
					for _, item := range arr {
						mm, _ := item.(map[string]any)
						if mm == nil {
							continue
						}
						if idxF, isDelta := mm["index"].(float64); isDelta && a.azure {
							idx := int(idxF)
							pc := partials[idx]
							if pc == nil {
								pc = &partialCall{}
								partials[idx] = pc
							}
							if id, ok := mm["id"].(string); ok && id != "" {
								pc.id = id
							}
							if fn, ok := mm["function"].(map[string]any); ok {
								if name, ok := fn["name"].(string); ok && name != "" {
									pc.name = name
								}
								if args, ok := fn["arguments"].(string); ok {
									pc.args.WriteString(args)
								}
							}
						} else {
							completeCalls = append(completeCalls,
								parseToolCallsValue([]any{item})...)
						}
					}
				}
			}
		}
		if txt := jsonPathString(v, textPath); txt != "" {
			sent = true
			if err := onChunk(StreamChunk{Text: txt}); err != nil {
				return sent, err
			}
		}
	}
	if err := sc.Err(); err != nil {
		return sent, err
	}
	// 第十三轮 M4：azure delta index 可稀疏（只出现 2/5 等，
	// 此前按 0..len-1 遍历丢弃稀疏 index 的 tool_calls）。
	idxs := make([]int, 0, len(partials))
	for idx := range partials {
		idxs = append(idxs, idx)
	}
	sort.Ints(idxs)
	for _, idx := range idxs {
		pc := partials[idx]
		if pc == nil || pc.name == "" {
			continue
		}
		args := pc.args.String()
		if strings.TrimSpace(args) == "" {
			args = "{}"
		}
		id := pc.id
		if id == "" {
			id = fmt.Sprintf("call-%d", idx)
		}
		completeCalls = append(completeCalls, ToolCall{
			ID: id, Name: pc.name, Arguments: json.RawMessage(args)})
	}
	if len(completeCalls) > 0 {
		sent = true
		if err := onChunk(StreamChunk{ToolCalls: completeCalls}); err != nil {
			return sent, err
		}
	}
	return sent, onChunk(StreamChunk{Usage: usage, Done: true})
}
