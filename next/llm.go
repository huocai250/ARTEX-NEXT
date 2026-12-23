package next

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Role 是消息角色。
type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

// Message 是一条对话消息。Content 为纯文本；工具调用细节由上层编排。
type Message struct {
	Role    Role   `json:"role"`
	Content string `json:"content"`
}

// Usage 是一次调用的 token 用量。
type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
	CachedTokens int `json:"cached_tokens"` // V4.0 9.2
}

func (u Usage) Total() int { return u.InputTokens + u.OutputTokens }

// Request 是一次补全请求。Model 为注册表中的模型 ID。
type Request struct {
	Model       string
	Messages    []Message
	MaxTokens   int
	Temperature *float64
	// Purpose 标记调用用途（planner/advisor/attack-surface/followup 等），用于统计与预算。
	Purpose string
	TaskID  string
}

// Response 是一次补全结果。
type Response struct {
	Text     string
	Model    string // 实际服务的模型
	Provider string
	Usage    Usage
	Latency  time.Duration
}

// Client 是统一 LLM 客户端接口。旧 llmpool.Pool 可经适配器实现此接口复用故障转移。
type Client interface {
	Complete(ctx context.Context, req Request) (Response, error)
}

// ProviderConfig 描述一个供应商/网关端点。APIKeyEnv 只存环境变量名，永不存真实密钥。
type ProviderConfig struct {
	Name      string // 唯一名，如 openai-main / anthropic / local-gateway
	Kind      string // openai | anthropic
	BaseURL   string // 如 https://api.openai.com/v1（网关填网关地址）
	APIKeyEnv string // 环境变量名；为空表示无鉴权（本地网关）
	Timeout   time.Duration
}

// HTTPAdapter 是 Provider Adapter：把统一 Request 翻译为 OpenAI 兼容或 Anthropic 协议。
type HTTPAdapter struct {
	cfg    ProviderConfig
	client *http.Client
}

func NewHTTPAdapter(cfg ProviderConfig) (*HTTPAdapter, error) {
	if cfg.Name == "" || cfg.BaseURL == "" {
		return nil, errors.New("next: provider name/base_url 必填")
	}
	if cfg.Kind != "openai" && cfg.Kind != "anthropic" && cfg.Kind != "gemini" {
		return nil, fmt.Errorf("next: 不支持的 provider kind %q", cfg.Kind)
	}
	to := cfg.Timeout
	if to <= 0 {
		to = 120 * time.Second
	}
	return &HTTPAdapter{cfg: cfg, client: &http.Client{Timeout: to}}, nil
}

func (a *HTTPAdapter) Name() string { return a.cfg.Name }

func (a *HTTPAdapter) apiKey() string {
	if a.cfg.APIKeyEnv == "" {
		return ""
	}
	return os.Getenv(a.cfg.APIKeyEnv)
}

// Complete 实现 Client。
func (a *HTTPAdapter) Complete(ctx context.Context, req Request) (Response, error) {
	start := time.Now()
	var url string
	var body any
	headers := map[string]string{"Content-Type": "application/json"}
	key := a.apiKey()
	base := strings.TrimRight(a.cfg.BaseURL, "/")
	switch a.cfg.Kind {
	case "openai":
		url = base + "/chat/completions"
		if key != "" {
			headers["Authorization"] = "Bearer " + key
		}
		body = map[string]any{"model": req.Model, "messages": req.Messages, "max_tokens": req.MaxTokens}
	case "gemini":
		// Gemini generateContent 协议（官方/兼容中转站均可，BaseURL 不硬编码）
		url = base + "/models/" + req.Model + ":generateContent"
		if key != "" {
			headers["x-goog-api-key"] = key
		}
		var parts []map[string]any
		for _, m := range req.Messages {
			parts = append(parts, map[string]any{"text": string(m.Role) + ": " + m.Content})
		}
		body = map[string]any{"contents": []map[string]any{{"parts": parts}}}
	case "anthropic":
		url = base + "/messages"
		if key != "" {
			headers["x-api-key"] = key
		}
		headers["anthropic-version"] = "2023-06-01"
		var system string
		msgs := make([]Message, 0, len(req.Messages))
		for _, m := range req.Messages {
			if m.Role == RoleSystem {
				system += m.Content + "\n"
			} else {
				msgs = append(msgs, m)
			}
		}
		maxTok := req.MaxTokens
		if maxTok <= 0 {
			maxTok = 4096
		}
		body = map[string]any{"model": req.Model, "system": strings.TrimSpace(system), "messages": msgs, "max_tokens": maxTok}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return Response{}, err
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return Response{}, err
	}
	for k, v := range headers {
		httpReq.Header.Set(k, v)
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
		// 错误体可能回显请求信息，截断且不带密钥（密钥不在 body 中）。
		return Response{}, fmt.Errorf("next: provider %s HTTP %d: %s", a.cfg.Name, resp.StatusCode, truncate(string(data), 300))
	}
	out := Response{Model: req.Model, Provider: a.cfg.Name, Latency: time.Since(start)}
	if a.cfg.Kind == "gemini" {
		var r struct {
			Candidates []struct {
				Content struct {
					Parts []struct {
						Text string `json:"text"`
					} `json:"parts"`
				} `json:"content"`
			} `json:"candidates"`
			UsageMetadata struct {
				PromptTokenCount        int `json:"promptTokenCount"`
				CandidatesTokenCount    int `json:"candidatesTokenCount"`
				CachedContentTokenCount int `json:"cachedContentTokenCount"`
			} `json:"usageMetadata"`
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return Response{}, err
		}
		if len(r.Candidates) > 0 {
			for _, part := range r.Candidates[0].Content.Parts {
				out.Text += part.Text
			}
		}
		out.Usage = Usage{InputTokens: r.UsageMetadata.PromptTokenCount, OutputTokens: r.UsageMetadata.CandidatesTokenCount, CachedTokens: r.UsageMetadata.CachedContentTokenCount}
	} else if a.cfg.Kind == "openai" {
		var r struct {
			Choices []struct {
				Message Message `json:"message"`
			} `json:"choices"`
			Usage struct {
				PromptTokens     int `json:"prompt_tokens"`
				CompletionTokens int `json:"completion_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return Response{}, err
		}
		if len(r.Choices) > 0 {
			out.Text = r.Choices[0].Message.Content
		}
		out.Usage = Usage{InputTokens: r.Usage.PromptTokens, OutputTokens: r.Usage.CompletionTokens}
	} else {
		var r struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			Usage struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		}
		if err := json.Unmarshal(data, &r); err != nil {
			return Response{}, err
		}
		var sb strings.Builder
		for _, c := range r.Content {
			if c.Type == "text" {
				sb.WriteString(c.Text)
			}
		}
		out.Text = sb.String()
		out.Usage = Usage{InputTokens: r.Usage.InputTokens, OutputTokens: r.Usage.OutputTokens}
	}
	return out, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// FuncClient 把函数适配为 Client（测试与旧 llmpool 桥接用）。
type FuncClient func(ctx context.Context, req Request) (Response, error)

func (f FuncClient) Complete(ctx context.Context, req Request) (Response, error) { return f(ctx, req) }
