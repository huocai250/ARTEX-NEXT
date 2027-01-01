package next

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/Autumn-27/artex/llmcore"
)

// Role 是消息角色。
type Role string

const (
	RoleSystem    Role = "system"
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleTool      Role = "tool"
)

// Message 是一条对话消息。Content 为纯文本；assistant 消息可带 ToolCalls，
// RoleTool 消息以 ToolCallID 对齐它所回答的那次调用（见 stream.go 翻译层）。
type Message struct {
	Role       Role       `json:"role"`
	Content    string     `json:"content"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
}

// Usage 是一次调用的 token 用量（V4.0 9.2）。
// 口径与 llmcore.Usage 一致（三栈统一）：InputTokens 为输入总量，
// CachedTokens（缓存读取，即 llmcore 的 CacheReadTokens）与
// CacheWriteTokens（缓存写入）是其中子集。Anthropic 原始 usage 把三者
// 分开报，翻译层经 llmcore 构造合并，避免成本计算时各协议口径不一致。
// 本类型保留既有 JSON 字段名（cached_tokens），与 llmcore 互转见
// Core / UsageFromCore。
type Usage struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CachedTokens     int `json:"cached_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

func (u Usage) Total() int { return u.Core().Total() }

// Core 转为三栈统一口径的 llmcore.Usage（CachedTokens 即缓存读取）。
func (u Usage) Core() llmcore.Usage {
	return llmcore.NewUsage(u.InputTokens, u.OutputTokens, u.CachedTokens, u.CacheWriteTokens)
}

// UsageFromCore 把 llmcore 统一口径用量转回本栈类型。
func UsageFromCore(u llmcore.Usage) Usage {
	return Usage{
		InputTokens:      u.InputTokens,
		OutputTokens:     u.OutputTokens,
		CachedTokens:     u.CacheReadTokens,
		CacheWriteTokens: u.CacheWriteTokens,
	}
}

// Add 把另一次用量累加进 u（多轮工具调用循环记账）。
func (u *Usage) Add(o Usage) {
	c := u.Core().Plus(o.Core())
	*u = UsageFromCore(c)
}

// Request 是一次补全请求。Model 为注册表中的模型 ID。
type Request struct {
	Model       string
	Messages    []Message
	MaxTokens   int
	Temperature *float64 // nil 表示用供应商默认（V4.0 8.4）
	TopP        *float64 // nil 表示用供应商默认（V4.0 8.4）
	// Purpose 标记调用用途（planner/advisor/attack-surface/followup 等），用于统计与预算。
	Purpose string
	TaskID  string
	// ProjectID 项目预算记账（空时经任务解析）。
	ProjectID string
	// Tools 为本轮提供给模型的工具声明，为空表示纯文本补全。
	Tools []LLMTool
	// Images 多模态图片输入（URL 或 data: URI），三协议翻译层下发。
	Images []string
	// Audios 音频输入（8.9，第五轮 M3）：openai input_audio /
	// gemini inlineData|fileData 翻译下发；anthropic 协议无音频
	// 输入，带音频请求明确拒绝不静默丢失。
	Audios []AudioInput
	// ResponseFormat 结构化输出："" | "json" | "json-schema:<schema-json>"。
	ResponseFormat string
	// Capability 路由能力过滤（如 vision/tool-use/json）。
	Capability string
}

// AudioInput 一段音频输入：Data 为 base64 原文（或 URL 为 data:
// URI；http(s) URL 仅 gemini fileData 支持，openai 明确拒绝，
// 第六轮低1），Format 为 wav|mp3|ogg|flac|m4a|aac 等。
type AudioInput struct {
	URL    string `json:"url,omitempty"`
	Data   string `json:"data,omitempty"`
	Format string `json:"format,omitempty"`
}

// Response 是一次补全结果。ToolCalls 为模型本轮发起的工具调用（可与 Text 并存）。
type Response struct {
	Text       string
	ToolCalls  []ToolCall
	Model      string // 实际服务的模型
	Provider   string
	Usage      Usage
	Latency    time.Duration
	RetryCount int // 本次成功前重试次数（9.2 记账）
}

// Client 是统一 LLM 客户端接口。旧 llmpool.Pool 可经适配器实现此接口复用故障转移。
type Client interface {
	Complete(ctx context.Context, req Request) (Response, error)
}

// ProviderConfig 描述一个供应商/网关端点（V4.0 8.1/8.4：官方/中转站/
// 本地/企业网关均可，不硬编码官方域名）。APIKeyEnv 只存环境变量名，永不存真实密钥。
type ProviderConfig struct {
	Name      string // 唯一名，如 openai-main / anthropic / local-gateway
	Kind      string // openai | anthropic | gemini | ollama | azure | custom
	BaseURL   string // 如 https://api.openai.com/v1（网关填网关地址）
	APIKeyEnv string // 环境变量名；为空表示无鉴权（本地网关）
	Timeout   time.Duration
	// APIPath 自定义 API 路径，空用协议默认值（openai /chat/completions、
	// anthropic /v1/messages（BaseURL 以 /v1 结尾时 /messages）、gemini /models/{model}:generateContent，
	// gemini 路径中可用 {model} 占位）。
	APIPath string
	// CustomHeaders 自定义请求头（含自定义认证头）。协议鉴权头在密钥
	// 非空时覆盖同名自定义头；无密钥时自定义认证头原样生效。
	CustomHeaders map[string]string
	// AuthHeader/AuthPrefix/NoAuth 协议鉴权声明（第五轮 M3 插件真
	// 协议）：AuthHeader 非空时用该头名+前缀发密钥，覆盖协议默认
	// （Authorization Bearer / x-api-key / x-goog-api-key）；
	// NoAuth 时不发鉴权头（本地网关或靠 CustomHeaders 鉴权）。
	AuthHeader    string
	AuthPrefix    string
	NoAuth        bool
	MaxRetries    int // 瞬时错误重试上限（永久错误不重试，8.8）
	MaxConcurrent int // 并发上限，<=0 不限
	// Mapping 第十二轮 H3：custom 异构协议声明式映射
	// （kind=custom 时必填；ollama/azure 预设可被覆盖）。
	Mapping *ProviderMappingSpec
}

// HTTPAdapter 是 Provider Adapter：把统一 Request 翻译为 OpenAI 兼容、
// Anthropic 或 Gemini 协议（翻译层见 stream.go，与流式共用）。
type HTTPAdapter struct {
	cfg    ProviderConfig
	client *http.Client
	sem    chan struct{}
}

func NewHTTPAdapter(cfg ProviderConfig) (*HTTPAdapter, error) {
	if cfg.Name == "" || cfg.BaseURL == "" {
		return nil, errors.New("next: provider name/base_url 必填")
	}
	if cfg.Kind != "openai" && cfg.Kind != "anthropic" && cfg.Kind != "gemini" {
		return nil, fmt.Errorf("next: 不支持的 provider kind %q", cfg.Kind)
	}
	// Timeout/MaxConcurrent 仅保留配置兼容；不设内部超时或并发门。
	a := &HTTPAdapter{cfg: cfg, client: providerHTTPClient(0)}
	return a, nil
}

func (a *HTTPAdapter) Name() string { return a.cfg.Name }

// apiKey 解析 APIKeyEnv 引用：裸名/env:NAME 读环境变量，
// keyring:NAME 读 OS 系统密钥库（9.1）。只进请求头不落日志。
func (a *HTTPAdapter) apiKey() string {
	return resolveSecretRefValue(context.Background(), a.cfg.APIKeyEnv)
}

// Complete 实现 Client。带 Tools 时三协议均下发工具声明并解析返回的工具调用。
func (a *HTTPAdapter) Complete(ctx context.Context, req Request) (Response, error) {
	return a.completeWithRetry(ctx, req, func(ctx context.Context) (Response, error) {
		return a.completeOnce(ctx, req)
	})
}

func (a *HTTPAdapter) completeOnce(ctx context.Context, req Request) (Response, error) {
	if err := validateAudioInputs(a.cfg.Kind, req.Audios); err != nil {
		return Response{}, err
	}
	start := time.Now()
	url, headers, body := a.wireRequest(req, false)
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
	data, truncated, err := readProviderResponse(resp.Body)
	if err != nil {
		return Response{}, fmt.Errorf("next: provider %s 响应读取失败: %w", a.cfg.Name, err)
	}
	if resp.StatusCode/100 != 2 {
		// 错误体可能回显请求信息，保留有界前缀并抹掉密钥（见 httpError）。
		return Response{}, a.httpError(resp.StatusCode, providerErrorBody(data, truncated))
	}
	if truncated {
		return Response{}, providerResponseTooLargeError(a.cfg.Name)
	}
	out := Response{Model: req.Model, Provider: a.cfg.Name, Latency: time.Since(start)}
	if err := parseCompleteResponse(a.cfg.Kind, data, &out); err != nil {
		return Response{}, err
	}
	return out, nil
}

func truncate(s string, _ int) string { return s }

// FuncClient 把函数适配为 Client（测试与旧 llmpool 桥接用）。
type FuncClient func(ctx context.Context, req Request) (Response, error)

func (f FuncClient) Complete(ctx context.Context, req Request) (Response, error) { return f(ctx, req) }
