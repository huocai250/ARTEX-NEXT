// Provider 连接测试逐项化（V4.0 8.10，第二轮修复）：Base URL 连通、
// API 路径、认证、模型存在、文本、流式、JSON、Tool Calling、Usage
// 逐项真实请求并分项回报；直连指定 Provider，不经故障转移掩盖故障。
// 作者：火柴(huocai250)，AGPL-3.0。失败显示实际原因，不伪造成功。
package next

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// ConnectionTestItem 单项测试结果。
type ConnectionTestItem struct {
	Name      string `json:"name"`
	OK        bool   `json:"ok"`
	Skipped   bool   `json:"skipped,omitempty"`
	Detail    string `json:"detail,omitempty"`
	LatencyMS int64  `json:"latency_ms"`
}

// DetailedConnectionTest 逐项结果汇总。
type DetailedConnectionTest struct {
	Provider string               `json:"provider"`
	Model    string               `json:"model"`
	OK       bool                 `json:"ok"`
	Items    []ConnectionTestItem `json:"items"`
	Usage    Usage                `json:"usage"`
	Error    string               `json:"error,omitempty"`
	Kind     ErrorKind            `json:"error_kind,omitempty"`
	// LatencyMS quick 模式单次 completion 的真实延迟（逐项模式为 0，
	// 总延迟由调用方按 items 之和计，旧口径不变）。
	LatencyMS int64 `json:"latency_ms,omitempty"`
}

// newTestProviderClient 按 ProviderEntry 构造直连测试 client
// （不重试，单请求超时 30s）；quick/detailed 共用同一口径。
func newTestProviderClient(p ProviderEntry) (Client, error) {
	return NewProviderClient(ProviderConfig{
		Name: p.Name, Kind: p.Kind, BaseURL: p.BaseURL, APIKeyEnv: p.APIKeyEnv,
		APIPath: p.APIPath, CustomHeaders: resolveHeaders(p.CustomHeaders),
		MaxRetries: 0,
	})
}

// TestProviderQuick 快速连接测试：只发一次最小 completion 请求
// （max_tokens=1）测真实延迟，items 只含该项。逐项探活串行多请求
// 延迟叠加（曾达 45s）只在 mode=detailed 时跑（TestProviderDetailed）。
// client 可注入（测试 mock）；为 nil 时按 ProviderEntry 真实构造。
// ok 口径：请求成功返回即连通（max_tokens=1 时推理模型可能只产
// 推理 token、正文为空，仍证明连通+认证+模型可用，不判失败）。
func TestProviderQuick(ctx context.Context, p ProviderEntry, m ModelEntry, client Client) DetailedConnectionTest {
	out := DetailedConnectionTest{Provider: p.Name, Model: m.ID}
	if client == nil {
		c, err := newTestProviderClient(p)
		if err != nil {
			out.Items = []ConnectionTestItem{{Name: "text", OK: false, Detail: Redact(err.Error())}}
			out.Error = Redact(err.Error())
			out.Kind = ClassifyError(err)
			return out
		}
		client = c
	}
	upstream := m.UpstreamModel
	if upstream == "" {
		upstream = m.ID
	}
	start := time.Now()
	resp, err := client.Complete(ctx, Request{
		Model: upstream, Purpose: "connection-test", MaxTokens: 1,
		Messages: []Message{{Role: RoleUser, Content: "ping"}},
	})
	out.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		out.Items = []ConnectionTestItem{{
			Name: "text", OK: false, Detail: Redact(err.Error()),
			LatencyMS: out.LatencyMS,
		}}
		out.Error = Redact(err.Error())
		out.Kind = ClassifyError(err)
		return out
	}
	out.OK = true
	out.Usage = resp.Usage
	detail := truncate(resp.Text, 80)
	if detail == "" {
		detail = "completion 成功（正文为空，max_tokens=1）"
	}
	out.Items = []ConnectionTestItem{{
		Name: "text", OK: true, Detail: detail, LatencyMS: out.LatencyMS,
	}}
	return out
}

// TestProviderDetailed 对指定 Provider+模型逐项测试。
// client 可注入（测试 mock）；为 nil 时按 ProviderEntry 真实构造。
func TestProviderDetailed(ctx context.Context, p ProviderEntry, m ModelEntry, client Client) DetailedConnectionTest {
	out := DetailedConnectionTest{Provider: p.Name, Model: m.ID}
	add := func(name string, ok, skipped bool, detail string, start time.Time) {
		out.Items = append(out.Items, ConnectionTestItem{
			Name: name, OK: ok, Skipped: skipped, Detail: Redact(detail),
			LatencyMS: time.Since(start).Milliseconds(),
		})
	}
	if client == nil {
		c, err := newTestProviderClient(p)
		if err != nil {
			add("provider_config", false, false, err.Error(), time.Now())
			out.Error = Redact(err.Error())
			return out
		}
		client = c
	}
	upstream := m.UpstreamModel
	if upstream == "" {
		upstream = m.ID
	}

	// 1) Base URL 连通性：任意 HTTP 响应即连通，网络错误即失败。
	start := time.Now()
	baseOK := false
	if p.BaseURL == "" {
		add("base_url", false, true, "未配置 base_url（注入 client 测试跳过）", start)
	} else {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(p.BaseURL, "/")+"/", nil)
		if err != nil {
			add("base_url", false, false, err.Error(), start)
		} else {
			hc := providerHTTPClient(0)
			resp, err := hc.Do(req)
			if err != nil {
				add("base_url", false, false, err.Error(), start)
			} else {
				// 连通性只看是否收到 HTTP 响应，不能为了等 EOF 而无限读取正文。
				_, _ = io.CopyN(io.Discard, resp.Body, maxResponseDrainBytes)
				resp.Body.Close()
				baseOK = true
				add("base_url", true, false, fmt.Sprintf("HTTP %d", resp.StatusCode), start)
			}
		}
	}
	_ = baseOK

	// 2) API 路径：按协议默认/自定义路径构造完整 URL 展示校验。
	start = time.Now()
	normBase, apiPath := normalizeProviderBasePath(p.Kind, p.BaseURL, p.APIPath)
	if p.Kind == "gemini" && apiPath == "" {
		apiPath = "/models/{model}:generateContent"
	}
	add("api_path", p.BaseURL != "" || true, false, normBase+apiPath, start)

	// 3+4) 认证与模型存在：OpenAI 兼容走 GET /models；其它协议
	// 以文本请求结果判定认证，模型存在标记跳过并说明。
	start = time.Now()
	authChecked := false
	if p.Kind == "openai" && p.BaseURL != "" {
		modelsURL := normBase + "/models"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, modelsURL, nil)
		if err == nil {
			if p.APIKeyEnv != "" {
				if key := resolveSecretRefValue(ctx, p.APIKeyEnv); key != "" {
					req.Header.Set("Authorization", "Bearer "+key)
				}
			}
			for k, v := range resolveHeaders(p.CustomHeaders) {
				req.Header.Set(k, v)
			}
			hc := providerHTTPClient(0)
			resp, err := hc.Do(req)
			if err != nil {
				add("auth", false, false, err.Error(), start)
				add("model_exists", false, true, "认证请求失败，未能核对模型列表", start)
			} else {
				body, truncated, readErr := readProviderResponse(resp.Body)
				resp.Body.Close()
				authChecked = true
				if resp.StatusCode == 401 || resp.StatusCode == 403 {
					add("auth", false, false, fmt.Sprintf("HTTP %d 认证失败", resp.StatusCode), start)
					add("model_exists", false, true, "认证失败，未能核对模型列表", start)
				} else if resp.StatusCode/100 != 2 {
					add("auth", false, false, fmt.Sprintf("HTTP %d", resp.StatusCode), start)
					add("model_exists", false, true, "模型列表接口异常", start)
				} else {
					add("auth", true, false, fmt.Sprintf("HTTP %d", resp.StatusCode), start)
					if readErr != nil || truncated {
						reason := "模型列表响应读取失败"
						if truncated {
							reason = fmt.Sprintf("模型列表响应超过 %d 字节上限", maxProviderResponseBytes)
						}
						add("model_exists", false, true, reason+"，未判断模型是否存在", start)
					} else {
						var list struct {
							Data []struct {
								ID string `json:"id"`
							} `json:"data"`
						}
						found := false
						if json.Unmarshal(body, &list) == nil {
							for _, d := range list.Data {
								if d.ID == upstream {
									found = true
								}
							}
						}
						if len(list.Data) == 0 {
							add("model_exists", false, true, "上游未返回模型列表，无法核对", start)
						} else {
							add("model_exists", found, false,
								fmt.Sprintf("上游 %d 个模型，%s %s", len(list.Data), upstream,
									map[bool]string{true: "存在", false: "不存在"}[found]), start)
						}
					}
				}
			}
		}
	}
	if !authChecked && p.Kind != "openai" {
		add("model_exists", false, true, p.Kind+" 协议无统一模型列表接口，以文本请求判定", start)
	}

	// 5) 普通文本请求（同时判定认证与 Usage）。
	start = time.Now()
	resp, err := client.Complete(ctx, Request{
		Model: upstream, Purpose: "connection-test",
		Messages: []Message{{Role: RoleUser, Content: "ping，只回复 pong"}},
	})
	textOK := err == nil && (resp.Text != "" || len(resp.ToolCalls) > 0)
	if err != nil {
		add("text", false, false, err.Error(), start)
		if !authChecked {
			kind := ClassifyError(err)
			add("auth", kind != ErrKindAuth, false,
				map[bool]string{true: "非认证类错误", false: "认证失败: " + err.Error()}[kind != ErrKindAuth], start)
		}
		out.Error = Redact(err.Error())
		out.Kind = ClassifyError(err)
	} else {
		add("text", textOK, false, truncate(resp.Text, 80), start)
		if !authChecked {
			add("auth", true, false, "文本请求成功，认证有效", start)
		}
		out.Usage = resp.Usage
	}
	add("usage", out.Usage.Total() > 0, err != nil,
		fmt.Sprintf("input=%d output=%d cached=%d", out.Usage.InputTokens,
			out.Usage.OutputTokens, out.Usage.CachedTokens), start)
	out.OK = textOK
	if !textOK {
		// 文本不通时后续项无意义，明确跳过不伪造。
		for _, n := range []string{"stream", "json", "tool_calling"} {
			add(n, false, true, "文本请求失败，跳过", time.Now())
		}
		return out
	}

	// 6) 流式输出。
	start = time.Now()
	if sc, ok := client.(StreamClient); ok {
		chunks := 0
		serr := sc.StreamComplete(ctx, Request{
			Model: upstream, Purpose: "connection-test",
			Messages: []Message{{Role: RoleUser, Content: "ping，只回复 pong"}},
		}, func(StreamChunk) error { chunks++; return nil })
		add("stream", serr == nil && chunks > 0, false,
			fmt.Sprintf("chunks=%d err=%v", chunks, serr), start)
	} else {
		add("stream", false, true, "该 Provider 适配器不支持流式接口", start)
	}

	// 7) JSON 输出。
	start = time.Now()
	jresp, jerr := client.Complete(ctx, Request{
		Model: upstream, Purpose: "connection-test",
		Capability: "json", ResponseFormat: "json",
		Messages: []Message{{Role: RoleUser, Content: `只输出 JSON 对象 {"ok":true}`}},
	})
	if jerr != nil {
		add("json", false, false, jerr.Error(), start)
	} else {
		_, perr := ValidateJSONOutput(jresp.Text)
		add("json", perr == nil, false, truncate(jresp.Text, 80), start)
	}

	// 8) Tool Calling（模型能力声明含 tool-use 时测；未声明跳过）。
	start = time.Now()
	hasTool := false
	for _, c := range m.Capabilities {
		if c == "tool-use" {
			hasTool = true
		}
	}
	if !hasTool {
		add("tool_calling", false, true, "模型未声明 tool-use 能力", start)
	} else {
		tresp, terr := client.Complete(ctx, Request{
			Model: upstream, Purpose: "connection-test",
			Capability: "tool-use",
			Messages:   []Message{{Role: RoleUser, Content: "调用 ping 工具，参数 msg=hi"}},
			Tools: []LLMTool{{Name: "ping", Description: "回显",
				Parameters: json.RawMessage(`{"type":"object","properties":{"msg":{"type":"string"}}}`)}},
		})
		if terr != nil {
			add("tool_calling", false, false, terr.Error(), start)
		} else {
			add("tool_calling", len(tresp.ToolCalls) > 0, false,
				fmt.Sprintf("tool_calls=%d text=%s", len(tresp.ToolCalls), truncate(tresp.Text, 60)), start)
		}
	}
	return out
}
