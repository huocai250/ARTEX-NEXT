// 第十二轮修复 H2：异构 Provider 能力不静默丢弃。
// 作者：火柴(huocai250)，AGPL-3.0。
// azure（OpenAI 形态）/ollama（原生形态）完整下发并解析
// tool_calls（含历史回填）、images、ResponseFormat、TopP；
// custom 声明式映射未声明对应字段时明确拒绝（不静默丢）。
// Complete 按 MaxRetries 重试（瞬时错误退避、RetryCount
// 回告），StreamComplete 同受 MaxConcurrent 并发门约束，
// 首 chunk 前失败可重试、已下发后不重试（防重复输出）。
package next

import (
	"encoding/json"
	"fmt"
	"strings"
)

// parseToolCallsValue 解析异构响应 tool_calls 数组，兼容
// OpenAI 形态 {id,function:{name,arguments:"{...}"}} 与
// Ollama 形态 {function:{name,arguments:{...}}}。
func parseToolCallsValue(v any) []ToolCall {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	var out []ToolCall
	for i, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		tc := ToolCall{}
		if id, ok := m["id"].(string); ok {
			tc.ID = id
		}
		fn, _ := m["function"].(map[string]any)
		if fn == nil {
			fn = m // 平铺形态 {name, arguments}
		}
		if name, ok := fn["name"].(string); ok {
			tc.Name = name
		}
		switch args := fn["arguments"].(type) {
		case string:
			if strings.TrimSpace(args) != "" {
				tc.Arguments = json.RawMessage(args)
			}
		case map[string]any:
			if raw, err := json.Marshal(args); err == nil {
				tc.Arguments = raw
			}
		case nil:
		default:
			if raw, err := json.Marshal(args); err == nil {
				tc.Arguments = raw
			}
		}
		if tc.Name == "" {
			continue
		}
		if tc.ID == "" {
			tc.ID = fmt.Sprintf("call-%d", i)
		}
		if len(tc.Arguments) == 0 {
			tc.Arguments = json.RawMessage("{}")
		}
		out = append(out, tc)
	}
	return out
}

// toolCallsFromPath 按映射路径从响应 JSON 取 tool_calls。
func toolCallsFromPath(v any, path string) []ToolCall {
	if path == "" {
		return nil
	}
	got, ok := jsonPath(v, path)
	if !ok {
		return nil
	}
	return parseToolCallsValue(got)
}

// responseFormatValue ResponseFormat 统一值：
// "json" 或 "json-schema:<schema-json>"。
func responseFormatSchema(rf string) (schema any, isSchema bool, err error) {
	if strings.HasPrefix(rf, "json-schema:") {
		raw := strings.TrimPrefix(rf, "json-schema:")
		var v any
		if err := json.Unmarshal([]byte(raw), &v); err != nil {
			return nil, true, fmt.Errorf("next: ResponseFormat json-schema 无效: %w", err)
		}
		return v, true, nil
	}
	return nil, false, nil
}

// imageBase64 图片 data URI 取 base64 原文（ollama images
// 只接受 base64；http URL 明确拒绝不静默丢）。
func imageBase64(img string) (string, error) {
	if strings.HasPrefix(img, "data:") {
		if i := strings.Index(img, ","); i >= 0 {
			return img[i+1:], nil
		}
		return "", fmt.Errorf("next: 图片 data URI 无效")
	}
	if strings.HasPrefix(img, "http://") || strings.HasPrefix(img, "https://") {
		return "", fmt.Errorf("next: ollama 图片只接受 base64/data URI，URL 图片拒绝静默丢失")
	}
	return img, nil // 裸 base64
}
