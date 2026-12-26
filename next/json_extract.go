package next

import "strings"

// extractJSONText 从 LLM 输出中提取首个完整 JSON 值（对象或数组）。
// 思考型模型常输出前言/代码围栏/结语，旧解析只剥首尾围栏，
// 带前言即整体失败并规则降级。此处定位首个 {/[ 后做字符串感知
// 的平衡扫描，取完整片段；找不到返回原文（让调用方报错带上下文）。
func extractJSONText(s string) string {
	start := -1
	for i := 0; i < len(s); i++ {
		if s[i] == '{' || s[i] == '[' {
			start = i
			break
		}
	}
	if start < 0 {
		return strings.TrimSpace(s)
	}
	depth := 0
	inStr := false
	esc := false
	for i := start; i < len(s); i++ {
		c := s[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{', '[':
			depth++
		case '}', ']':
			depth--
			if depth == 0 {
				return s[start : i+1]
			}
		}
	}
	return strings.TrimSpace(s[start:])
}
