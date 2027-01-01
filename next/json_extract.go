package next

import (
	"encoding/json"
	"strings"
)

// extractJSONText 从 LLM 输出中提取首个完整 JSON 值（对象或数组）。
// 思考型模型常输出前言/代码围栏/结语，旧解析只剥首尾围栏，
// 带前言即整体失败并规则降级。此处定位首个 {/[ 后做字符串感知
// 的平衡扫描，取完整片段；找不到返回原文（让调用方报错带上下文）。
// 前言里的 [说明]、{草稿} 等普通文字不是 JSON，必须跳过并继续找后面的值。
func extractJSONText(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] != '{' && s[i] != '[' {
			continue
		}
		if end, ok := balancedJSONEnd(s, i); ok {
			fragment := s[i:end]
			if json.Valid([]byte(fragment)) {
				return fragment
			}
		}
	}
	return strings.TrimSpace(s)
}

// balancedJSONEnd 从 start 处的 {/[ 做字符串感知的括号匹配，返回闭合后的下标。
func balancedJSONEnd(s string, start int) (int, bool) {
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
				return i + 1, true
			}
		}
	}
	return 0, false
}
