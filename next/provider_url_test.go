package next

import "testing"

// 模型接入镜像配置在管理中心连接测试 404 的回归：
// BaseURL 约定与旧系统一致时拼出的完整路径必须正确。
func TestNormalizeProviderBasePath(t *testing.T) {
	cases := []struct {
		kind, base, path, want string
	}{
		// anthropic：旧系统拼 /v1/messages
		{"anthropic", "https://api.deepseek.com/anthropic", "", "https://api.deepseek.com/anthropic/v1/messages"},
		{"anthropic", "https://api.anthropic.com", "", "https://api.anthropic.com/v1/messages"},
		{"anthropic", "https://api.anthropic.com/v1", "", "https://api.anthropic.com/v1/messages"},
		{"anthropic", "https://relay.example.com/v1/messages", "", "https://relay.example.com/v1/messages"},
		{"anthropic", "https://relay.example.com/anthropic/", "", "https://relay.example.com/anthropic/v1/messages"},
		// openai：/v1 保留、完整端点不重复
		{"openai", "https://api.deepseek.com/v1", "", "https://api.deepseek.com/v1/chat/completions"},
		{"openai", "https://api.deepseek.com", "", "https://api.deepseek.com/chat/completions"},
		{"openai", "https://relay.example.com/v1/chat/completions", "", "https://relay.example.com/v1/chat/completions"},
		{"openai", "https://relay.example.com/v1/responses", "", "https://relay.example.com/v1/chat/completions"},
		{"openai", "https://relay.example.com/v1", "/chat/completions", "https://relay.example.com/v1/chat/completions"},
		{"openai", "https://relay.example.com/v1/chat/completions", "/chat/completions", "https://relay.example.com/v1/chat/completions"},
		// gemini：补版本段、剥完整端点
		{"gemini", "https://generativelanguage.googleapis.com", "", "https://generativelanguage.googleapis.com/v1beta"},
		{"gemini", "https://generativelanguage.googleapis.com/v1beta", "", "https://generativelanguage.googleapis.com/v1beta"},
		{"gemini", "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-pro:generateContent", "", "https://generativelanguage.googleapis.com/v1beta"},
	}
	for _, c := range cases {
		base, path := normalizeProviderBasePath(c.kind, c.base, c.path)
		if got := base + path; got != c.want {
			t.Errorf("%s %q path=%q: got %q want %q", c.kind, c.base, c.path, got, c.want)
		}
	}
}
