package llmcore

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// 同一逻辑用量（输入总量 150 = 普通 100 + 缓存读 40 + 缓存写 10，
// 输出 20）经各协议 wire 字段构造，必须得到同一统一口径。
func TestUsageConstructorsConverge(t *testing.T) {
	want := Usage{InputTokens: 150, OutputTokens: 20, CacheReadTokens: 40, CacheWriteTokens: 10}
	cases := map[string]Usage{
		"anthropic三桶合并":    FromAnthropic(100, 20, 40, 10),
		"openai chat总量+子集": FromOpenAIChat(150, 20, 40, 10),
		"直接总量构造":           NewUsage(150, 20, 40, 10),
	}
	for name, got := range cases {
		if got != want {
			t.Errorf("%s: got %+v, want %+v", name, got, want)
		}
		if got.Total() != 170 {
			t.Errorf("%s: Total=%d, want 170（缓存子集不得重复计）", name, got.Total())
		}
	}
	// Responses 不报缓存写入；Gemini 输出含思考、输入含缓存读子集。
	if got := FromOpenAIResponses(150, 20, 40); got != (Usage{InputTokens: 150, OutputTokens: 20, CacheReadTokens: 40}) {
		t.Errorf("responses: got %+v", got)
	}
	if got := FromGemini(150, 8, 12, 40); got != (Usage{InputTokens: 150, OutputTokens: 20, CacheReadTokens: 40}) {
		t.Errorf("gemini 思考应计入输出: got %+v", got)
	}
	if !(Usage{}).IsZero() || want.IsZero() {
		t.Error("IsZero 判定错误")
	}
	sum := Usage{InputTokens: 10, OutputTokens: 1, CacheReadTokens: 4}.Plus(
		Usage{InputTokens: 5, OutputTokens: 2, CacheWriteTokens: 3})
	if sum != (Usage{InputTokens: 15, OutputTokens: 3, CacheReadTokens: 4, CacheWriteTokens: 3}) {
		t.Errorf("Plus: got %+v", sum)
	}
	acc := Usage{InputTokens: 10}
	acc.Add(Usage{InputTokens: 5, OutputTokens: 2})
	if acc != (Usage{InputTokens: 15, OutputTokens: 2}) {
		t.Errorf("Add: got %+v", acc)
	}
}

// Buckets 钳制与抽取前 next.ModelInfo.Cost 内联逻辑逐条一致，
// 含子集超总量、负数、负输入等畸形上游数据。
func TestUsageBucketsClamp(t *testing.T) {
	cases := []struct {
		u                      Usage
		plain, read, writeWant int
	}{
		{Usage{InputTokens: 150, CacheReadTokens: 40, CacheWriteTokens: 10}, 100, 40, 10},
		{Usage{InputTokens: 100, CacheReadTokens: 140, CacheWriteTokens: 10}, 0, 100, 0},
		{Usage{InputTokens: 100, CacheReadTokens: 60, CacheWriteTokens: 80}, 0, 60, 40},
		{Usage{InputTokens: 100, CacheReadTokens: -5, CacheWriteTokens: -1}, 100, 0, 0},
		{Usage{InputTokens: 0, CacheReadTokens: 40}, 0, 0, 0},
		{Usage{InputTokens: -10, CacheReadTokens: 40, CacheWriteTokens: 10}, -10, 0, 0},
	}
	for _, c := range cases {
		plain, read, write := c.u.Buckets()
		if plain != c.plain || read != c.read || write != c.writeWant {
			t.Errorf("%+v: buckets=(%d,%d,%d), want (%d,%d,%d)",
				c.u, plain, read, write, c.plain, c.read, c.writeWant)
		}
	}
}

func TestClassifyTable(t *testing.T) {
	cases := []struct {
		msg  string
		want ErrorKind
	}{
		{"next: provider x HTTP 401: bad key", ErrKindAuth},
		{"HTTP 403 forbidden", ErrKindAuth},
		{"unauthorized", ErrKindAuth},
		{"next: provider x HTTP 429: slow down", ErrKindRateLimit},
		{"rate_limit_exceeded", ErrKindRateLimit},
		{"request timeout", ErrKindTimeout},
		{"context deadline exceeded", ErrKindTimeout},
		{"HTTP 404: model not found", ErrKindModelAbsent},
		{"next: provider x HTTP 400: bad", ErrKindBadRequest},
		{"next: provider x HTTP 404: nope", ErrKindBadRequest},
		{"next: provider x HTTP 405: nope", ErrKindBadRequest},
		{"next: provider x HTTP 409: nope", ErrKindBadRequest},
		{"next: provider x HTTP 413: too big", ErrKindBadRequest},
		{"next: provider x HTTP 422: invalid", ErrKindBadRequest},
		{"next: 未声明图片映射", ErrKindBadRequest},
		{"context length exceeded", ErrKindBadRequest},
		{"next: provider x HTTP 503: down", ErrKindUnavailable},
		{"next: provider x HTTP 500: boom", ErrKindUnavailable},
		{"dial tcp: connection reset by peer", ErrKindUnavailable},
		{"something entirely unexpected", ErrKindUnknown},
		// 判定顺序：401 先于额度/限流文本，429 先于 bad_request 子串。
		{"status 401: insufficient_quota", ErrKindAuth},
		{"HTTP 429: invalid request, slow down", ErrKindRateLimit},
	}
	for _, c := range cases {
		if got := Classify(errors.New(c.msg)); got != c.want {
			t.Errorf("Classify(%q)=%q, want %q", c.msg, got, c.want)
		}
	}
	if Classify(nil) != "" {
		t.Error("Classify(nil) 应为空")
	}
	for k, want := range map[ErrorKind]bool{
		ErrKindAuth: false, ErrKindModelAbsent: false, ErrKindBadRequest: false,
		ErrKindRateLimit: true, ErrKindTimeout: true, ErrKindUnavailable: true,
		ErrKindBadResponse: true, ErrKindUnknown: true,
	} {
		if Retryable(k) != want {
			t.Errorf("Retryable(%q)=%v, want %v", k, Retryable(k), want)
		}
	}
}

// 额度耗尽识别的完整正/负例在 agent/provider_quota_test.go 锁定；
// 这里钉住与分类/策略的交叉点：普通限流不是额度耗尽，
// 认证/5xx 夹带额度文本也不是。
func TestQuotaExhaustedCrossPoints(t *testing.T) {
	for _, msg := range []string{
		`{"error":{"code":"insufficient_quota"}}`,
		"status 402: payment required",
		"账户余额不足，请充值",
	} {
		if !IsQuotaExhaustedMessage(msg) || !IsQuotaExhausted(errors.New(msg)) {
			t.Errorf("应识别额度耗尽: %q", msg)
		}
	}
	for _, msg := range []string{
		"status 429: rate limit exceeded",
		"quota exceeded for quota metric GenerateRequestsPerMinute",
		"status 401: insufficient_quota",
		"status=503: insufficient_quota",
	} {
		if IsQuotaExhaustedMessage(msg) {
			t.Errorf("不应识别额度耗尽: %q", msg)
		}
	}
	if IsQuotaExhausted(nil) {
		t.Error("IsQuotaExhausted(nil) 应为 false")
	}
}

// 三栈策略判定表并排钉住：同一错误在 next 重试、llmpool 故障转移/
// 硬失败、task_llm 流重放、gemini 建连重试下的既有结论与刻意差异。
func TestPolicyTables(t *testing.T) {
	ctx := context.Background()
	type want struct {
		retryable, failover, hard, streamRetry bool
	}
	cases := []struct {
		msg string
		w   want
	}{
		// 400：三栈都不重试/不转移（请求本身的问题）。
		{"anthropic: status 400: bad request", want{false, false, false, false}},
		// 401：next 不重试、task_llm 不重放，但 llmpool 切 profile 且硬熔断。
		{"anthropic: status 401: bad key", want{false, true, true, false}},
		// 402 额度：切 profile 硬熔断，同 provider 不重放；
		// next 分类为 unknown 故 Retryable=true（既有行为，额度靠
		// QuotaExhausted 单独识别，不在本表抹平）。
		{"openai: status 402: insufficient_quota", want{true, true, true, false}},
		// 404：llmpool 切+硬熔断，task_llm 不重放；
		// next 需 "HTTP 404" 形才归 bad_request，"status 404" 形归 unknown。
		{"anthropic: status 404: nope", want{true, true, true, false}},
		// next 形错误无 "status NNN"，llmpool/task_llm 按无状态码
		// 传输失败处理（既有行为：这两栈的输入本就是 norma 形错误）。
		{"next: provider x HTTP 404: nope", want{false, true, false, true}},
		// 408/429/5xx：瞬时，三栈都允许重试或转移，非硬失败。
		{"openai: status 408: timeout", want{true, true, false, true}},
		{"openai: status 429: rate limit exceeded", want{true, true, false, true}},
		{"openai: status 503: overloaded", want{true, true, false, true}},
		// 无状态码传输失败：llmpool 转移、task_llm 重放、next 可重试。
		{"dial tcp: connection reset by peer", want{true, true, false, true}},
		// 上下文过长：next/task_llm 不重试；llmpool 无状态码仍转移
		// （既有行为：靠成员窗口过滤预防，见 llmpool.order）。
		{"context length exceeded", want{false, true, false, false}},
		{"anthropic: status 413: request too long", want{false, false, false, false}},
	}
	for _, c := range cases {
		err := errors.New(c.msg)
		f := Analyze(ctx, err)
		got := want{f.Retryable, f.Failover, f.Hard, f.StreamRetry}
		if got != c.w {
			t.Errorf("%q: policies=%+v, want %+v (failure=%+v)", c.msg, got, c.w, f)
		}
	}
	// 取消：llmpool 永不转移。
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if ShouldFailover(canceled, errors.New("openai: status 503: x")) {
		t.Error("ctx 已取消不应故障转移")
	}
	if ShouldFailover(ctx, context.Canceled) || ShouldFailover(ctx, nil) {
		t.Error("取消/nil 不应故障转移")
	}
	if StreamRetryable(nil) || IsHardFailure(nil) || StatusCode(nil) != 0 {
		t.Error("nil 错误判定应为零值")
	}
	if f := Analyze(ctx, nil); f != (Failure{}) {
		t.Errorf("Analyze(nil)=%+v, want 零值", f)
	}
	// gemini 建连重试状态集。
	for code, wantRetry := range map[int]bool{
		400: false, 401: false, 403: false, 404: false, 408: true,
		422: false, 429: true, 500: true, 501: false, 502: true,
		503: true, 504: true,
	} {
		if RetryableHTTPStatus(code) != wantRetry {
			t.Errorf("RetryableHTTPStatus(%d)=%v, want %v", code, RetryableHTTPStatus(code), wantRetry)
		}
	}
	// StatusCode 只认 norma 的 "status NNN" 形（与 llmpool 原正则一致）。
	if StatusCode(fmt.Errorf("openai: status 429: x")) != 429 {
		t.Error("StatusCode 应提取 status 429")
	}
	if StatusCode(errors.New("next: provider x HTTP 429: x")) != 0 {
		t.Error("StatusCode 不应扩大到 HTTP 形（保持 llmpool 判定不变）")
	}
}
