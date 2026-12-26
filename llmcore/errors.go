package llmcore

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
)

// ErrorKind 是统一错误类别（字符串值与抽取前 next.ErrorKind 一致，
// 已落库/已展示的 "error:<kind>" 状态串不变）。
type ErrorKind string

const (
	ErrKindAuth        ErrorKind = "auth"
	ErrKindRateLimit   ErrorKind = "rate_limit"
	ErrKindTimeout     ErrorKind = "timeout"
	ErrKindUnavailable ErrorKind = "unavailable"
	ErrKindBadResponse ErrorKind = "bad_response"
	ErrKindModelAbsent ErrorKind = "model_not_found"
	ErrKindBadRequest  ErrorKind = "bad_request"
	ErrKindUnknown     ErrorKind = "unknown"
)

// Classify 按错误文本映射类别，决定重试/切换策略。
// 逐条沿用抽取前 next.ClassifyError 的判定顺序与子串集合（含
// 第十三轮 M4 的永久错误扩围：400/404/405/409/413/422 等客户端
// 错误、本地校验/能力未声明/映射无效重试结果不变，归 bad_request
// 不重试），三栈共用同一分类，不改变任何一栈的既有判定。
//
// 注意：额度耗尽（insufficient_quota 等）不在本分类里单列——
// 它与普通 429 的处置在 agent 栈是「切 profile」而非「重试/熔断」，
// 由 IsQuotaExhaustedMessage 单独识别（见 Analyze.QuotaExhausted）。
func Classify(err error) ErrorKind {
	if err == nil {
		return ""
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "401") || strings.Contains(s, "403") || strings.Contains(s, "unauthorized"):
		return ErrKindAuth
	case strings.Contains(s, "429") || strings.Contains(s, "rate limit") ||
		strings.Contains(s, "rate_limit"):
		return ErrKindRateLimit
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline"):
		return ErrKindTimeout
	case strings.Contains(s, "404") && strings.Contains(s, "model"):
		return ErrKindModelAbsent
	case strings.Contains(s, "http 400") || strings.Contains(s, "http 404") ||
		strings.Contains(s, "http 405") || strings.Contains(s, "http 409") ||
		strings.Contains(s, "http 413") || strings.Contains(s, "http 422") ||
		strings.Contains(s, "bad request") || strings.Contains(s, "invalid") ||
		strings.Contains(s, "未声明") || strings.Contains(s, "不支持") ||
		strings.Contains(s, "拒绝静默") || strings.Contains(s, "无效") ||
		strings.Contains(s, "必填") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "too long"):
		return ErrKindBadRequest
	case strings.Contains(s, "502") || strings.Contains(s, "503") ||
		strings.Contains(s, "504") || strings.Contains(s, "connection") ||
		strings.Contains(s, "http 500") || strings.Contains(s, "http 502") ||
		strings.Contains(s, "http 503"):
		return ErrKindUnavailable
	default:
		return ErrKindUnknown
	}
}

// Retryable 判断该类别是否值得在同一 provider 上重试（next 栈口径：
// 认证/模型不存在/请求错误为永久错误，不重试；限流/超时/不可用/
// 未知可重试）。
func Retryable(k ErrorKind) bool {
	return k != ErrKindAuth && k != ErrKindModelAbsent &&
		k != ErrKindBadRequest
}

// IsQuotaExhaustedMessage 只识别明确的余额/计费/额度/套餐用量耗尽
// 信号。普通 429/限流文本、认证失败、网络错误、服务端故障都不算
// ——那些会随时间恢复，必须留在当前 provider 上重试，而不是切走
// 并把 profile 标记为额度耗尽。
// 逐条沿用抽取前 agent.IsQuotaExhaustedMessage 的判定。
var nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)

func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	// Authentication/authorization and provider-side 5xx failures never rotate,
	// even when a gateway happens to echo a quota-looking phrase in the body.
	if nonFailoverHTTPStatus.MatchString(message) {
		return false
	}
	// Provider APIs frequently describe an ordinary rate limit as "quota
	// exceeded", especially Google-style responses containing a quota metric.
	// These limits recover with time and must stay on the current provider.
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		"gousagelimiterror", "usage limit reached", "usage_limit_reached",
		"usage limit exceeded", "exceeded your usage limit", "reached your usage limit",
		"余额不足", "额度不足", "额度已用尽", "欠费",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	// gRPC RESOURCE_EXHAUSTED is overloaded for both account quota and ordinary
	// request-rate limiting. Preserve it as an explicit exhaustion signal only
	// when the same error does not identify a transient rate limit.
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

// IsQuotaExhausted 是 IsQuotaExhaustedMessage 的 error 版（nil 安全）。
func IsQuotaExhausted(err error) bool {
	return err != nil && IsQuotaExhaustedMessage(err.Error())
}

// statusRe 从 SDK 错误文本里提取 HTTP 状态码，格式为
// "<prefix>: status <code>: <body>"（norma/llm/retry.go，agent 原生
// Gemini 亦同形）。SDK 不暴露类型化错误，字符串是唯一来源。
// 与抽取前 llmpool.statusOf 的正则逐字一致：next 栈的
// "HTTP <code>:" 形错误不在此提取（其分类走 Classify 的子串判定），
// 不扩大匹配以免改变 llmpool 的故障转移判定。
var statusRe = regexp.MustCompile(`status (\d{3})`)

// StatusCode 返回 err 文本携带的 HTTP 状态码，没有则返回 0。
func StatusCode(err error) int {
	if err == nil {
		return 0
	}
	m := statusRe.FindStringSubmatch(err.Error())
	if m == nil {
		return 0
	}
	code, _ := strconv.Atoi(m[1])
	return code
}

// ShouldFailover 判断 err 是否值得切到链上下一个 profile
// （llmpool 口径，逐条沿用抽取前 llmpool.shouldFailover）。
//
// 上下文取消永不故障转移——那是用户停任务或任务级超时，烧备用
// key 既浪费额度又污染终止诊断。400 也不转移：请求本身畸形或
// 超长，到哪个 provider 都一样失败。
func ShouldFailover(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if ctx.Err() != nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	switch code := StatusCode(err); {
	case code == 0:
		return true // no status → transport-level failure (reset / DNS / timeout)
	case code == 400:
		return false // bad or over-long request: identical everywhere
	case code == 401, code == 402, code == 403, code == 404, code == 408, code == 429:
		return true
	case code >= 500:
		return true
	}
	return false
}

// IsHardFailure 判断失败是否确定性（profile 在人工修复前会一直
// 失败）而非瞬时。硬失败第一次出现就打开熔断器。
// 逐条沿用抽取前 llmpool.isHardFailure。
func IsHardFailure(err error) bool {
	switch StatusCode(err) {
	case 401, 402, 403, 404:
		return true
	}
	return false
}

// StreamRetryable 判断「提交前的流失败」是否值得在同一 provider
// 上重放（server/task_llm 口径，逐条沿用抽取前
// isRetryableStreamError）。瞬时传输中断/供应商过载/限流会自行
// 恢复，可安全重试；以下三类不重试：
//   - 额度耗尽：交给 profile 故障转移处理，别在这里白烧重试
//   - 上下文过长：相同请求重放也没用，交给 harness 压缩兜底
//   - 4xx 确定性拒绝（400/401/403/404/422）：换 provider 也一样
func StreamRetryable(err error) bool {
	if err == nil {
		return false
	}
	if IsQuotaExhausted(err) {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "status 413") {
		return false
	}
	for _, code := range []string{"status 400", "status 401", "status 403", "status 404", "status 422"} {
		if strings.Contains(s, code) {
			return false
		}
	}
	// 其余（传输 reset/EOF/timeout、408/429/5xx、流内 error 事件如
	// anthropic overloaded_error 等）一律视为瞬时，允许重试。
	return true
}

// RetryableHTTPStatus 判断原生 HTTP 调用（agent Gemini 建连重试
// 口径，逐条沿用抽取前 isGeminiRetryableStatus）下该状态码是否
// 值得重试：408/429 与 500/502/503/504。
func RetryableHTTPStatus(code int) bool {
	switch code {
	case 408, // Request Timeout
		429, // Too Many Requests
		500, // Internal Server Error
		502, // Bad Gateway
		503, // Service Unavailable
		504: // Gateway Timeout
		return true
	}
	return false
}

// Failure 是一次 LLM 调用失败的统一分析结果：同一错误在三栈各自
// 的判定并排给出，便于记账/日志/诊断用同一份事实，而不是各栈
// 各自再解析一遍错误文本。策略差异保留原样（见各字段注释），
// 本结构只汇总、不调和。
type Failure struct {
	Kind           ErrorKind // Classify 的统一类别
	Status         int       // StatusCode 提取的状态码（0=无）
	QuotaExhausted bool      // 明确的额度/余额耗尽信号
	Retryable      bool      // next 口径：同 provider 重试
	Failover       bool      // llmpool 口径：切下一个 profile
	Hard           bool      // llmpool 口径：确定性失败，立即熔断
	StreamRetry    bool      // task_llm 口径：提交前安全窗口内同 provider 重放
}

// Analyze 对 err 做一次统一分析。ctx 只用于 Failover 的取消判定
// （与 ShouldFailover 一致）；err 为 nil 时返回零值。
func Analyze(ctx context.Context, err error) Failure {
	if err == nil {
		return Failure{}
	}
	kind := Classify(err)
	return Failure{
		Kind:           kind,
		Status:         StatusCode(err),
		QuotaExhausted: IsQuotaExhausted(err),
		Retryable:      Retryable(kind),
		Failover:       ShouldFailover(ctx, err),
		Hard:           IsHardFailure(err),
		StreamRetry:    StreamRetryable(err),
	}
}
