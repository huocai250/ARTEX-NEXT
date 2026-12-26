// Package llmcore 是三套 LLM 调用栈共用的 usage 记账口径与错误分类层。
//
// 仓库里实际发 LLM 请求的有三套实现，各自的历史口径散落在各包里：
//
//   - agent 栈：norma SDK（anthropic / openai / openai-responses）+
//     agent/gemini.go 原生 Gemini，usage 是 norma 的 llm.Usage；
//     llmpool（故障转移）与 server/task_llm.go（同 provider 安全窗口
//     重试、额度耗尽切链）是它的包装层。
//   - next 栈：next.HTTPAdapter / mappedAdapter 自研三协议
//     （openai / anthropic / gemini）+ custom 映射，usage 是 next.Usage。
//   - server 桥接栈：server/next_llm.go 把旧 llmpool provider 适配成
//     next.Client，是前两套之间的转换点。
//
// 本包只抽「口径」不抽「调用」：统一的 Usage 语义、各协议 wire usage
// 到统一口径的构造、错误类别（ErrorKind）、额度耗尽识别、状态码提取，
// 以及各栈既有的重试/故障转移/熔断判定表。判定表逐条沿用抽取前的
// 实现（见各函数注释标注的出处），三栈的策略差异（同 provider 重试
// vs 切 profile vs 熔断）是刻意的分工，不在本包抹平。
//
// 本包是叶子包（仅标准库）：不依赖 agent/next/server/db/llmrec，
// 各栈在边缘做类型转换，避免循环依赖，也避免与 llmrec 的记录层耦合。
package llmcore

// Usage 是一次 LLM 调用的统一 token 用量口径，三栈一致：
//
//   - InputTokens 是输入总量，包含缓存读取与缓存写入；
//   - CacheReadTokens / CacheWriteTokens 是 InputTokens 的子集，
//     不是与之并列的额外量（Anthropic 原始 usage 把三者分开报，
//     构造时已合并，见 FromAnthropic）；
//   - OutputTokens 是输出总量（Gemini 的思考 token 计入输出，
//     见 FromGemini）。
//
// 因此总量是 InputTokens+OutputTokens，缓存子集不得再加一遍。
// 字段名与 norma llm.Usage 一致；next.Usage 的 CachedTokens 与
// 这里的 CacheReadTokens 是同一个量（next 包保留其 JSON 字段名）。
type Usage struct {
	InputTokens      int `json:"input_tokens"`
	OutputTokens     int `json:"output_tokens"`
	CacheReadTokens  int `json:"cache_read_tokens"`
	CacheWriteTokens int `json:"cache_write_tokens"`
}

// Total 返回输入+输出总量。缓存读写已含在 InputTokens 内，不重复计。
func (u Usage) Total() int { return u.InputTokens + u.OutputTokens }

// IsZero 报告是否没有任何用量（失败调用/上游未报 usage 时为零值）。
func (u Usage) IsZero() bool { return u == Usage{} }

// Add 把另一次用量累加进 u（多轮工具调用循环的记账累加）。
func (u *Usage) Add(o Usage) {
	u.InputTokens += o.InputTokens
	u.OutputTokens += o.OutputTokens
	u.CacheReadTokens += o.CacheReadTokens
	u.CacheWriteTokens += o.CacheWriteTokens
}

// Plus 返回 u 与 o 相加的新用量，不改 u。
func (u Usage) Plus(o Usage) Usage {
	u.Add(o)
	return u
}

// NewUsage 按统一口径直接构造：inputTotal 已是含缓存子集的输入总量。
// 适用于 wire 上已是总量口径、或调用方已完成合并的场景（如
// next 的 custom 映射只报 input/output 两项）。
func NewUsage(inputTotal, output, cacheRead, cacheWrite int) Usage {
	return Usage{
		InputTokens:      inputTotal,
		OutputTokens:     output,
		CacheReadTokens:  cacheRead,
		CacheWriteTokens: cacheWrite,
	}
}

// FromAnthropic 合并 Anthropic Messages 的三桶 usage：原始
// input_tokens 只数非缓存部分，cache_read/cache_creation 与之并列，
// 合并后 InputTokens 为总量、缓存两项为子集。
func FromAnthropic(input, output, cacheRead, cacheCreation int) Usage {
	return Usage{
		InputTokens:      input + cacheRead + cacheCreation,
		OutputTokens:     output,
		CacheReadTokens:  cacheRead,
		CacheWriteTokens: cacheCreation,
	}
}

// FromOpenAIChat 映射 Chat Completions usage：prompt_tokens 已是
// 输入总量，prompt_tokens_details 里的 cached_tokens /
// cache_write_tokens 是其子集。
func FromOpenAIChat(promptTokens, completionTokens, cachedTokens, cacheWriteTokens int) Usage {
	return NewUsage(promptTokens, completionTokens, cachedTokens, cacheWriteTokens)
}

// FromOpenAIResponses 映射 Responses API usage：input_tokens 已是
// 输入总量，input_tokens_details.cached_tokens 是其子集；该协议
// 不报缓存写入。
func FromOpenAIResponses(inputTokens, outputTokens, cachedTokens int) Usage {
	return NewUsage(inputTokens, outputTokens, cachedTokens, 0)
}

// FromGemini 映射 Gemini usageMetadata：promptTokenCount 已是输入
// 总量（cachedContentTokenCount 为其子集），输出为候选 token 与
// 思考 token 之和——思考同样计费，漏掉会系统性少记输出。
func FromGemini(promptTokenCount, candidatesTokenCount, thoughtsTokenCount, cachedContentTokenCount int) Usage {
	return Usage{
		InputTokens:     promptTokenCount,
		OutputTokens:    candidatesTokenCount + thoughtsTokenCount,
		CacheReadTokens: cachedContentTokenCount,
	}
}

// Buckets 把输入总量拆成计价三桶：普通输入 / 缓存读取 / 缓存写入。
// 上游把子集报得比总量还大（或报负数）时按序钳制：先钳缓存读到
// [0, Input]，再钳缓存写到 [0, Input-缓存读]，普通输入为余量，
// 三桶之和恒等于钳制后的输入总量，不会重复计价。
// 语义与抽取前 next.ModelInfo.Cost 的内联钳制逐条一致。
func (u Usage) Buckets() (plain, cacheRead, cacheWrite int) {
	cacheRead = u.CacheReadTokens
	if cacheRead > u.InputTokens {
		cacheRead = u.InputTokens
	}
	if cacheRead < 0 {
		cacheRead = 0
	}
	cacheWrite = u.CacheWriteTokens
	if cacheWrite > u.InputTokens-cacheRead {
		cacheWrite = u.InputTokens - cacheRead
	}
	if cacheWrite < 0 {
		cacheWrite = 0
	}
	plain = u.InputTokens - cacheRead - cacheWrite
	return plain, cacheRead, cacheWrite
}
