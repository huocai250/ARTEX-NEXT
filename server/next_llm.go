// ARTEX NEXT Phase 10：LLM 接旧 llmpool（作者：火柴(huocai250)，参考 ARTEX，AGPL-3.0）
// 适配器每次调用动态取全局 provider（含 llmpool 故障转移链），无配置时返回错误，
// 三大 AI 保持规则降级不变；不缓存 Key，不绕过旧系统配额/熔断。
package server

import (
	"context"
	"errors"
	"time"

	"github.com/Autumn-27/artex/llmcore"
	"github.com/Autumn-27/artex/next"
	"github.com/Autumn-27/norma/llm"
)

type nextLLMAdapter struct {
	s      *Server
	usage  *next.UsageTracker
	logger *next.Logger
}

func (a nextLLMAdapter) Complete(ctx context.Context, req next.Request) (next.Response, error) {
	prov, cfg, ok := a.s.globalProvider()
	if !ok || prov == nil {
		return next.Response{}, errors.New("next: LLM 未配置（旧系统无激活 profile）")
	}
	var system []string
	var msgs []llm.Message
	for _, m := range req.Messages {
		switch m.Role {
		case next.RoleSystem:
			system = append(system, m.Content)
		case next.RoleAssistant:
			msgs = append(msgs, llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(m.Content)}})
		default:
			msgs = append(msgs, llm.UserText(m.Content))
		}
	}
	maxTokens := req.MaxTokens
	if maxTokens <= 0 {
		maxTokens = 4096
	}
	start := time.Now()
	msg, _, usage, err := prov.Complete(ctx, llm.CompletionRequest{
		System: system, Messages: msgs, MaxTokens: maxTokens, Thinking: "disabled",
	})
	if err != nil {
		if a.logger != nil {
			a.logger.WithCategory(next.LogLLM).Warn(ctx, "llmpool fallback failed",
				"purpose", req.Purpose, "error", next.Redact(err.Error()))
		}
		return next.Response{}, err
	}
	if a.logger != nil {
		a.logger.WithCategory(next.LogLLM).Info(ctx, "llmpool fallback ok",
			"purpose", req.Purpose, "model", cfg.Model,
			"input_tokens", usage.InputTokens, "output_tokens", usage.OutputTokens)
	}
	// 用量记账由 Router 统一做（本适配器作为 llmpool 兜底 provider），
	// 此处不重复记账。
	return next.Response{
		Text: msg.Text(), Model: cfg.Model, Provider: "llmpool",
		Usage:   nextUsageFromNorma(usage),
		Latency: time.Since(start),
	}, nil
}

// nextUsageFromNorma 把旧栈 norma usage 转为 next 栈用量，经
// llmcore 统一口径中转：两边 InputTokens 都是含缓存子集的输入
// 总量，缓存读/写必须一并带过去——此前桥接只带 input/output，
// 经 llmpool 兜底的调用在 next 记账里丢了缓存子集（成本按全价
// 普通输入计、缓存命中不可见）。
func nextUsageFromNorma(u llm.Usage) next.Usage {
	return next.UsageFromCore(llmcore.NewUsage(
		u.InputTokens, u.OutputTokens, u.CacheReadTokens, u.CacheWriteTokens))
}
