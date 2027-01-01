package server

// Budget enforcement for the primary (ARTEX task/agent) model path. Next has
// its own agentClient admission point; both paths share the same per-task
// ledger on the execution-mode manager so switching a preset is immediate.

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/llmrec"
	"github.com/Autumn-27/artex/next"
	"github.com/Autumn-27/artex/observability"
	"github.com/Autumn-27/norma/llm"
)

type taskBudgetProvider struct {
	inner        llm.Provider
	policy       *next.ExecutionModeManager
	defaultModel string
}

func estimateNormaTokens(n int) int {
	if n <= 0 {
		return 0
	}
	return n/3 + 1
}

func estimateNormaRequest(req llm.CompletionRequest) int {
	raw, _ := json.Marshal(req)
	return estimateNormaTokens(len(raw)) + len(req.Tools)*24 + len(req.Messages)*8
}

func (r *taskLLMRuntime) budgetCurrent() (taskLLMSelection, error) {
	sel, err := r.current()
	if err != nil || r.s == nil || r.s.nextSys == nil || r.s.nextSys.policy == nil || sel.provider == nil {
		return sel, err
	}
	model := ""
	if cfg, ok := r.activeCfg(); ok {
		model = cfg.Model
	}
	sel.provider = &taskBudgetProvider{inner: sel.provider, policy: r.s.nextSys.policy, defaultModel: model}
	return sel, nil
}

func (p *taskBudgetProvider) begin(ctx context.Context, req llm.CompletionRequest) (*next.BudgetPermit, llm.CompletionRequest, int64, error) {
	estInput := int64(estimateNormaRequest(req))
	if p.policy == nil {
		return nil, req, estInput, nil
	}
	taskID := llmrec.TaskIDFrom(ctx)
	if taskID == "" {
		return nil, req, estInput, nil
	}
	permit, err := p.policy.BeginTaskCall(taskID, int(estInput), req.MaxTokens)
	if err != nil {
		return nil, req, estInput, err
	}
	if permit != nil && permit.MaxOutput > 0 && (req.MaxTokens <= 0 || req.MaxTokens > permit.MaxOutput) {
		// Operators' saver/balanced limits must survive callers that leave
		// MaxTokens unset or request a larger completion. Max mode leaves it.
		req.MaxTokens = permit.MaxOutput
	}
	return permit, req, estInput, nil
}

func (p *taskBudgetProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	permit, req, estInput, err := p.begin(ctx, req)
	if err != nil {
		return llm.Message{}, "", llm.Usage{}, err
	}
	msg, model, usage, err := p.inner.Complete(ctx, req)
	if err != nil {
		permit.Release()
		return msg, model, usage, err
	}
	if model == "" {
		model = p.defaultModel
	}
	permit.Settle(settleNormaUsage(model, usage, estInput, estimateNormaMessage(msg)))
	return msg, model, usage, nil
}

func estimateNormaMessage(msg llm.Message) int64 {
	raw, _ := json.Marshal(msg.Content)
	if len(raw) == 0 {
		return 0
	}
	return int64(estimateNormaTokens(len(raw)))
}

func settleNormaUsage(model string, u llm.Usage, estimatedInput, estimatedOutput int64) next.BudgetSettlement {
	// Token ceilings count every billable token class. Cache tokens are still
	// real usage even when their price is discounted.
	input := int64(u.InputTokens + u.CacheReadTokens + u.CacheWriteTokens)
	output := int64(u.OutputTokens)
	if input+output == 0 {
		// An omitted usage report is unknown, not free.
		input, output = estimatedInput, estimatedOutput
	}
	counts := observability.TokenCounts{Input: int64(u.InputTokens), Output: output, CacheRead: int64(u.CacheReadTokens), CacheWrite: int64(u.CacheWriteTokens)}
	var cost float64
	priced := false
	if model != "" {
		if book, err := observability.PriceBookFromEnv(); err == nil {
			cost, priced = book.Estimate(model, counts)
		}
	}
	return next.BudgetSettlement{InputTokens: input, OutputTokens: output, Cost: cost, Priced: priced, EstOutput: estimatedOutput}
}

func (p *taskBudgetProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	permit, req, estInput, err := p.begin(ctx, req)
	if err != nil {
		return func(yield func(llm.StreamEvent, error) bool) { yield(llm.StreamEvent{}, err) }
	}
	return func(yield func(llm.StreamEvent, error) bool) {
		finished := false
		defer func() {
			if !finished {
				// Consumer stopped via panic; never leak a reservation.
				permit.Release()
			}
		}()
		var (
			seen   llm.Usage
			text   strings.Builder
			failed error
		)
		maxUsage := func(u llm.Usage) {
			if u.InputTokens > seen.InputTokens {
				seen.InputTokens = u.InputTokens
			}
			if u.OutputTokens > seen.OutputTokens {
				seen.OutputTokens = u.OutputTokens
			}
			if u.CacheReadTokens > seen.CacheReadTokens {
				seen.CacheReadTokens = u.CacheReadTokens
			}
			if u.CacheWriteTokens > seen.CacheWriteTokens {
				seen.CacheWriteTokens = u.CacheWriteTokens
			}
		}
		observed := func() bool {
			return seen.InputTokens+seen.OutputTokens+seen.CacheReadTokens+seen.CacheWriteTokens > 0
		}
		for ev, e := range p.inner.Stream(ctx, req) {
			maxUsage(ev.Usage)
			if ev.Text != "" && utf8.ValidString(ev.Text) && text.Len() < 2<<20 {
				text.WriteString(ev.Text)
			}
			if e != nil {
				failed = e
			}
			if !yield(ev, e) {
				finished = true
				if observed() {
					permit.Settle(settleNormaUsage(p.defaultModel, seen, estInput, int64(estimateNormaTokens(utf8.RuneCountInString(text.String())))))
				} else {
					permit.Release()
				}
				return
			}
			if e != nil {
				break
			}
		}
		finished = true
		estOut := int64(estimateNormaTokens(utf8.RuneCountInString(text.String())))
		if observed() || failed == nil {
			// Unknown usage after a successful stream is charged conservatively.
			permit.Settle(settleNormaUsage(p.defaultModel, seen, estInput, estOut))
		} else {
			permit.Release()
		}
	}
}
