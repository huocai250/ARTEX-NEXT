// 流式/Tool Calling 接 Agent 主链路（V4.0 8.4/第十章，第三轮中4）。
// 作者：火柴(huocai250)，AGPL-3.0。
// 此前 StreamComplete 只在 HTTPAdapter 上，AgentClient 是 FuncClient，
// SSE 端点恒降级整段返回；Tool Calling 只有协议翻译层，Agent 从不
// 下发工具。本文件补齐：Router 流式选路（首 chunk 前才故障转移，
// 已产出内容不静默重发）、网关流式透传、Agent 工具调用循环
// （模型 ToolCalls 经 ToolSystem 全门控执行后回填结果继续对话）。
package next

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// StreamComplete 流式选路执行。候选顺序/能力过滤/熔断/记账与
// Complete 一致；仅在尚未向调用方产出任何 chunk 时故障转移到
// 下一候选，已产出后出错原样返回（不重复下发）。无流式能力的
// Provider 降级为整段一个 Done chunk。返回累计 Response。
func (g *GatewayRouter) StreamComplete(ctx context.Context, rr RouteRequest, req Request,
	onChunk func(StreamChunk) error) (Response, error) {
	if onChunk == nil {
		return Response{}, errors.New("next: StreamComplete 回调必填")
	}
	rr.Capabilities = mergeCapabilities(rr.Capability, rr.Capabilities, RequiredCapabilities(req))
	cands := g.Candidates(rr)
	if len(cands) == 0 {
		if len(rr.Capabilities) > 0 {
			return Response{}, fmt.Errorf("next: 无满足能力 %v 的可用模型（首选/备用均不具备或已熔断，拒绝静默降级）", rr.Capabilities)
		}
		return Response{}, errors.New("next: 无可用模型（检查注册表/provider/熔断）")
	}
	var lastErr error
	for _, m := range cands {
		r := req
		r.Model = m.UpstreamModel
		start := time.Now()
		acc := Response{Model: m.ID, Provider: m.Provider}
		emitted := 0
		var cbErr error
		emit := func(chunk StreamChunk) error {
			acc.Text += chunk.Text
			acc.ToolCalls = append(acc.ToolCalls, chunk.ToolCalls...)
			if chunk.Usage != nil {
				acc.Usage = *chunk.Usage
			}
			if err := onChunk(chunk); err != nil {
				cbErr = err
				return err
			}
			emitted++
			return nil
		}
		prov := g.providers[m.Provider]
		var err error
		if sc, ok := prov.(StreamClient); ok {
			err = sc.StreamComplete(ctx, r, emit)
		} else {
			var resp Response
			resp, err = prov.Complete(ctx, r)
			if err == nil {
				usage := resp.Usage
				err = emit(StreamChunk{Text: resp.Text, ToolCalls: resp.ToolCalls,
					Usage: &usage, Done: true})
				acc.RetryCount = resp.RetryCount
			}
		}
		dur := time.Since(start)
		g.recordLatency(m.ID, dur)
		gw := g.Gateways[m.Provider]
		if gw == "" {
			gw = m.Provider
		}
		if err == nil {
			acc.Latency = dur
			fillMissingUsage(req, &acc)
			cost := m.Cost(acc.Usage)
			if g.Prices != nil {
				if c, ok := g.Prices.CostAtKnown(m.ID, acc.Usage, time.Now()); ok {
					cost = c
				}
			}
			if g.usage != nil {
				g.usage.Record(UsageRecord{
					TaskID: req.TaskID, Purpose: req.Purpose, Agent: req.Purpose,
					Model: m.ID, Provider: m.Provider, Gateway: gw,
					Usage: acc.Usage, Cost: cost, Duration: dur,
					Status: "ok", At: time.Now(),
				})
			}
			if g.Logger != nil {
				g.Logger.WithCategory(LogLLM).Info(ctx, "llm stream ok",
					"provider", m.Provider, "gateway", gw, "model", m.ID,
					"purpose", req.Purpose, "input_tokens", acc.Usage.InputTokens,
					"output_tokens", acc.Usage.OutputTokens, "cost", cost)
			}
			return acc, nil
		}
		lastErr = err
		kind := ClassifyError(err)
		if g.usage != nil {
			rec := UsageRecord{
				TaskID: req.TaskID, Purpose: req.Purpose, Agent: req.Purpose,
				Model: m.ID, Provider: m.Provider, Gateway: gw,
				Duration: dur, Status: "error:" + string(kind), At: time.Now(),
			}
			// A broken stream may already have delivered billable usage.
			// Keep the error status, but do not discard tokens/cost reported so far.
			if acc.Usage.Total() > 0 {
				rec.Usage = acc.Usage
				rec.Cost = m.Cost(acc.Usage)
				if g.Prices != nil {
					if c, ok := g.Prices.CostAtKnown(m.ID, acc.Usage, time.Now()); ok {
						rec.Cost = c
					}
				}
			}
			g.usage.Record(rec)
		}
		if kind == ErrKindRateLimit || kind == ErrKindUnavailable || kind == ErrKindTimeout {
			g.mu.Lock()
			g.cooldown[m.ID] = time.Now().Add(g.Cooldown)
			g.mu.Unlock()
		}
		// 已产出内容或调用方回调中止：不故障转移，避免重复/错位下发。
		if emitted > 0 || cbErr != nil || ctx.Err() != nil {
			return acc, err
		}
	}
	return Response{}, fmt.Errorf("next: 全部候选模型流式失败: %w", lastErr)
}

// StreamComplete 网关流式透传：记录健康与用量，不按 enabled 标记阻断，
// 不设并发配额；内层无流式能力时降级整段一个 chunk。
func (c gatewayClient) StreamComplete(ctx context.Context, req Request,
	onChunk func(StreamChunk) error) error {
	release, err := c.gw.acquire(ctx)
	if err != nil {
		return err
	}
	defer release()
	var streamErr error
	if sc, ok := c.inner.(StreamClient); ok {
		streamErr = sc.StreamComplete(ctx, req, onChunk)
	} else {
		resp, err := c.inner.Complete(ctx, req)
		if err != nil {
			streamErr = err
		} else {
			usage := resp.Usage
			streamErr = onChunk(StreamChunk{Text: resp.Text,
				ToolCalls: resp.ToolCalls, Usage: &usage, Done: true})
		}
	}
	c.gw.record(streamErr)
	return streamErr
}

// --- Agent 工具调用循环 ---

// ToolCallExecutor 执行一次模型工具调用，返回回填给模型的结果文本。
// 实现必须走执行层门控（见 ToolSystem.ExecuteToolCall）。
type ToolCallExecutor func(ctx context.Context, call ToolCall) (string, error)

// RunToolLoop 工具调用循环：下发 req.Tools，模型返回 ToolCalls 时
// 逐个经 executor 执行，结果以 RoleTool 消息回填后继续，直到模型
// 给出纯文本、被取消或客户端返回错误。maxRounds 仅兼容旧调用，不再限制
// 工具轮次；工具执行错误以文本回填模型，使其自行调整后续调用。
func RunToolLoop(ctx context.Context, client Client, req Request,
	_ int, exec ToolCallExecutor) (Response, error) {
	if client == nil {
		return Response{}, errors.New("next: RunToolLoop client 必填")
	}
	if exec == nil || len(req.Tools) == 0 {
		return client.Complete(ctx, req)
	}
	cur := req
	cur.Messages = append([]Message{}, req.Messages...)
	var total Usage
	for {
		if err := ctx.Err(); err != nil {
			return Response{Usage: total}, err
		}
		resp, err := client.Complete(ctx, cur)
		if err != nil {
			return resp, err
		}
		total.Add(resp.Usage)
		if len(resp.ToolCalls) == 0 {
			resp.Usage = total
			return resp, nil
		}
		cur.Messages = append(cur.Messages, Message{
			Role: RoleAssistant, Content: resp.Text, ToolCalls: resp.ToolCalls,
		})
		for _, call := range resp.ToolCalls {
			result, execErr := exec(ctx, call)
			if execErr != nil {
				result = "工具执行被拒绝/失败: " + Redact(execErr.Error())
				if strings.TrimSpace(result) == "工具执行被拒绝/失败:" {
					result = "工具执行失败"
				}
			}
			cur.Messages = append(cur.Messages, Message{
				Role: RoleTool, Content: result, ToolCallID: call.ID,
			})
		}
	}
}

// LLMTools 把已注册工具定义转为模型工具声明（参数 JSON Schema）。
// 只声明健康可用工具（Health ok），避免模型调用不存在的工具。
func (s *ToolSystem) LLMTools() []LLMTool {
	var out []LLMTool
	for _, d := range s.Defs() {
		if ok, _ := s.Health(d.Name); !ok {
			continue
		}
		props := map[string]any{}
		var required []string
		for _, p := range d.Params {
			typ := "string"
			switch p.Type {
			case ParamInt:
				typ = "integer"
			case ParamBool:
				typ = "boolean"
			}
			prop := map[string]any{"type": typ}
			if len(p.Enum) > 0 {
				prop["enum"] = p.Enum
			}
			props[p.Name] = prop
			if p.Required {
				required = append(required, p.Name)
			}
		}
		schema := map[string]any{"type": "object", "properties": props}
		if len(required) > 0 {
			schema["required"] = required
		}
		raw, _ := json.Marshal(schema)
		desc := d.Description
		if d.Risk >= RiskHigh {
			desc += "（高风险：须审批，未批准时执行会被拒绝）"
		}
		out = append(out, LLMTool{Name: d.Name, Description: desc, Parameters: raw})
	}
	return out
}

// ExecuteToolCall 执行模型发起的工具调用：参数 JSON 解析后经
// ExecuteSuggestion 全门控（证据/参数/范围/审批/CRITICAL）执行，
// 结果序列化回填模型。target 参数同时作为建议 Target。
func (s *ToolSystem) ExecuteToolCall(ctx context.Context, task *Task,
	source string, evidence []string, call ToolCall) (string, error) {
	args := map[string]any{}
	if len(call.Arguments) > 0 {
		if err := json.Unmarshal(call.Arguments, &args); err != nil {
			return "", fmt.Errorf("%w: 工具 %s 参数非 JSON 对象", ErrParamInvalid, call.Name)
		}
	}
	target, _ := args["target"].(string)
	res, err := s.ExecuteSuggestion(ctx, task, ToolSuggestion{
		Source: source, Tool: call.Name, Target: target, Args: args,
		EvidenceRefs: evidence,
	})
	raw, _ := json.Marshal(res)
	if err != nil {
		// 门控拒绝：结果（含原因）回填模型，同时返回错误供循环标注。
		return string(raw), err
	}
	return string(raw), nil
}
