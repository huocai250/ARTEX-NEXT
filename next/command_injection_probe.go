package next

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

// command_injection_probe 只尝试几种常见的分隔符/命令替换上下文，运行
// 无副作用的算术 echo 并观察随机乘积是否回显。每个族必须通过两次独立
// 对照；它不读取文件、不回连、不延时、不写文件，也不执行任意控制命令。
const (
	commandProbeDefaultTimeout = 5
	commandProbeMaxParams      = 4
)

var commandProbeFamilyOrder = []string{"semicolon_echo", "pipe_echo", "dollar_substitution", "backtick_substitution"}

type commandProbeObservation struct {
	Name               string   `json:"name"`
	Signal             bool     `json:"signal"`
	TriggeringFamilies []string `json:"triggering_families,omitempty"`
}

type commandProbeResult struct {
	Target                   string                    `json:"target"`
	NextActions              []vulnFollowUp            `json:"next_actions,omitempty"`
	BaselineStatus           int                       `json:"baseline_status"`
	BaselineBodyBytes        int                       `json:"baseline_body_bytes"`
	BaselineTruncated        bool                      `json:"baseline_truncated"`
	RequestCount             int                       `json:"request_count"`
	PerRequestTimeoutSeconds int                       `json:"per_request_timeout_seconds"`
	BodyLimitBytes           int64                     `json:"body_limit_bytes"`
	Observations             []commandProbeObservation `json:"observations"`
	Notes                    []string                  `json:"notes"`
}

func commandProbeAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	timeout := argInt(args, "timeout_sec", commandProbeDefaultTimeout)
	if timeout < 1 || timeout > paramProbeMaxTimeout {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	scope, err := scopeOrErr(ctx, "command_injection_probe")
	if err != nil {
		return nil, nil, err
	}
	res, err := runCommandInjectionProbe(ctx, scope, argString(args, "url"), argString(args, "params"), timeout)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func commandProbeExpression(family string) (payload, product string, err error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	a := int64(10000 + binary.BigEndian.Uint64(buf[:8])%90000)
	b := int64(100 + binary.BigEndian.Uint64(buf[8:])%900)
	switch family {
	case "semicolon_echo":
		payload = fmt.Sprintf("1;echo $((%d*%d));", a, b)
	case "pipe_echo":
		payload = fmt.Sprintf("1|echo $((%d*%d))", a, b)
	case "dollar_substitution":
		payload = fmt.Sprintf("$(echo $((%d*%d)))", a, b)
	case "backtick_substitution":
		payload = fmt.Sprintf("`echo $((%d*%d))`", a, b)
	default:
		return "", "", fmt.Errorf("unknown family %q", family)
	}
	return payload, strconv.FormatInt(a*b, 10), nil
}

func runCommandInjectionProbe(ctx context.Context, scope Scope, rawURL, namesSpec string, timeoutSec int) (*commandProbeResult, error) {
	if timeoutSec < 1 || timeoutSec > paramProbeMaxTimeout {
		return nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	if len(rawURL) > paramProbeMaxURLLength {
		return nil, fmt.Errorf("%w: url 超长", ErrParamInvalid)
	}
	u, _, err := webSurfaceParseTarget(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: url 无效（仅支持不含用户信息的 http/https URL）", ErrParamInvalid)
	}
	query, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return nil, fmt.Errorf("%w: url 查询串无法解析", ErrParamInvalid)
	}
	names, err := commandProbeSelectNames(query, namesSpec)
	if err != nil {
		return nil, err
	}
	baselineURL := *u
	baselineURL.RawQuery = query.Encode()
	baselineURL.Fragment = ""
	baselineURL.User = nil
	safeURL := baselineURL
	safeURL.RawQuery = ""
	client := SafeHTTPClient(scope, 0, 0)
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	timeout := time.Duration(timeoutSec) * time.Second

	baseline, err := paramProbeFetch(ctx, client, baselineURL.String(), &safeURL, timeout)
	if err != nil {
		return nil, fmt.Errorf("command_injection_probe 基线请求失败: %s", webSurfaceSafeError(err, &safeURL))
	}
	res := &commandProbeResult{
		Target:                   paramProbeSanitizedURL(u),
		BaselineStatus:           baseline.status,
		BaselineBodyBytes:        len(baseline.body),
		BaselineTruncated:        baseline.truncated,
		RequestCount:             1,
		PerRequestTimeoutSeconds: timeoutSec,
		BodyLimitBytes:           paramProbeBodyLimit,
		Observations:             make([]commandProbeObservation, 0, len(names)),
		Notes: []string{
			"仅发送匿名 GET；不携带 Cookie、Authorization 或自定义请求头，不跟随重定向。",
			"每个候选参数尝试四类无害算术 echo 结构，每类发送两条独立随机乘法；只执行 echo 与 shell 算术展开，不执行读取、写入、删除、网络、延时或权限相关命令。",
			"仅当基线及每条探测响应均为未截断的 2xx、基线不含对应乘积、两次探测正文分别出现与表达式相符的完整独立数字乘积时，才记录该族信号。",
			"signal 只表示响应与 shell 算术回显结构相符，不证明存在可利用的命令注入、shell 类型、执行权限或任意命令执行；模板求值、动态数字、缓存或巧合仍可能误报。不回显表达式、乘积、正文或原始查询，下一步应以 http_replay 在隔离上下文人工复核。",
		},
	}
	baselineEligible := baseline.status >= 200 && baseline.status < 300 && !baseline.truncated
	for _, name := range names {
		obs := commandProbeObservation{Name: name}
		for _, family := range commandProbeFamilyOrder {
			payload1, product1, err := commandProbeExpression(family)
			if err != nil {
				return nil, fmt.Errorf("command_injection_probe 生成算术表达式失败: %w", err)
			}
			var payload2, product2 string
			for attempt := 0; attempt < 3; attempt++ {
				payload2, product2, err = commandProbeExpression(family)
				if err != nil {
					return nil, fmt.Errorf("command_injection_probe 生成算术表达式失败: %w", err)
				}
				if product2 != product1 {
					break
				}
			}
			if product2 == product1 {
				continue
			}
			signal := baselineEligible
			for _, probe := range []struct {
				payload string
				product string
			}{{payload1, product1}, {payload2, product2}} {
				values := paramProbeCloneValues(query)
				values.Set(name, probe.payload)
				probeURL := *u
				probeURL.RawQuery = values.Encode()
				probeURL.Fragment = ""
				probeURL.User = nil
				resp, err := paramProbeFetch(ctx, client, probeURL.String(), &safeURL, timeout)
				res.RequestCount++
				if err != nil {
					return nil, fmt.Errorf("command_injection_probe 探测参数 %s 失败: %s", name, webSurfaceSafeError(err, &safeURL))
				}
				if resp.status < 200 || resp.status >= 300 || resp.truncated ||
					sstiProbeContainsNumber(baseline.body, probe.product) ||
					!sstiProbeContainsNumber(resp.body, probe.product) ||
					bytes.Contains(resp.body, []byte(probe.payload)) {
					signal = false
				}
			}
			if signal {
				obs.TriggeringFamilies = append(obs.TriggeringFamilies, family)
			}
		}
		obs.Signal = len(obs.TriggeringFamilies) > 0
		res.Observations = append(res.Observations, obs)
	}
	res.NextActions = buildCommandInjectionProbeFollowUps(res)
	return res, nil
}

func commandProbeSelectNames(query url.Values, spec string) ([]string, error) {
	if spec == "" {
		names := make([]string, 0, len(query))
		for name := range query {
			if paramProbeValidName(name) {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("%w: url 没有可探测的合法查询参数，请通过 params 指定 1..%d 个名称", ErrParamInvalid, commandProbeMaxParams)
		}
		if len(names) > commandProbeMaxParams {
			return nil, fmt.Errorf("%w: url 查询参数超过 %d 个，请通过 params 明确选择", ErrParamInvalid, commandProbeMaxParams)
		}
		sort.Strings(names)
		return names, nil
	}
	parts := strings.Split(spec, ",")
	names := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, name := range parts {
		if !paramProbeValidName(name) {
			return nil, fmt.Errorf("%w: params 含无效参数名（仅允许字母、数字、_、.、-，单个 1..64 字符）", ErrParamInvalid)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
		if len(names) > commandProbeMaxParams {
			return nil, fmt.Errorf("%w: params 最多 %d 个不同名称", ErrParamInvalid, commandProbeMaxParams)
		}
	}
	return names, nil
}
