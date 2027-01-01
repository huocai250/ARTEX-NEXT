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

// ssti_probe 对单个 URL 的少量 GET 查询参数发送无害乘法表达式，观察响应
// 是否出现与表达式相符、但不是原样回显的乘积。每个表达式族必须通过两条
// 独立随机对照才记为信号；它不识别具体引擎，也不尝试文件读取或命令执行。
const (
	sstiProbeDefaultTimeout = 5
	sstiProbeMaxParams      = 4
)

var sstiProbeFamilyOrder = []string{"brace_expression", "dollar_expression", "scriptlet_expression"}

type sstiProbeObservation struct {
	Name                string   `json:"name"`
	Signal              bool     `json:"signal"`
	TriggeringFamilies  []string `json:"triggering_families,omitempty"`
}

type sstiProbeResult struct {
	Target                   string                   `json:"target"`
	NextActions              []vulnFollowUp           `json:"next_actions,omitempty"`
	BaselineStatus           int                      `json:"baseline_status"`
	BaselineBodyBytes        int                      `json:"baseline_body_bytes"`
	BaselineTruncated        bool                     `json:"baseline_truncated"`
	RequestCount             int                      `json:"request_count"`
	PerRequestTimeoutSeconds int                      `json:"per_request_timeout_seconds"`
	BodyLimitBytes           int64                    `json:"body_limit_bytes"`
	Observations             []sstiProbeObservation   `json:"observations"`
	Notes                    []string                 `json:"notes"`
}

func sstiProbeAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	timeout := argInt(args, "timeout_sec", sstiProbeDefaultTimeout)
	if timeout < 1 || timeout > paramProbeMaxTimeout {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	scope, err := scopeOrErr(ctx, "ssti_probe")
	if err != nil {
		return nil, nil, err
	}
	res, err := runSstiProbe(ctx, scope, argString(args, "url"), argString(args, "params"), timeout)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func runSstiProbe(ctx context.Context, scope Scope, rawURL, namesSpec string, timeoutSec int) (*sstiProbeResult, error) {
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
	names, err := sstiProbeSelectNames(query, namesSpec)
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
		return nil, fmt.Errorf("ssti_probe 基线请求失败: %s", webSurfaceSafeError(err, &safeURL))
	}
	res := &sstiProbeResult{
		Target:                   paramProbeSanitizedURL(u),
		BaselineStatus:           baseline.status,
		BaselineBodyBytes:        len(baseline.body),
		BaselineTruncated:        baseline.truncated,
		RequestCount:             1,
		PerRequestTimeoutSeconds: timeoutSec,
		BodyLimitBytes:           paramProbeBodyLimit,
		Observations:             make([]sstiProbeObservation, 0, len(names)),
		Notes: []string{
			"仅发送匿名 GET；不携带 Cookie、Authorization 或自定义请求头，不跟随重定向。",
			"每个候选参数对每个表达式族发送两次独立随机乘法探测；仅当基线为未截断的 2xx 响应、基线不含对应乘积、两次探测均为未截断的 2xx 响应且分别出现完整独立数字乘积时，才记录该族信号。",
			"signal 只表示响应正文出现与受控算术表达式相符的结果，不证明存在 SSTI、识别了具体模板引擎、能够执行任意表达式或命令。动态内容、缓存、客户端渲染和异常页面仍可能造成误报或漏报。",
			"不回显表达式、乘积、正文、响应头或原始查询；只覆盖指定 GET 查询参数，下一步应以 http_replay 和实际模板上下文人工复核。",
		},
	}
	baselineEligible := baseline.status >= 200 && baseline.status < 300 && !baseline.truncated
	for _, name := range names {
		obs := sstiProbeObservation{Name: name}
		for _, family := range sstiProbeFamilyOrder {
			payload1, product1, err := sstiProbeExpression(family)
			if err != nil {
				return nil, fmt.Errorf("ssti_probe 生成算术表达式失败: %w", err)
			}
			var payload2, product2 string
			for attempt := 0; attempt < 3; attempt++ {
				payload2, product2, err = sstiProbeExpression(family)
				if err != nil {
					return nil, fmt.Errorf("ssti_probe 生成算术表达式失败: %w", err)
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
					return nil, fmt.Errorf("ssti_probe 探测参数 %s 失败: %s", name, webSurfaceSafeError(err, &safeURL))
				}
				if resp.status < 200 || resp.status >= 300 || resp.truncated ||
					sstiProbeContainsNumber(baseline.body, probe.product) ||
					!sstiProbeContainsNumber(resp.body, probe.product) {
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
	res.NextActions = buildSstiProbeFollowUps(res)
	return res, nil
}

func sstiProbeSelectNames(query url.Values, spec string) ([]string, error) {
	if spec == "" {
		names := make([]string, 0, len(query))
		for name := range query {
			if paramProbeValidName(name) {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("%w: url 没有可探测的合法查询参数，请通过 params 指定 1..%d 个名称", ErrParamInvalid, sstiProbeMaxParams)
		}
		if len(names) > sstiProbeMaxParams {
			return nil, fmt.Errorf("%w: url 查询参数超过 %d 个，请通过 params 明确选择", ErrParamInvalid, sstiProbeMaxParams)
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
		if len(names) > sstiProbeMaxParams {
			return nil, fmt.Errorf("%w: params 最多 %d 个不同名称", ErrParamInvalid, sstiProbeMaxParams)
		}
	}
	return names, nil
}

func sstiProbeExpression(family string) (payload, product string, err error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	a := int64(10000 + binary.BigEndian.Uint64(buf[:8])%90000)
	b := int64(100 + binary.BigEndian.Uint64(buf[8:])%900)
	switch family {
	case "brace_expression":
		payload = fmt.Sprintf("{{%d*%d}}", a, b)
	case "dollar_expression":
		payload = fmt.Sprintf("${%d*%d}", a, b)
	case "scriptlet_expression":
		payload = fmt.Sprintf("<%%= %d*%d %%>", a, b)
	default:
		return "", "", fmt.Errorf("unknown family %q", family)
	}
	return payload, strconv.FormatInt(a*b, 10), nil
}

// sstiProbeContainsNumber 只匹配前后不为其他十进制数字的完整数字串，避免把
// 较长随机数或时间戳中的一段误当成乘积。
func sstiProbeContainsNumber(body []byte, digits string) bool {
	if digits == "" {
		return false
	}
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	offset := 0
	for offset < len(body) {
		idx := bytes.Index(body[offset:], []byte(digits))
		if idx < 0 {
			return false
		}
		idx += offset
		end := idx + len(digits)
		if (idx == 0 || !isDigit(body[idx-1])) && (end == len(body) || !isDigit(body[end])) {
			return true
		}
		offset = idx + 1
	}
	return false
}
