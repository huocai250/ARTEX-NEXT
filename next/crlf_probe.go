package next

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

const (
	crlfProbeDefaultTimeout = 10
	crlfProbeMaxParams      = 4
	crlfProbeMarkerHeader   = "Aratex-Crlf-Marker"
	crlfProbeEvidence       = "Aratex-Crlf-Marker: 1 响应头仅在探测响应中出现，带内基线未出现"
)

// crlfProbeResult 只保存受控头是否新出现及对应技术族，不回显参数值、请求查询或响应头原文。
type crlfProbeResult struct {
	Target            string         `json:"target"`
	RequestCount      int            `json:"request_count"`
	BaselineStatus    int            `json:"baseline_status"`
	MaxParameters     int            `json:"max_parameters"`
	ParametersChecked int            `json:"parameters_checked"`
	Findings          []crlfProbeHit `json:"findings"`
	Notes             []string       `json:"notes"`
	NextActions       []vulnFollowUp `json:"next_actions,omitempty"`
}

type crlfProbeHit struct {
	Parameter string `json:"parameter"`
	Technique string `json:"technique"`
	Status    int    `json:"status"`
	Evidence  string `json:"evidence"`
}

type crlfProbeTechnique struct {
	name   string
	suffix string
}

var crlfProbeTechniques = []crlfProbeTechnique{
	{name: "encoded-crlf", suffix: "\r\n" + crlfProbeMarkerHeader + ": 1"},
	{name: "encoded-lf", suffix: "\n" + crlfProbeMarkerHeader + ": 1"},
	// 某些链路会再次 URL 解码；这里只插入百分号序列，不含裸控制字符。
	{name: "double-encoded-crlf", suffix: "%0d%0a" + crlfProbeMarkerHeader + ":%201"},
}

func crlfProbeAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	timeout := argInt(args, "timeout_sec", crlfProbeDefaultTimeout)
	if timeout < 1 || timeout > paramProbeMaxTimeout {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	scope, err := scopeOrErr(ctx, "crlf_probe")
	if err != nil {
		return nil, nil, err
	}
	res, err := runCrlfProbe(ctx, scope, argString(args, "url"), timeout)
	if err != nil {
		return nil, nil, err
	}
	return res, []any{res}, nil
}

// runCrlfProbe 对已存在的 GET 查询参数追加三类换行变体，只有基线不存在而探测响应新出现受控头才报告信号。
// 正文反射、状态码变化或传输错误均不算命中；该工具不校验缓存污染、会话固定或 XSS 等后续影响。
func runCrlfProbe(ctx context.Context, scope Scope, rawURL string, timeoutSec int) (*crlfProbeResult, error) {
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
	names := make([]string, 0, len(query))
	for name := range query {
		if paramProbeValidName(name) {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: url 没有可探测的合法查询参数", ErrParamInvalid)
	}
	if len(names) > crlfProbeMaxParams {
		return nil, fmt.Errorf("%w: url 查询参数超过 %d 个，请缩小到有限的待测参数", ErrParamInvalid, crlfProbeMaxParams)
	}

	baselineURL := *u
	baselineURL.RawQuery = query.Encode()
	baselineURL.Fragment = ""
	client := SafeHTTPClient(scope, 0, 0)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	baseline, err := paramProbeFetch(ctx, client, baselineURL.String(), &baselineURL, time.Duration(timeoutSec)*time.Second)
	if err != nil {
		return nil, fmt.Errorf("crlf_probe 基线请求失败: %s", webSurfaceSafeError(err, &baselineURL))
	}
	res := &crlfProbeResult{
		Target:         paramProbeSanitizedURL(u),
		RequestCount:   1,
		BaselineStatus: baseline.status,
		MaxParameters:  crlfProbeMaxParams,
		Findings:       make([]crlfProbeHit, 0),
		Notes: []string{
			"仅发送匿名 GET，不携带 Cookie、Authorization 或自定义请求头，不跟随重定向。",
			"只检查受控响应头是否相对基线新出现；正文反射、错误页、状态码变化和传输错误均不计为命中。",
			"结果不回显参数值、请求查询、响应头原文或正文；其他参数、请求方法、编码链和后端头处理可能不同。",
		},
	}
	if hasCrlfProbeMarker(baseline.headers) {
		res.Notes = append(res.Notes, "基线响应已包含同名受控头，无法用该头区分注入效果，未发送变体。")
		return res, nil
	}
	for _, name := range names {
		res.ParametersChecked++
		for _, technique := range crlfProbeTechniques {
			values := paramProbeCloneValues(query)
			values.Set(name, values.Get(name)+technique.suffix)
			probeURL := *u
			probeURL.RawQuery = values.Encode()
			probeURL.Fragment = ""
			res.RequestCount++
			probe, err := paramProbeFetch(ctx, client, probeURL.String(), &probeURL, time.Duration(timeoutSec)*time.Second)
			if err != nil {
				// 错误可能来自目标返回了格式错误的响应或链路中断；没有可解析的响应头就不宣称注入成功。
				res.Notes = append(res.Notes, fmt.Sprintf("参数 %s 的 %s 试探未获得可解析响应，未计为命中。", name, technique.name))
				continue
			}
			if hasCrlfProbeMarker(probe.headers) {
				res.Findings = append(res.Findings, crlfProbeHit{
					Parameter: name,
					Technique: technique.name,
					Status:    probe.status,
					Evidence:  crlfProbeEvidence,
				})
			}
		}
	}
	if len(res.Findings) > 0 {
		res.Notes = append(res.Notes, "仅观察到受控响应头相对基线新出现，未证明响应拆分、缓存污染、会话固定、脚本执行或任意头值控制。")
	}
	res.NextActions = buildCrlfProbeFollowUps(res)
	return res, nil
}

func hasCrlfProbeMarker(headers http.Header) bool {
	for _, value := range headers.Values(crlfProbeMarkerHeader) {
		if strings.TrimSpace(value) == "1" {
			return true
		}
	}
	return false
}
