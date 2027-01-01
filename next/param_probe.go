package next

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// param_probe 对单个 URL 的查询参数做有界主动探测：每个参数只替换一次，
// 发送匿名 GET，不跟随重定向，并与同一 URL 的基线响应比较。它只报告
// 可复核的回显/状态/长度信号，不把信号直接认定为漏洞或可利用。
const (
	paramProbeDefaultTimeout = 5
	paramProbeMaxTimeout     = 15
	paramProbeMaxParams      = 32
	paramProbeMaxURLLength   = 2048
	paramProbeBodyLimit      = int64(512 << 10)
)

var paramProbeNameRE = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,64}$`)

type paramProbeObservation struct {
	Name                     string   `json:"name"`
	ProbeStatus              int      `json:"probe_status"`
	ProbeBodyBytes           int      `json:"probe_body_bytes"`
	ProbeTruncated           bool     `json:"probe_truncated"`
	BodyBytesDelta           int      `json:"body_bytes_delta"`
	StatusChanged            bool     `json:"status_changed"`
	BodyLengthChanged        bool     `json:"body_length_changed"`
	MarkerReflected          bool     `json:"marker_reflected"`
	RawSpecialCharsReflected bool     `json:"raw_special_chars_reflected"`
	Signals                  []string `json:"signals,omitempty"`
}

type paramProbeResult struct {
	Target                   string                  `json:"target"`
	NextActions              []vulnFollowUp          `json:"next_actions,omitempty"`
	BaselineStatus           int                     `json:"baseline_status"`
	BaselineBodyBytes        int                     `json:"baseline_body_bytes"`
	BaselineTruncated        bool                    `json:"baseline_truncated"`
	BaselineContentKind      string                  `json:"baseline_content_kind"`
	Observations             []paramProbeObservation `json:"observations"`
	RequestCount             int                     `json:"request_count"`
	PerRequestTimeoutSeconds int                     `json:"per_request_timeout_seconds"`
	BodyLimitBytes           int64                   `json:"body_limit_bytes"`
	SkippedUnsupportedNames  int                     `json:"skipped_unsupported_names"`
	Notes                    []string                `json:"notes"`
}

type paramProbeResponse struct {
	status      int
	contentKind string
	body        []byte
	truncated   bool
	headers     http.Header
}

func paramProbeAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	timeout := argInt(args, "timeout_sec", paramProbeDefaultTimeout)
	if timeout < 1 || timeout > paramProbeMaxTimeout {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	scope, err := scopeOrErr(ctx, "param_probe")
	if err != nil {
		return nil, nil, err
	}
	res, err := runParamProbe(ctx, scope, argString(args, "url"), argString(args, "params"), timeout)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func runParamProbe(ctx context.Context, scope Scope, rawURL, namesSpec string, timeoutSec int) (*paramProbeResult, error) {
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
	names, skipped, err := paramProbeSelectNames(query, namesSpec)
	if err != nil {
		return nil, err
	}
	baselineValues := paramProbeCloneValues(query)
	baselineURL := *u
	baselineURL.RawQuery = baselineValues.Encode()
	baselineURL.Fragment = ""
	client := SafeHTTPClient(scope, 0, 0)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	baseline, err := paramProbeFetch(ctx, client, baselineURL.String(), &baselineURL, time.Duration(timeoutSec)*time.Second)
	if err != nil {
		return nil, fmt.Errorf("param_probe 基线请求失败: %s", webSurfaceSafeError(err, &baselineURL))
	}
	res := &paramProbeResult{
		Target:                   paramProbeSanitizedURL(u),
		BaselineStatus:           baseline.status,
		BaselineBodyBytes:        len(baseline.body),
		BaselineTruncated:        baseline.truncated,
		BaselineContentKind:      baseline.contentKind,
		Observations:             make([]paramProbeObservation, 0, len(names)),
		RequestCount:             1,
		PerRequestTimeoutSeconds: timeoutSec,
		BodyLimitBytes:           paramProbeBodyLimit,
		SkippedUnsupportedNames:  skipped,
		Notes: []string{
			"仅发送匿名 GET；不携带 Cookie、Authorization 或自定义请求头，不跟随重定向。",
			"marker_reflected 表示本次随机标记出现在响应正文中，是参数回显信号；raw_special_chars_reflected 仅表示单引号、双引号和尖括号原样出现，不证明脚本可执行、存在 XSS 或其他漏洞。",
			"status_changed/body_length_changed 只是与单次基线响应的差异，可能来自动态页面、编码差异或目标端副作用；截断响应只比较实际读取的字节数。",
			"不回显响应正文、响应头、原始查询值或随机标记；结果只覆盖指定查询参数，不代表其他参数、请求方法或漏洞类型。",
		},
	}
	for _, name := range names {
		values := paramProbeCloneValues(query)
		marker, err := paramProbeMarker()
		if err != nil {
			return nil, fmt.Errorf("param_probe 生成随机标记失败: %w", err)
		}
		values.Set(name, marker)
		probeURL := *u
		probeURL.RawQuery = values.Encode()
		probeURL.Fragment = ""
		probe, err := paramProbeFetch(ctx, client, probeURL.String(), &probeURL, time.Duration(timeoutSec)*time.Second)
		res.RequestCount++
		if err != nil {
			return nil, fmt.Errorf("param_probe 探测参数 %s 失败: %s", name, webSurfaceSafeError(err, &probeURL))
		}
		baseMarker := marker[:len(marker)-4]
		obs := paramProbeObservation{
			Name:                     name,
			ProbeStatus:              probe.status,
			ProbeBodyBytes:           len(probe.body),
			ProbeTruncated:           probe.truncated,
			BodyBytesDelta:           len(probe.body) - len(baseline.body),
			StatusChanged:            probe.status != baseline.status,
			BodyLengthChanged:        len(probe.body) != len(baseline.body),
			MarkerReflected:          bytes.Contains(probe.body, []byte(baseMarker)),
			RawSpecialCharsReflected: bytes.Contains(probe.body, []byte(marker)),
		}
		if obs.MarkerReflected {
			obs.Signals = append(obs.Signals, "marker_reflected")
		}
		if obs.RawSpecialCharsReflected {
			obs.Signals = append(obs.Signals, "raw_special_chars_reflected")
		}
		if obs.StatusChanged {
			obs.Signals = append(obs.Signals, "status_changed")
		}
		if obs.BodyLengthChanged {
			obs.Signals = append(obs.Signals, "body_length_changed")
		}
		res.Observations = append(res.Observations, obs)
	}
	res.NextActions = buildParamProbeFollowUps(res)
	return res, nil
}

func paramProbeSelectNames(query url.Values, spec string) ([]string, int, error) {
	if strings.TrimSpace(spec) == "" {
		names := make([]string, 0, len(query))
		skipped := 0
		for name := range query {
			if !paramProbeValidName(name) {
				skipped++
				continue
			}
			names = append(names, name)
		}
		sort.Strings(names)
		if len(names) == 0 {
			return nil, skipped, fmt.Errorf("%w: url 没有可探测的查询参数，请通过 params 指定 1..%d 个名称", ErrParamInvalid, paramProbeMaxParams)
		}
		if len(names) > paramProbeMaxParams {
			return nil, skipped, fmt.Errorf("%w: url 查询参数超过 %d 个，请通过 params 明确选择", ErrParamInvalid, paramProbeMaxParams)
		}
		return names, skipped, nil
	}
	parts := strings.Split(spec, ",")
	names := make([]string, 0, len(parts))
	seen := map[string]bool{}
	for _, name := range parts {
		if !paramProbeValidName(name) {
			return nil, 0, fmt.Errorf("%w: params 含无效参数名（仅允许字母、数字、_、.、-，单个 1..64 字符）", ErrParamInvalid)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		names = append(names, name)
		if len(names) > paramProbeMaxParams {
			return nil, 0, fmt.Errorf("%w: params 最多 %d 个不同名称", ErrParamInvalid, paramProbeMaxParams)
		}
	}
	if len(names) == 0 {
		return nil, 0, fmt.Errorf("%w: params 未指定参数名", ErrParamInvalid)
	}
	return names, 0, nil
}

func paramProbeValidName(name string) bool {
	return !strings.HasPrefix(name, "-") && paramProbeNameRE.MatchString(name)
}

func paramProbeCloneValues(in url.Values) url.Values {
	out := make(url.Values, len(in)+1)
	for k, v := range in {
		out[k] = append([]string(nil), v...)
	}
	return out
}

func paramProbeMarker() (string, error) {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "artex" + hex.EncodeToString(buf) + "'\"<>", nil
}

func paramProbeFetch(ctx context.Context, client *http.Client, rawURL string, safeURL *url.URL, timeout time.Duration) (*paramProbeResponse, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("构造请求失败: %s", webSurfaceSafeError(err, safeURL))
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/json,text/plain;q=0.9,*/*;q=0.1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %s", webSurfaceSafeError(err, safeURL))
	}
	defer resp.Body.Close()
	body, truncated, err := readHTTPBodyLimited(resp.Body, paramProbeBodyLimit)
	if err != nil {
		return nil, fmt.Errorf("读取响应失败: %s", webSurfaceSafeError(err, safeURL))
	}
	return &paramProbeResponse{
		status:      resp.StatusCode,
		contentKind: paramProbeContentKind(resp.Header.Get("Content-Type")),
		body:        body,
		truncated:   truncated,
		headers:     resp.Header.Clone(),
	}, nil
}

func paramProbeContentKind(contentType string) string {
	ct := strings.ToLower(strings.TrimSpace(strings.Split(contentType, ";")[0]))
	switch {
	case ct == "text/html" || ct == "application/xhtml+xml":
		return "html"
	case ct == "application/json" || strings.HasSuffix(ct, "+json"):
		return "json"
	case strings.HasPrefix(ct, "text/"):
		return "text"
	case ct == "":
		return "missing"
	default:
		return "other"
	}
}

func paramProbeSanitizedURL(u *url.URL) string {
	if u == nil {
		return ""
	}
	c := *u
	c.RawQuery = ""
	c.Fragment = ""
	c.User = nil
	return c.String()
}
