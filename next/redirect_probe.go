package next

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// redirect_probe 对单个 URL 的候选查询参数做有界开放重定向信号探测。
// 它只把一个参数替换为本次随机的保留域 URL，发送匿名 GET 并观察是否被
// 3xx Location 指向该受控主机；不跟随跳转，也不分析正文或脚本跳转。
const (
	redirectProbeDefaultTimeout = 5
	redirectProbeMaxParams      = 12
	redirectProbeBodyDrainLimit = int64(64 << 10)
)

var redirectProbeDefaultParams = []string{
	"next", "url", "redirect", "redirect_uri", "return", "return_to",
	"returnUrl", "continue", "dest", "destination", "target", "to",
}

type redirectProbeObservation struct {
	Name                     string `json:"name"`
	ProbeStatus              int    `json:"probe_status"`
	Classification           string `json:"classification"`
	ControlledExternalTarget bool   `json:"controlled_external_redirect"`
}

type redirectProbeResult struct {
	Target                   string                     `json:"target"`
	NextActions              []vulnFollowUp             `json:"next_actions,omitempty"`
	BaselineStatus           int                        `json:"baseline_status"`
	RequestCount             int                        `json:"request_count"`
	PerRequestTimeoutSeconds int                        `json:"per_request_timeout_seconds"`
	MatchedParams            []string                   `json:"matched_params"`
	Observations             []redirectProbeObservation `json:"observations"`
	Notes                    []string                   `json:"notes"`
}

type redirectProbeResponse struct {
	status    int
	locations []string
}

func redirectProbeAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	timeout := argInt(args, "timeout_sec", redirectProbeDefaultTimeout)
	if timeout < 1 || timeout > paramProbeMaxTimeout {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	scope, err := scopeOrErr(ctx, "redirect_probe")
	if err != nil {
		return nil, nil, err
	}
	res, err := runRedirectProbe(ctx, scope, argString(args, "url"), argString(args, "params"), timeout)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func runRedirectProbe(ctx context.Context, scope Scope, rawURL, namesSpec string, timeoutSec int) (*redirectProbeResult, error) {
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
	names, err := redirectProbeSelectNames(namesSpec)
	if err != nil {
		return nil, err
	}
	canaryHost, canaryURL, err := redirectProbeControlledTarget()
	if err != nil {
		return nil, fmt.Errorf("redirect_probe 生成受控目标失败: %w", err)
	}
	baselineURL := *u
	baselineURL.Fragment = ""
	baselineURL.User = nil
	safeURL := baselineURL
	safeURL.RawQuery = ""
	client := SafeHTTPClient(scope, 0, 0)
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	timeout := time.Duration(timeoutSec) * time.Second

	baseline, err := redirectProbeFetch(ctx, client, baselineURL.String(), &safeURL, timeout)
	if err != nil {
		return nil, fmt.Errorf("redirect_probe 基线请求失败: %s", webSurfaceSafeError(err, &safeURL))
	}
	res := &redirectProbeResult{
		Target:                   paramProbeSanitizedURL(u),
		BaselineStatus:           baseline.status,
		RequestCount:             1,
		PerRequestTimeoutSeconds: timeoutSec,
		MatchedParams:            make([]string, 0),
		Observations:             make([]redirectProbeObservation, 0, len(names)),
		Notes: []string{
			"仅发送匿名 GET；不携带 Cookie、Authorization 或自定义请求头，不跟随重定向。",
			"仅对 3xx 响应的 Location 响应头分类；不解析 HTML meta refresh、脚本跳转或 Refresh 响应头，不回显 Location 原值、候选值、响应头或正文。",
			"controlled_external_redirect 只表示本次注入的随机 .invalid 受控主机出现在 Location 中；该保留域不会被解析或访问。信号不证明漏洞可利用、真实用户可被诱导或存在白名单绕过，仍须 http_replay 和人工复核业务预期。",
		},
	}
	for _, name := range names {
		values := paramProbeCloneValues(query)
		values.Set(name, canaryURL)
		probeURL := *u
		probeURL.RawQuery = values.Encode()
		probeURL.Fragment = ""
		probe, err := redirectProbeFetch(ctx, client, probeURL.String(), &safeURL, timeout)
		res.RequestCount++
		if err != nil {
			return nil, fmt.Errorf("redirect_probe 探测参数 %s 失败: %s", name, webSurfaceSafeError(err, &safeURL))
		}
		classification := redirectProbeClassify(probe.status, probe.locations, &probeURL, canaryHost)
		obs := redirectProbeObservation{
			Name:           name,
			ProbeStatus:    probe.status,
			Classification: classification,
		}
		if classification == "controlled_external_redirect" {
			obs.ControlledExternalTarget = true
			res.MatchedParams = append(res.MatchedParams, name)
		}
		res.Observations = append(res.Observations, obs)
	}
	res.NextActions = buildRedirectProbeFollowUps(res)
	return res, nil
}

func redirectProbeSelectNames(spec string) ([]string, error) {
	if strings.TrimSpace(spec) == "" {
		return append([]string(nil), redirectProbeDefaultParams...), nil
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
		if len(names) > redirectProbeMaxParams {
			return nil, fmt.Errorf("%w: params 最多 %d 个不同名称", ErrParamInvalid, redirectProbeMaxParams)
		}
	}
	return names, nil
}

func redirectProbeControlledTarget() (host, rawURL string, err error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	host = "artex-" + hex.EncodeToString(buf) + ".invalid"
	return host, "https://" + host + "/redirect-probe", nil
}

func redirectProbeFetch(ctx context.Context, client *http.Client, rawURL string, safeURL *url.URL, timeout time.Duration) (*redirectProbeResponse, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("构造请求失败: %s", webSurfaceSafeError(err, safeURL))
	}
	req.Header.Set("Accept", "*/*")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %s", webSurfaceSafeError(err, safeURL))
	}
	defer resp.Body.Close()
	if _, _, err := readHTTPBodyLimited(resp.Body, redirectProbeBodyDrainLimit); err != nil {
		return nil, fmt.Errorf("读取响应失败: %s", webSurfaceSafeError(err, safeURL))
	}
	return &redirectProbeResponse{status: resp.StatusCode, locations: resp.Header.Values("Location")}, nil
}

func redirectProbeClassify(status int, locations []string, requestURL *url.URL, canaryHost string) string {
	if status < 300 || status > 399 {
		return "not_redirect"
	}
	nonEmpty := make([]string, 0, len(locations))
	for _, value := range locations {
		if value = strings.TrimSpace(value); value != "" {
			nonEmpty = append(nonEmpty, value)
		}
	}
	if len(nonEmpty) == 0 {
		return "redirect_without_location"
	}
	if len(nonEmpty) > 1 {
		return "ambiguous_location"
	}
	location, err := url.Parse(nonEmpty[0])
	if err != nil || requestURL == nil {
		return "other_location"
	}
	resolved := requestURL.ResolveReference(location)
	if (resolved.Scheme == "http" || resolved.Scheme == "https") && strings.EqualFold(resolved.Hostname(), canaryHost) {
		return "controlled_external_redirect"
	}
	return "other_location"
}
