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

// cors_probe 对一个 http(s) URL 做有界的匿名 CORS 响应头观测：先发无 Origin
// 的基线 GET，再发携带随机保留域 Origin 的 GET。它只报告 Allow-Origin 与
// Allow-Credentials 的策略组合及 Vary 线索，不回显 Origin 或响应头原值，
// 不携带 Cookie/Authorization，也不把策略信号直接认定为数据可被窃取。
const (
	corsProbeDefaultTimeout = 5
	corsProbeBodyDrainLimit = int64(64 << 10)
)

type corsProbeResult struct {
	Target                              string         `json:"target"`
	NextActions                         []vulnFollowUp `json:"next_actions,omitempty"`
	BaselineStatus                      int            `json:"baseline_status"`
	ProbeStatus                         int            `json:"probe_status"`
	RequestCount                        int            `json:"request_count"`
	PerRequestTimeoutSeconds            int            `json:"per_request_timeout_seconds"`
	AllowOriginPresent                  bool           `json:"allow_origin_present"`
	AllowOriginMultiple                 bool           `json:"allow_origin_multiple"`
	AllowOriginWildcard                 bool           `json:"allow_origin_wildcard"`
	AllowOriginReflectsControlledOrigin bool           `json:"allow_origin_reflects_controlled_origin"`
	CredentialsAllowed                  bool           `json:"credentials_allowed"`
	VaryIncludesOrigin                  bool           `json:"vary_includes_origin"`
	VaryStar                            bool           `json:"vary_star"`
	Classification                      string         `json:"classification"`
	Notes                               []string       `json:"notes"`
}

type corsProbeResponse struct {
	status    int
	allowOrig []string
	allowCred []string
	vary      []string
}

func corsProbeAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	timeout := argInt(args, "timeout_sec", corsProbeDefaultTimeout)
	if timeout < 1 || timeout > paramProbeMaxTimeout {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	scope, err := scopeOrErr(ctx, "cors_probe")
	if err != nil {
		return nil, nil, err
	}
	res, err := runCorsProbe(ctx, scope, argString(args, "url"), timeout)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func runCorsProbe(ctx context.Context, scope Scope, rawURL string, timeoutSec int) (*corsProbeResult, error) {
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
	requestURL := *u
	requestURL.Fragment = ""
	requestURL.User = nil
	safeURL := requestURL
	safeURL.RawQuery = ""
	origin, err := corsProbeControlledOrigin()
	if err != nil {
		return nil, fmt.Errorf("cors_probe 生成受控 Origin 失败: %w", err)
	}
	client := SafeHTTPClient(scope, 0, 0)
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	timeout := time.Duration(timeoutSec) * time.Second

	baseline, err := corsProbeFetch(ctx, client, requestURL.String(), &safeURL, "", timeout)
	if err != nil {
		return nil, fmt.Errorf("cors_probe 基线请求失败: %s", webSurfaceSafeError(err, &safeURL))
	}
	probe, err := corsProbeFetch(ctx, client, requestURL.String(), &safeURL, origin, timeout)
	if err != nil {
		return nil, fmt.Errorf("cors_probe 受控 Origin 请求失败: %s", webSurfaceSafeError(err, &safeURL))
	}

	allowOrigins := corsProbeNonEmpty(probe.allowOrig)
	res := &corsProbeResult{
		Target:                   paramProbeSanitizedURL(u),
		BaselineStatus:           baseline.status,
		ProbeStatus:              probe.status,
		RequestCount:             2,
		PerRequestTimeoutSeconds: timeoutSec,
		AllowOriginPresent:       len(allowOrigins) > 0,
		AllowOriginMultiple:      len(allowOrigins) > 1,
		CredentialsAllowed:       corsProbeContainsTrue(probe.allowCred),
		Notes: []string{
			"仅发送匿名 GET；不携带 Cookie、Authorization 或自定义敏感请求头，不跟随重定向。",
			"classification 仅描述受控 Origin 请求观察到的 CORS 响应头组合；未验证响应正文、实际登录态或跨域数据可读性。",
		},
	}
	res.VaryIncludesOrigin, res.VaryStar = corsProbeVarySignals(probe.vary)
	switch {
	case len(allowOrigins) == 0:
		res.Classification = "no_allow_origin"
	case len(allowOrigins) > 1:
		res.Classification = "ambiguous_allow_origin"
	case allowOrigins[0] == "*":
		res.AllowOriginWildcard = true
		res.Classification = "wildcard"
		if res.CredentialsAllowed {
			res.Classification = "wildcard_with_credentials_invalid"
		}
	case allowOrigins[0] == origin:
		res.AllowOriginReflectsControlledOrigin = true
		res.Classification = "reflected_origin_no_credentials"
		if res.CredentialsAllowed {
			res.Classification = "reflected_origin_with_credentials"
		}
	default:
		res.Classification = "fixed_origin"
	}
	res.NextActions = buildCorsProbeFollowUps(res)
	return res, nil
}

func corsProbeControlledOrigin() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "https://artex-" + hex.EncodeToString(buf) + ".invalid", nil
}

func corsProbeFetch(ctx context.Context, client *http.Client, rawURL string, safeURL *url.URL, origin string, timeout time.Duration) (*corsProbeResponse, error) {
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("构造请求失败: %s", webSurfaceSafeError(err, safeURL))
	}
	req.Header.Set("Accept", "*/*")
	if origin != "" {
		req.Header.Set("Origin", origin)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("请求失败: %s", webSurfaceSafeError(err, safeURL))
	}
	defer resp.Body.Close()
	if _, _, err := readHTTPBodyLimited(resp.Body, corsProbeBodyDrainLimit); err != nil {
		return nil, fmt.Errorf("读取响应失败: %s", webSurfaceSafeError(err, safeURL))
	}
	return &corsProbeResponse{
		status:    resp.StatusCode,
		allowOrig: resp.Header.Values("Access-Control-Allow-Origin"),
		allowCred: resp.Header.Values("Access-Control-Allow-Credentials"),
		vary:      resp.Header.Values("Vary"),
	}, nil
}

func corsProbeNonEmpty(values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func corsProbeContainsTrue(values []string) bool {
	for _, v := range values {
		if strings.EqualFold(strings.TrimSpace(v), "true") {
			return true
		}
	}
	return false
}

func corsProbeVarySignals(values []string) (includesOrigin, star bool) {
	for _, line := range values {
		for _, token := range strings.Split(line, ",") {
			switch strings.ToLower(strings.TrimSpace(token)) {
			case "origin":
				includesOrigin = true
			case "*":
				star = true
			}
		}
	}
	return includesOrigin, star
}
