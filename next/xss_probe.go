package next

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// xss_probe 只观察一个惰性、不可执行的随机标记是否在 HTML 响应中按原字节
// 回显。它不发送事件处理器或脚本，不渲染响应，也不把反射信号当作脚本执行。
const (
	xssProbeDefaultTimeout = 5
	xssProbeMaxParams      = 8
)

var xssProbeDefaultParams = []string{"q", "query", "search", "keyword", "name", "comment", "content", "message"}

type xssProbeObservation struct {
	Name            string `json:"name"`
	MarkerReflected bool   `json:"marker_reflected"`
	Signal          bool   `json:"signal"`
	ContentKind     string `json:"content_kind,omitempty"`
}

type xssProbeResult struct {
	Target                   string                `json:"target"`
	NextActions              []vulnFollowUp        `json:"next_actions,omitempty"`
	BaselineStatus           int                   `json:"baseline_status"`
	BaselineBodyBytes        int                   `json:"baseline_body_bytes"`
	BaselineTruncated        bool                  `json:"baseline_truncated"`
	RequestCount             int                   `json:"request_count"`
	PerRequestTimeoutSeconds int                   `json:"per_request_timeout_seconds"`
	BodyLimitBytes           int64                 `json:"body_limit_bytes"`
	Observations             []xssProbeObservation `json:"observations"`
	Notes                    []string              `json:"notes"`
}

func xssProbeAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	timeout := argInt(args, "timeout_sec", xssProbeDefaultTimeout)
	if timeout < 1 || timeout > paramProbeMaxTimeout {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	scope, err := scopeOrErr(ctx, "xss_probe")
	if err != nil {
		return nil, nil, err
	}
	res, err := runXssProbe(ctx, scope, argString(args, "url"), argString(args, "params"), timeout)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

// xssProbeMarkers 返回纯字母数字的反射标记，以及附加引号、尖括号、斜杠和
// 等号的惰性上下文标记。两者都不含脚本、事件处理器或可执行的 HTML 标签。
func xssProbeMarkers() (harmless, special string, err error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	harmless = "artx" + hex.EncodeToString(buf)
	return harmless, harmless + "\"'<>/=", nil
}

func runXssProbe(ctx context.Context, scope Scope, rawURL, namesSpec string, timeoutSec int) (*xssProbeResult, error) {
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
	names, err := xssProbeSelectNames(namesSpec)
	if err != nil {
		return nil, err
	}
	harmless, special, err := xssProbeMarkers()
	if err != nil {
		return nil, fmt.Errorf("xss_probe 生成随机标记失败: %w", err)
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
		return nil, fmt.Errorf("xss_probe 基线请求失败: %s", webSurfaceSafeError(err, &safeURL))
	}
	res := &xssProbeResult{
		Target:                   paramProbeSanitizedURL(u),
		BaselineStatus:           baseline.status,
		BaselineBodyBytes:        len(baseline.body),
		BaselineTruncated:        baseline.truncated,
		RequestCount:             1,
		PerRequestTimeoutSeconds: timeoutSec,
		BodyLimitBytes:           paramProbeBodyLimit,
		Observations:             make([]xssProbeObservation, 0, len(names)),
		Notes: []string{
			"仅发送匿名 GET；不携带 Cookie、Authorization 或自定义请求头，不跟随重定向，不在浏览器中渲染响应。",
			"先发送纯随机字母数字标记，仅在未截断的 2xx HTML 响应正文中出现该标记时，再发送带引号、尖括号、斜杠和等号的惰性标记。",
			"signal 仅表示完整惰性标记在 2xx HTML 正文中按原字节出现；不发送脚本、事件处理器或浏览器验证，不证明存在 XSS、可执行脚本、输出上下文或可利用性。HTML 编码、字符过滤、缓存与动态内容都可能影响信号。",
			"不返回随机标记、查询值、正文或响应头；下一步应以 http_replay 复核原始编码与 HTML/JS 输出上下文，并在受控浏览器中确认。",
		},
	}
	baselineEligible := baseline.status >= 200 && baseline.status < 300 && !baseline.truncated &&
		!bytes.Contains(baseline.body, []byte(harmless))
	fetchMarker := func(name, value string) (*paramProbeResponse, error) {
		values := paramProbeCloneValues(query)
		values.Set(name, value)
		probeURL := *u
		probeURL.RawQuery = values.Encode()
		probeURL.Fragment = ""
		probeURL.User = nil
		resp, err := paramProbeFetch(ctx, client, probeURL.String(), &safeURL, timeout)
		res.RequestCount++
		if err != nil {
			return nil, fmt.Errorf("xss_probe 探测参数 %s 失败: %s", name, webSurfaceSafeError(err, &safeURL))
		}
		return resp, nil
	}
	for _, name := range names {
		obs := xssProbeObservation{Name: name}
		harmlessResp, err := fetchMarker(name, harmless)
		if err != nil {
			return nil, err
		}
		if harmlessResp.status >= 200 && harmlessResp.status < 300 && !harmlessResp.truncated &&
			harmlessResp.contentKind == "html" && bytes.Contains(harmlessResp.body, []byte(harmless)) {
			obs.MarkerReflected = true
			obs.ContentKind = "html"
			specialResp, err := fetchMarker(name, special)
			if err != nil {
				return nil, err
			}
			obs.Signal = baselineEligible && specialResp.status >= 200 && specialResp.status < 300 &&
				!specialResp.truncated && specialResp.contentKind == "html" &&
				bytes.Contains(specialResp.body, []byte(special))
		}
		res.Observations = append(res.Observations, obs)
	}
	res.NextActions = buildXssProbeFollowUps(res)
	return res, nil
}

func xssProbeSelectNames(spec string) ([]string, error) {
	if spec == "" {
		return append([]string(nil), xssProbeDefaultParams...), nil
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
		if len(names) > xssProbeMaxParams {
			return nil, fmt.Errorf("%w: params 最多 %d 个不同名称", ErrParamInvalid, xssProbeMaxParams)
		}
	}
	return names, nil
}
