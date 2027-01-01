package next

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// path_traversal_probe 只尝试少量常见绝对路径、父目录和编码穿越形式，
// 从响应是否出现目标操作系统证明文件的稳定结构判断越界读取信号。
// 结果不返回路径载荷、文件内容或响应头。
const (
	traversalProbeDefaultTimeout = 5
	traversalProbeMaxParams      = 2
)

type traversalProbeVector struct {
	ID      string
	Family  string
	Payload string
}

var traversalProbeVectors = []traversalProbeVector{
	{ID: "absolute_unix", Family: "unix_passwd", Payload: "/etc/passwd"},
	{ID: "dotdot_unix", Family: "unix_passwd", Payload: "../../../../../../../../etc/passwd"},
	{ID: "double_slash_dotdot_unix", Family: "unix_passwd", Payload: "..//..//..//..//..//..//etc/passwd"},
	{ID: "nested_dotdot_unix", Family: "unix_passwd", Payload: "....//....//....//....//....//....//etc/passwd"},
	{ID: "encoded_dotdot_unix", Family: "unix_passwd", Payload: "%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2f%2e%2e%2fetc%2fpasswd"},
	{ID: "backslash_windows", Family: "windows_winini", Payload: `..\..\..\..\..\..\windows\win.ini`},
	{ID: "absolute_windows", Family: "windows_winini", Payload: `C:\Windows\win.ini`},
}

var traversalPasswdPattern = regexp.MustCompile(`root:[^:\r\n]{0,16}:0:0:`)

type traversalProbeObservation struct {
	Name     string   `json:"name"`
	Signal   bool     `json:"signal"`
	Families []string `json:"families,omitempty"`
	Vectors  []string `json:"vectors,omitempty"`
}

type traversalProbeResult struct {
	Target                   string                      `json:"target"`
	NextActions              []vulnFollowUp              `json:"next_actions,omitempty"`
	BaselineStatus           int                         `json:"baseline_status"`
	BaselineBodyBytes        int                         `json:"baseline_body_bytes"`
	BaselineTruncated        bool                        `json:"baseline_truncated"`
	RequestCount             int                         `json:"request_count"`
	PerRequestTimeoutSeconds int                         `json:"per_request_timeout_seconds"`
	BodyLimitBytes           int64                       `json:"body_limit_bytes"`
	Observations             []traversalProbeObservation `json:"observations"`
	Notes                    []string                    `json:"notes"`
}

func traversalProbeAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	timeout := argInt(args, "timeout_sec", traversalProbeDefaultTimeout)
	if timeout < 1 || timeout > paramProbeMaxTimeout {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	scope, err := scopeOrErr(ctx, "path_traversal_probe")
	if err != nil {
		return nil, nil, err
	}
	res, err := runPathTraversalProbe(ctx, scope, argString(args, "url"), argString(args, "params"), timeout)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func traversalPasswdSignal(body []byte) bool {
	return traversalPasswdPattern.Match(body)
}

func traversalWinIniSignal(body []byte) bool {
	lower := bytes.ToLower(body)
	return bytes.Contains(lower, []byte("[fonts]")) &&
		(bytes.Contains(lower, []byte("[extensions]")) || bytes.Contains(lower, []byte("for 16-bit app support")))
}

func traversalFamilySignal(family string, body []byte) bool {
	switch family {
	case "unix_passwd":
		return traversalPasswdSignal(body)
	case "windows_winini":
		return traversalWinIniSignal(body)
	default:
		return false
	}
}

func runPathTraversalProbe(ctx context.Context, scope Scope, rawURL, namesSpec string, timeoutSec int) (*traversalProbeResult, error) {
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
	names, err := traversalProbeSelectNames(query, namesSpec)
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
		return nil, fmt.Errorf("path_traversal_probe 基线请求失败: %s", webSurfaceSafeError(err, &safeURL))
	}
	res := &traversalProbeResult{
		Target:                   paramProbeSanitizedURL(u),
		BaselineStatus:           baseline.status,
		BaselineBodyBytes:        len(baseline.body),
		BaselineTruncated:        baseline.truncated,
		RequestCount:             1,
		PerRequestTimeoutSeconds: timeoutSec,
		BodyLimitBytes:           paramProbeBodyLimit,
		Observations:             make([]traversalProbeObservation, 0, len(names)),
		Notes: []string{
			"仅发送匿名 GET；不携带 Cookie、Authorization 或自定义请求头，不跟随重定向。",
			"对每个候选参数尝试少量 Unix 绝对路径/父目录穿越及 Windows 反斜杠路径变体，只依据响应中是否出现目标操作系统证明文件的稳定结构判断；不执行系统命令，不探测或下载业务数据文件。",
			"只有基线为未截断的 2xx 且不含任一证明结构、探测响应为未截断的 2xx 且出现该路径族对应的证明结构时才记录信号；不回显路径、文件内容、随机数据或响应头。",
			"signal 只表示响应包含疑似越界读取证明文件的特征，不证明完整文件内容已泄露、可读取任意文件、具备写权限或可控内容包含；应用本来展示类似文本、模拟响应、缓存或错误页面仍可能造成误报。下一步应以 http_replay 在隔离上下文人工复核边界。",
		},
	}
	baselineEligible := baseline.status >= 200 && baseline.status < 300 && !baseline.truncated &&
		!traversalPasswdSignal(baseline.body) && !traversalWinIniSignal(baseline.body)
	for _, name := range names {
		obs := traversalProbeObservation{Name: name}
		for _, vector := range traversalProbeVectors {
			values := paramProbeCloneValues(query)
			values.Set(name, vector.Payload)
			probeURL := *u
			probeURL.RawQuery = values.Encode()
			probeURL.Fragment = ""
			probeURL.User = nil
			resp, err := paramProbeFetch(ctx, client, probeURL.String(), &safeURL, timeout)
			res.RequestCount++
			if err != nil {
				return nil, fmt.Errorf("path_traversal_probe 探测参数 %s 的 %s 失败: %s", name, vector.ID, webSurfaceSafeError(err, &safeURL))
			}
			if !baselineEligible || resp.status < 200 || resp.status >= 300 || resp.truncated ||
				!traversalFamilySignal(vector.Family, resp.body) {
				continue
			}
			obs.Vectors = append(obs.Vectors, vector.ID)
			found := false
			for _, family := range obs.Families {
				if family == vector.Family {
					found = true
					break
				}
			}
			if !found {
				obs.Families = append(obs.Families, vector.Family)
			}
		}
		obs.Signal = len(obs.Vectors) > 0
		res.Observations = append(res.Observations, obs)
	}
	res.NextActions = buildPathTraversalProbeFollowUps(res)
	return res, nil
}

func traversalProbeSelectNames(query url.Values, spec string) ([]string, error) {
	if spec == "" {
		names := make([]string, 0, len(query))
		for name := range query {
			if paramProbeValidName(name) {
				names = append(names, name)
			}
		}
		if len(names) == 0 {
			return nil, fmt.Errorf("%w: url 没有可探测的合法查询参数，请通过 params 指定 1..%d 个名称", ErrParamInvalid, traversalProbeMaxParams)
		}
		if len(names) > traversalProbeMaxParams {
			return nil, fmt.Errorf("%w: url 查询参数超过 %d 个，请通过 params 明确选择", ErrParamInvalid, traversalProbeMaxParams)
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
		if len(names) > traversalProbeMaxParams {
			return nil, fmt.Errorf("%w: params 最多 %d 个不同名称", ErrParamInvalid, traversalProbeMaxParams)
		}
	}
	return names, nil
}
