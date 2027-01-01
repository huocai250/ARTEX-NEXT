package next

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// sqli_probe 在少量匿名 GET 查询参数上收集两类可复核信号：
// 响应中新出现的数据库错误特征，以及成对布尔条件在重复请求下的稳定差异。
// 它不执行时间盲注、堆叠查询或数据提取，也不把差异直接认定为 SQL 注入。
const (
	sqliProbeDefaultTimeout = 5
	sqliProbeMaxTimeout     = 15
	sqliProbeMaxParams      = 4
	sqliProbeBooleanRounds  = 2
)

type sqliProbeBooleanCheck struct {
	Family         string `json:"family"`
	Stable         bool   `json:"stable"`
	Differs        bool   `json:"differs"`
	Reflected      bool   `json:"reflected"`
	TrueStatuses   []int  `json:"true_statuses"`
	FalseStatuses  []int  `json:"false_statuses"`
	TrueNormBytes  []int  `json:"true_normalized_bytes"`
	FalseNormBytes []int  `json:"false_normalized_bytes"`
}

type sqliProbeObservation struct {
	Name               string                  `json:"name"`
	ErrorSignal        bool                    `json:"error_signal"`
	ErrorFamily        string                  `json:"error_family,omitempty"`
	ProbeStatus        int                     `json:"probe_status"`
	ProbeBodyBytes     int                     `json:"probe_body_bytes"`
	ProbeTruncated     bool                    `json:"probe_truncated"`
	ReflectionObserved bool                    `json:"reflection_observed"`
	BooleanSignal      bool                    `json:"boolean_signal"`
	BooleanFamily      string                  `json:"boolean_family,omitempty"`
	BooleanChecks      []sqliProbeBooleanCheck `json:"boolean_checks"`
	Signals            []string                `json:"signals,omitempty"`
}

type sqliProbeResult struct {
	Target                    string                 `json:"target"`
	NextActions               []vulnFollowUp         `json:"next_actions,omitempty"`
	BaselineStatus            int                    `json:"baseline_status"`
	BaselineBodyBytes         int                    `json:"baseline_body_bytes"`
	BaselineTruncated         bool                   `json:"baseline_truncated"`
	BaselineContentKind       string                 `json:"baseline_content_kind"`
	Observations              []sqliProbeObservation `json:"observations"`
	RequestCount              int                    `json:"request_count"`
	PerRequestTimeoutSeconds  int                    `json:"per_request_timeout_seconds"`
	BodyLimitBytes            int64                  `json:"body_limit_bytes"`
	SkippedUnsupportedNames   int                    `json:"skipped_unsupported_names"`
	BooleanRoundsPerCondition int                    `json:"boolean_rounds_per_condition"`
	Notes                     []string               `json:"notes"`
}

type sqliProbeSignature struct {
	status int
	length int
	digest string
}

var sqliProbeErrorPatterns = map[string][]*regexp.Regexp{
	"mysql": {
		regexp.MustCompile(`you have an error in your sql syntax`),
		regexp.MustCompile(`warning:\s*mysqli?_`),
		regexp.MustCompile(`mysqli_sql_exception|mysqlnd|mariadb server version`),
		regexp.MustCompile(`check the manual that corresponds to your (mysql|mariadb)`),
		regexp.MustCompile(`unknown column ['"]`),
	},
	"postgresql": {
		regexp.MustCompile(`pg_query\(\)|pg_exec\(\)|psql:`),
		regexp.MustCompile(`syntax error at or near`),
		regexp.MustCompile(`unterminated quoted string|invalid input syntax for type`),
	},
	"mssql": {
		regexp.MustCompile(`microsoft ole db provider for sql server|microsoft sql server`),
		regexp.MustCompile(`unclosed quotation mark after the character string`),
		regexp.MustCompile(`incorrect syntax near|sqlserver jdbc driver`),
		regexp.MustCompile(`conversion failed when converting`),
	},
	"oracle": {
		regexp.MustCompile(`\bora-\d{5}\b`),
		regexp.MustCompile(`quoted string not properly terminated`),
	},
	"sqlite": {
		regexp.MustCompile(`sqlite3?::?error|sqlite_error|sqlite error`),
		regexp.MustCompile(`unrecognized token:|incomplete input|no such column`),
	},
	"generic_sql": {
		regexp.MustCompile(`sqlstate\[[0-9a-z]+\]`),
		regexp.MustCompile(`syntax error in your sql|database error near`),
	},
}

func sqliProbeAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	timeout := argInt(args, "timeout_sec", sqliProbeDefaultTimeout)
	if timeout < 1 || timeout > sqliProbeMaxTimeout {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, sqliProbeMaxTimeout)
	}
	scope, err := scopeOrErr(ctx, "sqli_probe")
	if err != nil {
		return nil, nil, err
	}
	res, err := runSqliProbe(ctx, scope, argString(args, "url"), argString(args, "params"), timeout)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func runSqliProbe(ctx context.Context, scope Scope, rawURL, namesSpec string, timeoutSec int) (*sqliProbeResult, error) {
	if timeoutSec < 1 || timeoutSec > sqliProbeMaxTimeout {
		return nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, sqliProbeMaxTimeout)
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
	names, skipped, err := sqliProbeSelectNames(query, namesSpec)
	if err != nil {
		return nil, err
	}
	client := SafeHTTPClient(scope, 0, 0)
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	requestTimeout := time.Duration(timeoutSec) * time.Second
	baselineURL := *u
	baselineURL.RawQuery = paramProbeCloneValues(query).Encode()
	baselineURL.Fragment = ""
	baseline, err := paramProbeFetch(ctx, client, baselineURL.String(), &baselineURL, requestTimeout)
	if err != nil {
		return nil, fmt.Errorf("sqli_probe 基线请求失败: %s", webSurfaceSafeError(err, &baselineURL))
	}
	baselineErrors := sqliProbeErrorFamilies(baseline.body)
	res := &sqliProbeResult{
		Target:                    paramProbeSanitizedURL(u),
		BaselineStatus:            baseline.status,
		BaselineBodyBytes:         len(baseline.body),
		BaselineTruncated:         baseline.truncated,
		BaselineContentKind:       baseline.contentKind,
		Observations:              make([]sqliProbeObservation, 0, len(names)),
		RequestCount:              1,
		PerRequestTimeoutSeconds:  timeoutSec,
		BodyLimitBytes:            paramProbeBodyLimit,
		SkippedUnsupportedNames:   skipped,
		BooleanRoundsPerCondition: sqliProbeBooleanRounds,
		Notes: []string{
			"仅发送匿名 GET；不携带 Cookie、Authorization 或自定义请求头，不跟随重定向。不执行时间盲注、堆叠查询、写操作或数据提取。",
			"error_signal 只表示单引号探测响应出现了基线中没有的数据库错误特征；可能是详细报错或误拦截，不是注入成立的证明。",
			"boolean_signal 需要同一条件的两次响应归一化后一致、反向条件也一致，且真假响应存在状态/归一化长度/摘要差异，并排除探测载荷回显；缓存、WAF、业务分支和动态内容仍可能造成假阳性。",
			"只比较实际读取的有界正文；不回显响应正文、响应头、原始查询值、探测载荷或随机标记。结果只覆盖本次选定的 GET 查询参数。",
		},
	}
	setValue := func(name, value string) string {
		values := paramProbeCloneValues(query)
		values.Set(name, value)
		probeURL := *u
		probeURL.RawQuery = values.Encode()
		probeURL.Fragment = ""
		return probeURL.String()
	}
	fetch := func(name, value string) (*paramProbeResponse, error) {
		probeURL := setValue(name, value)
		parsed, _ := url.Parse(probeURL)
		resp, err := paramProbeFetch(ctx, client, probeURL, parsed, requestTimeout)
		res.RequestCount++
		if err != nil {
			return nil, fmt.Errorf("sqli_probe 探测参数 %s 失败: %s", name, webSurfaceSafeError(err, parsed))
		}
		return resp, nil
	}
	for _, name := range names {
		obs := sqliProbeObservation{Name: name, BooleanChecks: make([]sqliProbeBooleanCheck, 0, 2)}
		baseValue := query.Get(name)
		if strings.TrimSpace(baseValue) == "" {
			baseValue = "1"
		}
		errorResp, err := fetch(name, baseValue+"'")
		if err != nil {
			return nil, err
		}
		obs.ProbeStatus = errorResp.status
		obs.ProbeBodyBytes = len(errorResp.body)
		obs.ProbeTruncated = errorResp.truncated
		probeErrors := sqliProbeErrorFamilies(errorResp.body)
		newFamilies := make([]string, 0, len(probeErrors))
		for family := range probeErrors {
			if !baselineErrors[family] {
				newFamilies = append(newFamilies, family)
			}
		}
		if len(newFamilies) > 0 {
			sort.Strings(newFamilies)
			obs.ErrorSignal = true
			obs.ErrorFamily = newFamilies[0]
			obs.Signals = append(obs.Signals, "database_error_signature")
		}
		token, err := sqliProbeToken()
		if err != nil {
			return nil, fmt.Errorf("sqli_probe 生成随机标记失败: %w", err)
		}
		families := []struct {
			name   string
			truthy string
			falsy  string
		}{
			{"numeric", "1 AND 1=1 -- " + token, "1 AND 1=2 -- " + token},
			{"quoted_single", token + "' AND '1'='1' -- " + token, token + "' AND '1'='2' -- " + token},
		}
		for _, family := range families {
			check := sqliProbeBooleanCheck{
				Family:         family.name,
				TrueStatuses:   make([]int, 0, sqliProbeBooleanRounds),
				FalseStatuses:  make([]int, 0, sqliProbeBooleanRounds),
				TrueNormBytes:  make([]int, 0, sqliProbeBooleanRounds),
				FalseNormBytes: make([]int, 0, sqliProbeBooleanRounds),
			}
			truthySigs := make([]sqliProbeSignature, 0, sqliProbeBooleanRounds)
			falsySigs := make([]sqliProbeSignature, 0, sqliProbeBooleanRounds)
			for round := 0; round < sqliProbeBooleanRounds; round++ {
				truthyResp, err := fetch(name, family.truthy)
				if err != nil {
					return nil, err
				}
				falsyResp, err := fetch(name, family.falsy)
				if err != nil {
					return nil, err
				}
				if bytes.Contains(truthyResp.body, []byte(token)) || bytes.Contains(falsyResp.body, []byte(token)) {
					check.Reflected = true
				}
				truthySig := sqliProbeNormalize(truthyResp, family.truthy)
				falsySig := sqliProbeNormalize(falsyResp, family.falsy)
				truthySigs = append(truthySigs, truthySig)
				falsySigs = append(falsySigs, falsySig)
				check.TrueStatuses = append(check.TrueStatuses, truthyResp.status)
				check.FalseStatuses = append(check.FalseStatuses, falsyResp.status)
				check.TrueNormBytes = append(check.TrueNormBytes, truthySig.length)
				check.FalseNormBytes = append(check.FalseNormBytes, falsySig.length)
			}
			check.Stable = sqliProbeAllEqual(truthySigs) && sqliProbeAllEqual(falsySigs)
			check.Differs = truthySigs[0] != falsySigs[0]
			if check.Reflected {
				obs.ReflectionObserved = true
			}
			if check.Stable && check.Differs && !check.Reflected {
				if !obs.BooleanSignal {
					obs.BooleanSignal = true
					obs.BooleanFamily = family.name
				}
			}
			obs.BooleanChecks = append(obs.BooleanChecks, check)
		}
		if obs.BooleanSignal {
			obs.Signals = append(obs.Signals, "boolean_response_differential")
		}
		res.Observations = append(res.Observations, obs)
	}
	res.NextActions = buildSqliProbeFollowUps(res)
	return res, nil
}

func sqliProbeSelectNames(query url.Values, spec string) ([]string, int, error) {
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
			return nil, skipped, fmt.Errorf("%w: url 没有可探测的查询参数，请通过 params 指定 1..%d 个名称", ErrParamInvalid, sqliProbeMaxParams)
		}
		if len(names) > sqliProbeMaxParams {
			return nil, skipped, fmt.Errorf("%w: url 查询参数超过 %d 个，请通过 params 明确选择", ErrParamInvalid, sqliProbeMaxParams)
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
		if len(names) > sqliProbeMaxParams {
			return nil, 0, fmt.Errorf("%w: params 最多 %d 个不同名称", ErrParamInvalid, sqliProbeMaxParams)
		}
	}
	if len(names) == 0 {
		return nil, 0, fmt.Errorf("%w: params 未指定参数名", ErrParamInvalid)
	}
	return names, 0, nil
}

func sqliProbeToken() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return "artex" + hex.EncodeToString(buf), nil
}

func sqliProbeErrorFamilies(body []byte) map[string]bool {
	text := strings.ToLower(string(body))
	out := map[string]bool{}
	for family, patterns := range sqliProbeErrorPatterns {
		for _, pattern := range patterns {
			if pattern.MatchString(text) {
				out[family] = true
				break
			}
		}
	}
	return out
}

func sqliProbeNormalize(resp *paramProbeResponse, payload string) sqliProbeSignature {
	normalized := resp.body
	variants := []string{payload, html.EscapeString(payload), url.QueryEscape(payload)}
	seen := map[string]bool{}
	for _, variant := range variants {
		if variant == "" || seen[variant] {
			continue
		}
		seen[variant] = true
		normalized = bytes.ReplaceAll(normalized, []byte(variant), []byte("[sqli_probe]"))
	}
	sum := sha256.Sum256(normalized)
	return sqliProbeSignature{status: resp.status, length: len(normalized), digest: hex.EncodeToString(sum[:])}
}

func sqliProbeAllEqual(sigs []sqliProbeSignature) bool {
	if len(sigs) == 0 {
		return false
	}
	for _, sig := range sigs[1:] {
		if sig != sigs[0] {
			return false
		}
	}
	return true
}
