package next

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxReplayRequests    = 64
	maxReplayRequestBody = 256 * 1024
	maxReplayResponse    = 1024 * 1024
)

type replayRequestSpec struct {
	Method  string            `json:"method"`
	URL     string            `json:"url"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
}

type preparedReplay struct {
	method  string
	url     string
	headers http.Header
	host    string
	body    []byte
}

// replayCapture retains at most limit bytes while still consuming the full
// response. The comparison hash therefore covers bytes beyond the preview cap.
type replayCapture struct {
	buf   bytes.Buffer
	limit int
}

func (c *replayCapture) Write(p []byte) (int, error) {
	if remaining := c.limit - c.buf.Len(); remaining > 0 {
		if len(p) > remaining {
			_, _ = c.buf.Write(p[:remaining])
		} else {
			_, _ = c.buf.Write(p)
		}
	}
	return len(p), nil
}

// httpReplayAdapter is a real HTTP/1.1 semantic replay: method, URL path and
// query, headers and body are taken from a captured raw request or an explicit
// JSON mutation list. It records response bytes and compares later responses
// with the baseline. Header casing/order and transfer framing are normalized
// by net/http; this is not a byte-for-byte packet injector.
func httpReplayAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	rawTarget := strings.TrimSpace(argString(args, "target"))
	if rawTarget == "" {
		return nil, nil, fmt.Errorf("%w: http_replay 需要 target", ErrParamInvalid)
	}
	if !strings.Contains(rawTarget, "://") {
		rawTarget = "https://" + rawTarget
	}
	base, err := url.Parse(rawTarget)
	if err != nil || base.Host == "" || (base.Scheme != "http" && base.Scheme != "https") {
		return nil, nil, fmt.Errorf("%w: http_replay target 必须是有效的 http(s) URL", ErrParamInvalid)
	}
	if base.User != nil {
		return nil, nil, fmt.Errorf("%w: http_replay target 不允许内嵌用户信息，请使用 Authorization 头", ErrParamInvalid)
	}
	input := argString(args, "request")
	if strings.TrimSpace(input) == "" {
		return nil, nil, fmt.Errorf("%w: http_replay 需要原始请求或 JSON 请求数组", ErrParamInvalid)
	}
	mode := strings.ToLower(strings.TrimSpace(argString(args, "mode")))
	if mode == "" {
		mode = "raw"
	}
	var prepared []preparedReplay
	switch mode {
	case "raw":
		req, err := prepareRawReplay(input, base)
		if err != nil {
			return nil, nil, err
		}
		prepared = []preparedReplay{req}
	case "json":
		prepared, err = prepareJSONReplays(input, base)
		if err != nil {
			return nil, nil, err
		}
	default:
		return nil, nil, fmt.Errorf("%w: http_replay mode 只能是 raw 或 json", ErrParamInvalid)
	}
	if len(prepared) == 0 {
		return nil, nil, fmt.Errorf("%w: http_replay 没有可重放请求", ErrParamInvalid)
	}
	if len(prepared) > maxReplayRequests {
		return nil, nil, fmt.Errorf("%w: http_replay 单次最多 %d 个请求，实际 %d", ErrParamInvalid, maxReplayRequests, len(prepared))
	}

	client := SafeHTTPClient(Scope{}, 0, 0)
	if tr, ok := client.Transport.(*http.Transport); ok {
		clone := tr.Clone()
		clone.DisableCompression = true
		client.Transport = clone
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer client.CloseIdleConnections()

	results := make([]map[string]any, 0, len(prepared))
	for i, rr := range prepared {
		req, err := rr.newRequest(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("http_replay 第 %d 个请求构造失败: %w", i+1, err)
		}
		started := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, fmt.Errorf("http_replay 第 %d 个请求失败: %w", i+1, err)
		}
		capture := &replayCapture{limit: maxReplayResponse}
		bodyDigest := sha256.New()
		totalBytes, readErr := io.Copy(io.MultiWriter(bodyDigest, capture), resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return nil, nil, fmt.Errorf("http_replay 第 %d 个响应读取失败: %w", i+1, readErr)
		}
		body := capture.buf.Bytes()
		truncated := totalBytes > int64(maxReplayResponse)
		text := string(body)
		encoding := "utf-8"
		if !utf8.Valid(body) {
			encoding = "lossy-utf8"
			text = strings.ToValidUTF8(text, "�")
		}
		reqBodyDigest := sha256.Sum256(rr.body)
		results = append(results, map[string]any{
			"index": i,
			"request": map[string]any{
				"method": rr.method, "url": rr.url, "headers": replayHeaders(rr.headers),
				"body_bytes": len(rr.body), "body_sha256": hex.EncodeToString(reqBodyDigest[:]),
			},
			"response": map[string]any{
				"status": resp.StatusCode, "status_text": resp.Status,
				"headers": replayHeaders(resp.Header), "body": text,
				"body_bytes": totalBytes, "body_returned_bytes": len(body), "body_encoding": encoding,
				"body_sha256": hex.EncodeToString(bodyDigest.Sum(nil)), "body_truncated": truncated,
			},
			"duration_ms": time.Since(started).Milliseconds(),
		})
	}

	out := map[string]any{
		"base": rawTarget, "mode": mode, "count": len(results), "replays": results,
		"comparison_baseline": 0,
	}
	if len(results) > 1 {
		baseline := results[0]["response"].(map[string]any)
		comparisons := make([]map[string]any, 0, len(results)-1)
		changed := 0
		for i := 1; i < len(results); i++ {
			current := results[i]["response"].(map[string]any)
			statusChanged := current["status"] != baseline["status"]
			bodyChanged := current["body_sha256"] != baseline["body_sha256"]
			headerChanged := replayHeaderDiff(
				results[0]["response"].(map[string]any)["headers"].(map[string]any),
				current["headers"].(map[string]any),
			)
			identical := !statusChanged && !bodyChanged && len(headerChanged) == 0
			if !identical {
				changed++
			}
			comparisons = append(comparisons, map[string]any{
				"index": i, "against": 0, "status_changed": statusChanged,
				"body_changed": bodyChanged, "body_length_delta": current["body_bytes"].(int64) - baseline["body_bytes"].(int64),
				"headers_changed": headerChanged, "identical": identical,
			})
		}
		out["comparisons"] = comparisons
		out["changed_responses"] = changed
		out["identical_responses"] = len(results) - 1 - changed
	}
	return out, nil, nil
}

func prepareRawReplay(input string, base *url.URL) (preparedReplay, error) {
	// Accept captures copied with either CRLF or LF line endings.
	normalized := strings.ReplaceAll(input, "\r\n", "\n")
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(normalized)))
	if err != nil {
		return preparedReplay{}, fmt.Errorf("%w: 原始 HTTP 请求解析失败: %v", ErrParamInvalid, err)
	}
	var body []byte
	if req.Body != nil {
		defer req.Body.Close()
		body, err = io.ReadAll(io.LimitReader(req.Body, maxReplayRequestBody+1))
		if err != nil {
			return preparedReplay{}, fmt.Errorf("%w: 原始请求体读取失败: %v", ErrParamInvalid, err)
		}
	}
	if len(body) > maxReplayRequestBody {
		return preparedReplay{}, fmt.Errorf("%w: http_replay 请求体超过 %d 字节", ErrParamInvalid, maxReplayRequestBody)
	}
	uri := req.RequestURI
	if uri == "" {
		uri = req.URL.RequestURI()
	}
	resolved, err := resolveReplayURL(base, uri)
	if err != nil {
		return preparedReplay{}, err
	}
	headers := req.Header.Clone()
	if headers == nil {
		headers = make(http.Header)
	}
	// Framing is recomputed for the decoded body; captured Content-Length is
	// not allowed to disagree with the bytes actually replayed.
	headers.Del("Content-Length")
	headers.Del("Transfer-Encoding")
	return preparedReplay{method: req.Method, url: resolved, headers: headers, host: req.Host, body: body}, nil
}

func prepareJSONReplays(input string, base *url.URL) ([]preparedReplay, error) {
	var specs []replayRequestSpec
	trimmed := strings.TrimSpace(input)
	decodeStrict := func(dst any) error {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(dst); err != nil {
			return fmt.Errorf("%w: http_replay JSON 无效: %v", ErrParamInvalid, err)
		}
		if err := dec.Decode(&struct{}{}); err != io.EOF {
			return fmt.Errorf("%w: http_replay JSON 后存在多余内容", ErrParamInvalid)
		}
		return nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var spec replayRequestSpec
		if err := decodeStrict(&spec); err != nil {
			return nil, err
		}
		specs = []replayRequestSpec{spec}
	} else if strings.HasPrefix(trimmed, "[") {
		if err := decodeStrict(&specs); err != nil {
			return nil, err
		}
	} else {
		return nil, fmt.Errorf("%w: http_replay json 模式需要请求对象或数组", ErrParamInvalid)
	}
	if len(specs) > maxReplayRequests {
		return nil, fmt.Errorf("%w: http_replay 单次最多 %d 个请求，实际 %d", ErrParamInvalid, maxReplayRequests, len(specs))
	}
	out := make([]preparedReplay, 0, len(specs))
	for i, spec := range specs {
		method := strings.ToUpper(strings.TrimSpace(spec.Method))
		if method == "" {
			method = http.MethodGet
		}
		rawURL := strings.TrimSpace(spec.URL)
		if rawURL == "" {
			return nil, fmt.Errorf("%w: http_replay 第 %d 个请求缺少 url", ErrParamInvalid, i+1)
		}
		resolved, err := resolveReplayURL(base, rawURL)
		if err != nil {
			return nil, fmt.Errorf("http_replay 第 %d 个请求: %w", i+1, err)
		}
		if len(spec.Body) > maxReplayRequestBody {
			return nil, fmt.Errorf("%w: http_replay 第 %d 个请求体超过 %d 字节", ErrParamInvalid, i+1, maxReplayRequestBody)
		}
		headers := make(http.Header)
		host := ""
		for k, v := range spec.Headers {
			if strings.EqualFold(k, "Host") {
				host = v
				continue
			}
			// Reject invalid/unsafe header names now rather than letting a
			// request fail after earlier mutations have already been sent.
			if strings.TrimSpace(k) == "" || strings.ContainsAny(k, "\r\n:") || strings.ContainsAny(v, "\r\n") {
				return nil, fmt.Errorf("%w: http_replay 第 %d 个请求头 %q 无效", ErrParamInvalid, i+1, k)
			}
			headers.Add(k, v)
		}
		headers.Del("Content-Length")
		headers.Del("Transfer-Encoding")
		out = append(out, preparedReplay{method: method, url: resolved, headers: headers, host: host, body: []byte(spec.Body)})
	}
	return out, nil
}

// resolveReplayURL pins every request to the explicit target origin. Absolute
// URLs may repeat that origin (common in proxy captures) but cannot silently
// redirect the replay to another host. Host-header virtual hosts remain
// controllable independently via the captured or edited Host header.
func resolveReplayURL(base *url.URL, raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("%w: 空请求 URL", ErrParamInvalid)
	}
	ref, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("%w: 请求 URL 无效: %v", ErrParamInvalid, err)
	}
	ref.Fragment = ""
	if ref.IsAbs() || ref.Host != "" {
		if !strings.EqualFold(ref.Scheme, base.Scheme) || !strings.EqualFold(ref.Host, base.Host) {
			return "", fmt.Errorf("%w: 请求 URL %q 与 target 的 origin %s://%s 不一致", ErrParamInvalid, raw, base.Scheme, base.Host)
		}
		ref.User = nil
		return ref.String(), nil
	}
	origin := &url.URL{Scheme: base.Scheme, Host: base.Host}
	return origin.ResolveReference(ref).String(), nil
}

func (rr preparedReplay) newRequest(ctx context.Context) (*http.Request, error) {
	var body io.Reader
	if len(rr.body) > 0 {
		body = bytes.NewReader(rr.body)
	}
	req, err := http.NewRequestWithContext(ctx, rr.method, rr.url, body)
	if err != nil {
		return nil, err
	}
	req.Header = rr.headers.Clone()
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	if rr.host != "" {
		req.Host = rr.host
	}
	// An absent captured User-Agent must stay absent instead of being replaced
	// by Go's default client identity. DisableCompression above similarly keeps
	// the captured Accept-Encoding and wire bytes untouched.
	if _, present := req.Header["User-Agent"]; !present {
		req.Header["User-Agent"] = []string{""}
	}
	return req, nil
}

func replayHeaders(h http.Header) map[string]any {
	out := make(map[string]any, len(h))
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		values := make([]string, len(h[k]))
		for i, v := range h[k] {
			values[i] = Redact(v)
		}
		out[k] = values
	}
	return out
}

func replayHeaderDiff(a, b map[string]any) []string {
	keys := map[string]struct{}{}
	for k := range a {
		keys[k] = struct{}{}
	}
	for k := range b {
		keys[k] = struct{}{}
	}
	out := make([]string, 0)
	for k := range keys {
		if !reflect.DeepEqual(a[k], b[k]) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}
