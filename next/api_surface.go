package next

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
)

// api_surface 只读取目标同源的常见 OpenAPI/Swagger JSON 入口，并从规范中
// 提取有限的契约元数据。它不提交表单、不调用已声明的业务接口，也不把
// 文档中可能存在的示例、默认值、扩展字段或描述回显到工具结果中。
const (
	apiSurfaceDefaultTimeout = 8
	apiSurfaceMaxDocuments   = 3
	apiSurfaceMaxEndpoints   = 120
	apiSurfaceMaxParameters  = 16
)

var apiSurfaceCandidates = []string{
	"/openapi.json",
	"/swagger.json",
	"/api-docs",
	"/v3/api-docs",
	"/v2/api-docs",
	"/swagger/v1/swagger.json",
	"/openapi/v1.json",
	"/api/openapi.json",
	"/.well-known/openapi.json",
}

var apiSurfaceMethods = []string{"get", "post", "put", "patch", "delete", "head", "options", "trace"}

var apiSurfaceParameterLocations = map[string]bool{
	"query": true, "path": true, "header": true, "cookie": true,
}

type apiSurfaceParameter struct {
	Name string `json:"name"`
	In   string `json:"in"`
}

type apiSurfaceEndpoint struct {
	Path       string                `json:"path"`
	Method     string                `json:"method"`
	Parameters []apiSurfaceParameter `json:"parameters,omitempty"`
}

type apiSurfaceDocument struct {
	Source      string               `json:"source"`
	Title       string               `json:"title,omitempty"`
	APIVersion  string               `json:"api_version,omitempty"`
	SpecVersion string               `json:"spec_version"`
	Endpoints   []apiSurfaceEndpoint `json:"endpoints"`
}

type apiSurfaceResult struct {
	Target string `json:"target"`
	// NextActions 位于大型文档数组之前，保证有界反馈即使截断也能保留路由。
	NextActions            []vulnFollowUp       `json:"next_actions,omitempty"`
	RequestCount           int                  `json:"request_count"`
	MaxDocuments           int                  `json:"max_documents"`
	MaxEndpointsPerDoc     int                  `json:"max_endpoints_per_document"`
	MaxParametersPerMethod int                  `json:"max_parameters_per_operation"`
	Documents              []apiSurfaceDocument `json:"documents"`
	Notes                  []string             `json:"notes"`
}

func apiSurfaceAdapter(ctx context.Context, args map[string]any) (any, []any, error) {
	timeout := argInt(args, "timeout_sec", apiSurfaceDefaultTimeout)
	if timeout < 1 || timeout > paramProbeMaxTimeout {
		return nil, nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	scope, err := scopeOrErr(ctx, "api_surface")
	if err != nil {
		return nil, nil, err
	}
	res, err := runAPISurface(ctx, scope, argString(args, "target"), timeout)
	if err != nil {
		return nil, nil, err
	}
	return res, nil, nil
}

func runAPISurface(ctx context.Context, scope Scope, rawTarget string, timeoutSec int) (*apiSurfaceResult, error) {
	if timeoutSec < 1 || timeoutSec > paramProbeMaxTimeout {
		return nil, fmt.Errorf("%w: timeout_sec 须在 1..%d", ErrParamInvalid, paramProbeMaxTimeout)
	}
	if len(rawTarget) > paramProbeMaxURLLength {
		return nil, fmt.Errorf("%w: target 超长", ErrParamInvalid)
	}
	u, _, err := webSurfaceParseTarget(rawTarget)
	if err != nil {
		return nil, fmt.Errorf("%w: target 无效（仅支持不含用户信息的 http/https URL）", ErrParamInvalid)
	}
	origin := &url.URL{Scheme: u.Scheme, Host: u.Host}
	client := SafeHTTPClient(scope, 0, 0)
	client.Jar = nil
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	timeout := time.Duration(timeoutSec) * time.Second
	res := &apiSurfaceResult{
		Target:                 origin.String(),
		MaxDocuments:           apiSurfaceMaxDocuments,
		MaxEndpointsPerDoc:     apiSurfaceMaxEndpoints,
		MaxParametersPerMethod: apiSurfaceMaxParameters,
		Documents:              make([]apiSurfaceDocument, 0),
		Notes: []string{
			"仅匿名 GET 目标同源下的少量常见 OpenAPI/Swagger JSON 入口；不携带 Cookie、Authorization 或自定义请求头，不跟随重定向。",
			"仅接受未截断的 200 JSON 文档，且必须包含 OpenAPI 3.x 或 Swagger 2.0 版本字段；只提取文档标题、API 版本、规范版本、路径、受支持的方法名及有限的参数名和位置。",
			"不回显描述、示例、默认值、请求体结构、服务器地址、响应正文、响应头或原始查询。文档声明的接口可能已停用、受鉴权保护或并非当前部署版本；发现规范不等于接口实际可达、可未授权访问或存在漏洞。",
		},
	}
	for _, candidate := range apiSurfaceCandidates {
		if len(res.Documents) >= apiSurfaceMaxDocuments {
			break
		}
		endpointURL := &url.URL{Scheme: origin.Scheme, Host: origin.Host, Path: candidate}
		safeURL := *endpointURL
		resp, err := paramProbeFetch(ctx, client, endpointURL.String(), &safeURL, timeout)
		res.RequestCount++
		if err != nil {
			return nil, fmt.Errorf("api_surface 请求规范候选 %s 失败: %s", candidate, webSurfaceSafeError(err, &safeURL))
		}
		if resp.status != http.StatusOK || resp.truncated {
			continue
		}
		doc, ok := parseAPISurfaceDocument(resp.body)
		if !ok {
			continue
		}
		doc.Source = candidate
		res.Documents = append(res.Documents, *doc)
	}
	res.NextActions = buildAPISurfaceFollowUps(res)
	return res, nil
}

func parseAPISurfaceDocument(body []byte) (*apiSurfaceDocument, bool) {
	var raw struct {
		OpenAPI string                                `json:"openapi"`
		Swagger string                                `json:"swagger"`
		Info    struct{ Title, Version string }       `json:"info"`
		Paths   map[string]map[string]json.RawMessage `json:"paths"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, false
	}
	version := ""
	switch {
	case raw.OpenAPI != "" && strings.HasPrefix(raw.OpenAPI, "3.") && len(raw.OpenAPI) <= 16:
		version = raw.OpenAPI
	case raw.Swagger == "2.0":
		version = raw.Swagger
	default:
		return nil, false
	}
	doc := &apiSurfaceDocument{
		SpecVersion: version,
		Title:       apiSurfaceShortText(raw.Info.Title, 128),
		APIVersion:  apiSurfaceShortText(raw.Info.Version, 64),
		Endpoints:   make([]apiSurfaceEndpoint, 0),
	}
	paths := make([]string, 0, len(raw.Paths))
	for path := range raw.Paths {
		if apiSurfaceSafePath(path) {
			paths = append(paths, path)
		}
	}
	sort.Strings(paths)
	for _, path := range paths {
		if len(doc.Endpoints) >= apiSurfaceMaxEndpoints {
			break
		}
		pathItem := raw.Paths[path]
		pathParams := apiSurfaceReadParameterList(pathItem["parameters"], nil)
		for _, method := range apiSurfaceMethods {
			operation, ok := pathItem[method]
			if !ok || len(doc.Endpoints) >= apiSurfaceMaxEndpoints {
				continue
			}
			params := append([]apiSurfaceParameter(nil), pathParams...)
			params = apiSurfaceReadParameters(operation, params)
			var operationFields struct {
				RequestBody json.RawMessage `json:"requestBody"`
			}
			if json.Unmarshal(operation, &operationFields) == nil && apiSurfacePresentJSON(operationFields.RequestBody) {
				params = apiSurfaceAppendParameter(params, apiSurfaceParameter{Name: "requestBody", In: "body"})
			}
			doc.Endpoints = append(doc.Endpoints, apiSurfaceEndpoint{
				Path: path, Method: strings.ToUpper(method), Parameters: params,
			})
		}
	}
	return doc, true
}

func apiSurfaceReadParameters(operation json.RawMessage, initial []apiSurfaceParameter) []apiSurfaceParameter {
	if len(operation) == 0 {
		return apiSurfaceLimitParameters(initial)
	}
	var fields struct {
		Parameters json.RawMessage `json:"parameters"`
	}
	if json.Unmarshal(operation, &fields) != nil {
		return apiSurfaceLimitParameters(initial)
	}
	return apiSurfaceReadParameterList(fields.Parameters, initial)
}

func apiSurfaceReadParameterList(raw json.RawMessage, initial []apiSurfaceParameter) []apiSurfaceParameter {
	var parameters []struct {
		Name string `json:"name"`
		In   string `json:"in"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &parameters) != nil {
		return apiSurfaceLimitParameters(initial)
	}
	out := initial
	for _, p := range parameters {
		if !apiSurfaceParameterLocations[p.In] || !apiSurfaceSafeParameterName(p.Name) {
			continue
		}
		out = apiSurfaceAppendParameter(out, apiSurfaceParameter{Name: p.Name, In: p.In})
	}
	return apiSurfaceLimitParameters(out)
}

func apiSurfaceAppendParameter(params []apiSurfaceParameter, candidate apiSurfaceParameter) []apiSurfaceParameter {
	for _, existing := range params {
		if existing.Name == candidate.Name && existing.In == candidate.In {
			return params
		}
	}
	if len(params) >= apiSurfaceMaxParameters {
		return params
	}
	params = append(params, candidate)
	sort.SliceStable(params, func(i, j int) bool {
		if params[i].In != params[j].In {
			return params[i].In < params[j].In
		}
		return params[i].Name < params[j].Name
	})
	return params
}

func apiSurfaceLimitParameters(params []apiSurfaceParameter) []apiSurfaceParameter {
	if len(params) > apiSurfaceMaxParameters {
		return params[:apiSurfaceMaxParameters]
	}
	return params
}

func apiSurfacePresentJSON(raw json.RawMessage) bool {
	trimmed := bytes.TrimSpace(raw)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

func apiSurfaceSafePath(path string) bool {
	if path == "" || len(path) > 256 || !strings.HasPrefix(path, "/") {
		return false
	}
	for _, r := range path {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func apiSurfaceSafeParameterName(name string) bool {
	if name == "" || len(name) > 80 {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) || unicode.IsSpace(r) || r == ':' {
			return false
		}
	}
	return true
}

func apiSurfaceShortText(text string, maxRunes int) string {
	clean := strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(text))
	runes := []rune(clean)
	if len(runes) > maxRunes {
		return string(runes[:maxRunes])
	}
	return string(runes)
}
