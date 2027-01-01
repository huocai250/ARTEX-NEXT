package next

// FOFA 批量目标检索与规范化。作者：火柴(huocai250)，AGPL-3.0。
// 这里只负责读取 FOFA 结果、生成稳定的 host:port 去重键与按主机分桶；
// 建任务、自动下发由 server.fofaAPI 调用既有 createTaskFromRequest 完成。

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	FofaDefaultEndpoint = "https://fofa.info/api/v1/search/all"
	FofaMaxQueries      = 20
	FofaMaxPages        = 50
	FofaMaxPageSize     = 100
	FofaMaxTargets      = 5000
	FofaMaxGroupSize    = 50
	FofaDefaultGroup    = 10
)

// FofaConfig 只由服务端环境变量或测试注入，密钥永不出现在状态接口和错误中。
type FofaConfig struct {
	Email    string
	Key      string
	Endpoint string
}

func FofaConfigFromEnv(getenv func(string) string) FofaConfig {
	endpoint := strings.TrimSpace(getenv("FOFA_API_URL"))
	if endpoint == "" {
		endpoint = FofaDefaultEndpoint
	}
	return FofaConfig{
		Email: strings.TrimSpace(getenv("FOFA_EMAIL")), Key: strings.TrimSpace(getenv("FOFA_KEY")),
		Endpoint: endpoint,
	}
}

func (c FofaConfig) Configured() bool {
	u, err := url.Parse(c.Endpoint)
	return strings.TrimSpace(c.Key) != "" && err == nil && u.Hostname() != "" &&
		(u.Scheme == "https" || u.Scheme == "http")
}

type FofaResult struct {
	Host     string
	IP       string
	Port     int
	Protocol string
	Domain   string
	Title    string
	Server   string
}

type FofaPage struct {
	Query   string
	Page    int
	Size    int
	Total   int
	Results []FofaResult
}

type FofaClient struct {
	Config FofaConfig
	HTTP   *http.Client
}

func NewFofaClient(cfg FofaConfig, hc *http.Client) *FofaClient {
	if hc == nil {
		hc = &http.Client{Timeout: 25 * time.Second}
	}
	return &FofaClient{Config: cfg, HTTP: hc}
}

func (c *FofaClient) redact(s string) string {
	s = strings.TrimSpace(s)
	if k := strings.TrimSpace(c.Config.Key); k != "" {
		s = strings.ReplaceAll(s, k, "***")
	}
	if len([]rune(s)) > 300 {
		s = string([]rune(s)[:300]) + "…"
	}
	return s
}

// Search 调用 FOFA v1 search/all。只发送 qbase64 查询，不把结果当作已验证漏洞。
func (c *FofaClient) Search(ctx context.Context, query string, page, size int) (FofaPage, error) {
	out := FofaPage{Query: strings.TrimSpace(query), Page: page, Size: size}
	if !c.Config.Configured() {
		return out, fmt.Errorf("FOFA 未配置：请设置 FOFA_KEY（可选 FOFA_EMAIL、FOFA_API_URL）")
	}
	if out.Query == "" {
		return out, fmt.Errorf("FOFA 查询语句不能为空")
	}
	if page < 1 || page > 10000 || size < 1 || size > FofaMaxPageSize {
		return out, fmt.Errorf("FOFA 分页参数无效")
	}
	u, err := url.Parse(c.Config.Endpoint)
	if err != nil {
		return out, fmt.Errorf("FOFA_API_URL 无效")
	}
	q := u.Query()
	q.Set("qbase64", base64.StdEncoding.EncodeToString([]byte(out.Query)))
	q.Set("fields", "host,ip,port,protocol,domain,title,server")
	q.Set("page", strconv.Itoa(page))
	q.Set("size", strconv.Itoa(size))
	q.Set("key", c.Config.Key)
	if c.Config.Email != "" {
		q.Set("email", c.Config.Email)
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return out, fmt.Errorf("构造 FOFA 请求失败")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "ARTEX-NEXT/FOFA-Importer")
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 25 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		// *url.Error 会包含带 key 的完整 URL，只返回底层原因并脱敏。
		if uerr, ok := err.(*url.Error); ok {
			return out, fmt.Errorf("FOFA 请求失败: %s", c.redact(uerr.Err.Error()))
		}
		return out, fmt.Errorf("FOFA 请求失败: %s", c.redact(err.Error()))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("FOFA 返回 HTTP %d", resp.StatusCode)
	}
	// FOFA 单页最多 100 条，8 MiB 足够，避免异常上游占满内存。
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return out, fmt.Errorf("读取 FOFA 响应失败")
	}
	var payload struct {
		Error   bool                `json:"error"`
		ErrMsg  string              `json:"errmsg"`
		Code    int                 `json:"code"`
		Size    int                 `json:"size"`
		Page    int                 `json:"page"`
		Total   int                 `json:"total"`
		Results [][]json.RawMessage `json:"results"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return out, fmt.Errorf("FOFA 响应不是有效 JSON")
	}
	if payload.Error {
		return out, fmt.Errorf("FOFA API 拒绝查询（%d）: %s", payload.Code, c.redact(payload.ErrMsg))
	}
	if payload.Page > 0 {
		out.Page = payload.Page
	}
	out.Size = payload.Size
	out.Total = payload.Total
	out.Results = make([]FofaResult, 0, len(payload.Results))
	for _, row := range payload.Results {
		cell := func(i int) string {
			if i >= len(row) {
				return ""
			}
			var v any
			dec := json.NewDecoder(strings.NewReader(string(row[i])))
			dec.UseNumber()
			if dec.Decode(&v) != nil || v == nil {
				return ""
			}
			switch x := v.(type) {
			case string:
				return strings.TrimSpace(x)
			case json.Number:
				return x.String()
			default:
				return ""
			}
		}
		port, _ := strconv.Atoi(cell(2))
		out.Results = append(out.Results, FofaResult{
			Host: cell(0), IP: cell(1), Port: port, Protocol: strings.ToLower(cell(3)),
			Domain: cell(4), Title: cell(5), Server: cell(6),
		})
	}
	return out, nil
}

// FofaTarget 是规范化后的一个服务端点。Target=host:port 只作去重/台账键；
// Endpoint 是写入旧任务 Goal 的安全文本，Task 自动推导 Scope 会解析它。
type FofaTarget struct {
	Target   string `json:"target"`
	Endpoint string `json:"endpoint"`
	Host     string `json:"host"`
	IP       string `json:"ip"`
	Port     int    `json:"port"`
	Protocol string `json:"protocol"`
	Title    string `json:"title"`
	Query    string `json:"query"`
}

func cleanFofaText(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) && r != '\t' {
			return ' '
		}
		if r == '\t' {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	s = strings.Join(strings.Fields(s), " ")
	rr := []rune(s)
	if len(rr) > max {
		return string(rr[:max])
	}
	return s
}

func fofaDefaultPort(scheme string) int {
	switch scheme {
	case "http", "ws":
		return 80
	case "https", "wss":
		return 443
	case "ftp":
		return 21
	}
	return 0
}

// parseFofaExplicitPort 只接受纯数字的显式 TCP 端口。端口缺省由协议推导，
// 但显式写出的 :0、:+443、:70000 都是无效输入，不能悄悄回退为默认端口。
func parseFofaExplicitPort(raw string) (int, error) {
	if raw == "" {
		return 0, fmt.Errorf("host 端口无效")
	}
	for _, r := range raw {
		if r < '0' || r > '9' {
			return 0, fmt.Errorf("host 端口无效")
		}
	}
	port, err := strconv.Atoi(raw)
	if err != nil || port < 1 || port > 65535 {
		return 0, fmt.Errorf("host 端口无效")
	}
	return port, nil
}

func canonicalFofaHostname(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if h == "" || len(h) > 253 {
		return "", fmt.Errorf("主机为空或过长")
	}
	if ip := net.ParseIP(h); ip != nil {
		return strings.ToLower(ip.String()), nil
	}
	if strings.ContainsAny(h, " \t\r\n/@?#%\\") || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return "", fmt.Errorf("主机格式无效")
	}
	for _, r := range h {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_' {
			continue
		}
		return "", fmt.Errorf("主机含不支持的字符")
	}
	return h, nil
}

// NormalizeFofaResult 把 host/ip/port/protocol 收敛成 host:port，忽略 URL 路径和查询串，
// 同一域名的大小写、尾点和默认端口写法视为同一服务；不同端口/协议对应的不同端口不会互相吞掉。
func NormalizeFofaResult(r FofaResult, query string) (FofaTarget, error) {
	rawHost := strings.TrimSpace(r.Host)
	hostname, scheme := "", ""
	port := r.Port
	if rawHost != "" {
		if strings.ContainsAny(rawHost, " \t\r\n") {
			return FofaTarget{}, fmt.Errorf("host 含空白字符")
		}
		if strings.Contains(rawHost, "://") {
			u, err := url.Parse(rawHost)
			if err != nil || u.Hostname() == "" {
				return FofaTarget{}, fmt.Errorf("host URL 无效")
			}
			scheme = strings.ToLower(u.Scheme)
			hostname, err = canonicalFofaHostname(u.Hostname())
			if err != nil {
				return FofaTarget{}, err
			}
			if u.Port() != "" {
				port, err = parseFofaExplicitPort(u.Port())
				if err != nil {
					return FofaTarget{}, err
				}
			}
		} else {
			rawHost = strings.TrimSuffix(rawHost, ".")
			if h, p, err := net.SplitHostPort(rawHost); err == nil {
				hostname, err = canonicalFofaHostname(h)
				if err != nil {
					return FofaTarget{}, err
				}
				port, err = parseFofaExplicitPort(p)
				if err != nil {
					return FofaTarget{}, err
				}
			} else if strings.HasPrefix(rawHost, "[") && strings.HasSuffix(rawHost, "]") {
				hostname, err = canonicalFofaHostname(strings.TrimSuffix(strings.TrimPrefix(rawHost, "["), "]"))
				if err != nil {
					return FofaTarget{}, err
				}
			} else if ip := net.ParseIP(rawHost); ip != nil {
				hostname = strings.ToLower(ip.String())
			} else {
				if strings.Contains(rawHost, ":") {
					return FofaTarget{}, fmt.Errorf("host 端口格式无效")
				}
				hostname, err = canonicalFofaHostname(rawHost)
				if err != nil {
					return FofaTarget{}, err
				}
			}
		}
	} else if strings.TrimSpace(r.IP) != "" {
		ip := net.ParseIP(strings.TrimSpace(r.IP))
		if ip == nil {
			return FofaTarget{}, fmt.Errorf("ip 无效")
		}
		hostname = strings.ToLower(ip.String())
	} else {
		return FofaTarget{}, fmt.Errorf("缺少 host 和 ip")
	}
	protocol := strings.ToLower(strings.TrimSpace(r.Protocol))
	if protocol == "" {
		protocol = scheme
	}
	if port == 0 {
		port = fofaDefaultPort(protocol)
	}
	if port < 1 || port > 65535 {
		return FofaTarget{}, fmt.Errorf("端口无效")
	}
	canonical := net.JoinHostPort(hostname, strconv.Itoa(port))
	endpoint := ""
	webScheme := ""
	if scheme == "http" || scheme == "https" {
		webScheme = scheme
	} else if protocol == "http" || protocol == "https" {
		webScheme = protocol
	}
	if webScheme != "" {
		endpoint = webScheme + "://" + canonical
	} else if ip := net.ParseIP(hostname); ip != nil && ip.To4() == nil {
		// IPv6 的非 HTTP 服务也写成可被既有目标解析器提取的 URL 形式；协议字段单独保留。
		endpoint = "http://" + canonical
	} else {
		endpoint = canonical
	}
	ip := ""
	if parsed := net.ParseIP(strings.TrimSpace(r.IP)); parsed != nil {
		ip = strings.ToLower(parsed.String())
	}
	return FofaTarget{
		Target: canonical, Endpoint: endpoint, Host: hostname, IP: ip, Port: port,
		Protocol: cleanFofaText(protocol, 32), Title: cleanFofaText(r.Title, 300),
		Query: cleanFofaText(query, 1024),
	}, nil
}

// DedupeFofaTargets 按规范化 Target 去重，保留首次出现的元数据和来源查询。
func DedupeFofaTargets(in []FofaTarget) (unique []FofaTarget, duplicates int) {
	seen := map[string]bool{}
	unique = make([]FofaTarget, 0, len(in))
	for _, t := range in {
		if t.Target == "" || seen[t.Target] {
			duplicates++
			continue
		}
		seen[t.Target] = true
		unique = append(unique, t)
	}
	return unique, duplicates
}

// PackFofaBatches 把去重后的端点分成小任务。同一批内主机名唯一，
// 因为既有 deriveTargetsFromText 按主机去重，同一主机的多个端口必须落在不同任务里才不会漏跑。
func PackFofaBatches(targets []FofaTarget, groupSize int) [][]FofaTarget {
	if groupSize < 1 {
		groupSize = FofaDefaultGroup
	}
	if groupSize > FofaMaxGroupSize {
		groupSize = FofaMaxGroupSize
	}
	type bucket struct {
		targets []FofaTarget
		hosts   map[string]bool
	}
	bins := make([]*bucket, 0)
	for _, t := range targets {
		hostKey := strings.ToLower(t.Host)
		var chosen *bucket
		for _, b := range bins {
			if len(b.targets) < groupSize && !b.hosts[hostKey] {
				chosen = b
				break
			}
		}
		if chosen == nil {
			chosen = &bucket{hosts: map[string]bool{}}
			bins = append(bins, chosen)
		}
		chosen.targets = append(chosen.targets, t)
		chosen.hosts[hostKey] = true
	}
	out := make([][]FofaTarget, len(bins))
	for i, b := range bins {
		out[i] = b.targets
	}
	return out
}

// FofaGoal 构造旧任务目标文本。endpoint 已规范化且不含标题/查询中的自由文本，避免注入任务指令。
func FofaGoal(query string, targets []FofaTarget) string {
	var b strings.Builder
	b.WriteString("对以下授权目标进行自动化渗透测试与证据验证，按实际发现输出报告。\n")
	if q := cleanFofaText(query, 1024); q != "" {
		b.WriteString("FOFA 来源查询：")
		b.WriteString(q)
		b.WriteByte('\n')
	}
	b.WriteString("授权目标（仅限以下端点，每个端点独立验证）：\n")
	for _, t := range targets {
		b.WriteString("- ")
		b.WriteString(t.Endpoint)
		b.WriteByte('\n')
	}
	return strings.TrimRight(b.String(), "\n")
}
