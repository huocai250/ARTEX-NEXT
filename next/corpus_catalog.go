package next

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"unicode/utf8"
)

// The product targets are reported separately from the real corpus counts.
// Importing a small demonstration file must never make the status look complete.
const (
	KnowledgeCorpusTarget = 50000
	PoCCorpusTarget       = 30000

	maxCorpusRecordBytes = 1 << 20
	maxKnowledgeEntries  = 100000
	maxPoCEntries        = 100000
	maxCorpusTags        = 24
	maxCorpusReferences  = 16
)

var (
	corpusIDPattern   = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{1,95}$`)
	corpusSlugPattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,63}$`)
	cwePattern        = regexp.MustCompile(`^CWE-[0-9]{1,5}$`)
	cvePattern        = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)
)

// KnowledgeEntry is vetted explanatory material. It is data only: importing an
// entry does not execute code, contact a target, or turn a claim into evidence.
type KnowledgeEntry struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Category   string   `json:"category"`
	Component  string   `json:"component,omitempty"`
	CWE        string   `json:"cwe,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	Summary    string   `json:"summary"`
	Body       string   `json:"body"`
	References []string `json:"references,omitempty"`
	Source     string   `json:"source,omitempty"`
}

// PoCEntry describes an externally supplied verification recipe. The catalog
// indexes metadata and text; it is deliberately not an execution engine.
type PoCEntry struct {
	ID               string   `json:"id"`
	Title            string   `json:"title"`
	CVE              string   `json:"cve,omitempty"`
	Component        string   `json:"component"`
	Product          string   `json:"product,omitempty"`
	AffectedVersions string   `json:"affected_versions,omitempty"`
	Tags             []string `json:"tags,omitempty"`
	Summary          string   `json:"summary"`
	Verification     string   `json:"verification"`
	Prerequisites    []string `json:"prerequisites,omitempty"`
	References       []string `json:"references,omitempty"`
	Source           string   `json:"source,omitempty"`
}

type CorpusStats struct {
	KnowledgeCount  int  `json:"knowledge_count"`
	PoCCount        int  `json:"poc_count"`
	KnowledgeTarget int  `json:"knowledge_target"`
	PoCTarget       int  `json:"poc_target"`
	KnowledgeMet    bool `json:"knowledge_target_met"`
	PoCMet          bool `json:"poc_target_met"`
	GoalsMet        bool `json:"goals_met"`
}

type CorpusImportReport struct {
	Added      int `json:"added"`
	Duplicates int `json:"duplicates"`
	Total      int `json:"total"`
}

type CorpusSearchOptions struct {
	Query     string
	Category  string
	Component string
	Tag       string
	CWE       string
	CVE       string
	Limit     int
}

type KnowledgeSearchResult struct {
	Total int              `json:"total"`
	Count int              `json:"count"`
	Items []KnowledgeEntry `json:"items"`
}

type PoCSearchResult struct {
	Total int        `json:"total"`
	Count int        `json:"count"`
	Items []PoCEntry `json:"items"`
}

type knowledgeRecord struct {
	entry  KnowledgeEntry
	digest [32]byte
}

type pocRecord struct {
	entry  PoCEntry
	digest [32]byte
}

// CorpusCatalog is a copy-on-import index. An in-memory catalog starts from
// seed data; OpenPersistentCorpusCatalog additionally durably stores user imports.
type CorpusCatalog struct {
	mu                sync.RWMutex
	knowledge         map[string]knowledgeRecord
	pocs              map[string]pocRecord
	readonlyKnowledge map[string]struct{}
	readonlyPoC       map[string]struct{}
	storePath         string
}

func NewCorpusCatalog() *CorpusCatalog {
	return &CorpusCatalog{
		knowledge: map[string]knowledgeRecord{}, pocs: map[string]pocRecord{},
		readonlyKnowledge: map[string]struct{}{}, readonlyPoC: map[string]struct{}{},
	}
}

var defaultCorpusCatalog = mustSeedCorpusCatalog()

// DefaultCorpusCatalog returns the process-wide catalog used by the API.
func DefaultCorpusCatalog() *CorpusCatalog { return defaultCorpusCatalog }

func mustSeedCorpusCatalog() *CorpusCatalog {
	c := NewCorpusCatalog()
	for _, e := range builtinKnowledgeEntries() {
		normalized, digest, err := normalizeKnowledge(e)
		if err != nil {
			panic("invalid built-in knowledge entry: " + err.Error())
		}
		c.knowledge[normalized.ID] = knowledgeRecord{entry: normalized, digest: digest}
		c.readonlyKnowledge[normalized.ID] = struct{}{}
	}
	return c
}

func builtinKnowledgeEntries() []KnowledgeEntry {
	return []KnowledgeEntry{
		{
			ID: "web-sqli-verification", Title: "SQL 注入：从输入污点到可重复差异", Category: "vulnerability", Component: "web", CWE: "CWE-89",
			Tags:    []string{"sqli", "sql注入", "布尔盲注", "时间盲注"},
			Summary: "数据库把未分离的数据当成查询结构。可靠验证需要稳定基线、可逆对照与重复测量，而不是依赖单个报错。",
			Body:    "先确认参数确实进入数据库查询语义。优先使用等价的真/假条件或重复延时对照，同时保持请求方法、会话、编码和服务端缓存条件一致。比较状态、长度、结构化字段或稳定延时分布，排除软 404 与偶发抖动。报错只能说明解析异常，不能单独证明可利用。时间盲注应做邻近延时档位和反向条件，数据提取只取完成证明所需的最小量。",
			Source:  "ARTEX-NEXT built-in editorial",
		},
		{
			ID: "web-xss-context", Title: "跨站脚本：输出上下文决定验证方式", Category: "vulnerability", Component: "web", CWE: "CWE-79",
			Tags:    []string{"xss", "跨站脚本", "dom", "编码"},
			Summary: "HTML 文本、属性、脚本字符串和 DOM 汇点需要不同编码边界；响应中出现原字符并不等于脚本执行。",
			Body:    "先为可控输入标记反射或存储位置，再识别所在解析上下文及是否经过 HTML、属性、URL 或 JavaScript 编码。验证应使用无外带副作用的标记并在受控浏览器中观察实际执行，而不是只看载荷是否被原样回显。存储型入口还要区分写入响应与后续读取页面。修复判断基于正确上下文编码、DOM 安全汇点与可信类型校验，不依赖简单黑名单。",
			Source:  "ARTEX-NEXT built-in editorial",
		},
		{
			ID: "web-ssrf-netloc", Title: "SSRF：先证明服务器侧出站，再讨论影响", Category: "vulnerability", Component: "web", CWE: "CWE-918",
			Tags:    []string{"ssrf", "出站", "dns", "元数据"},
			Summary: "可控 URL 参数只是入口线索；需要独立回连或受控监听证明请求由服务器发起，并辨别代理回显和重定向。",
			Body:    "选稳定的 URL 类参数，使用自己控制的合作者域名或监听器观察 DNS/HTTP 回连，记录时间与来源。若只能观察响应差异，应排除出站代理、缓存、URL 预览等二手抓取。确认基础 SSRF 后再核对重定向策略、协议白名单与目标网络位置；访问云元数据或内部管理面属于影响验证，必须限定在目标任务授权范围并优先使用无副作用读取。短期存在回连不代表长期可利用，记录网络与鉴权前提。",
			Source:  "ARTEX-NEXT built-in editorial",
		},
		{
			ID: "web-path-traversal", Title: "路径遍历：规范化差异不是唯一证据", Category: "vulnerability", Component: "web", CWE: "CWE-22",
			Tags:    []string{"lfi", "traversal", "路径遍历", "目录穿越"},
			Summary: "区分普通文件读取、模板包含和执行；记录应用目录、工作目录与操作系统规范化规则。",
			Body:    "先确认参数控制文件路径片段，比较正常路径与越界引用并处理统一错误页、软重定向和大小写文件系统。只读取证明所需的最小文件，不扩大到无关敏感内容。编码形式要结合解码顺序判断，重复编码可能只是未解码的普通字符。能读取文件与能包含执行代码是不同影响等级；日志投毒等利用需要独立证明条件与实际执行，不应假定一定可达。",
			Source:  "ARTEX-NEXT built-in editorial",
		},
		{
			ID: "web-upload-parser", Title: "文件上传：验证落盘位置与服务端解析", Category: "vulnerability", Component: "web", CWE: "CWE-434",
			Tags:    []string{"upload", "上传", "解析", "扩展名"},
			Summary: "客户端扩展名和 Content-Type 不决定安全性。证据应包含实际存储位置、服务器类型、访问映射与是否解析执行。",
			Body:    "先确认上传成功并记录返回标识，通过受影响应用提供的正常下载或读取接口验证服务端保存内容。不要仅凭 200 状态推断落盘。解析验证取决于 Web 服务器/应用映射、允许的扩展名、大小写与多后缀、内容嗅探配置及目录执行权限。只有在授权且确认解析条件后才选择对应语言的产物；实验文件应可识别、可清理并保留哈希。",
			Source:  "ARTEX-NEXT built-in editorial",
		},
		{
			ID: "web-deserialization", Title: "反序列化：可控数据、可达类型与影响链分开判断", Category: "vulnerability", Component: "web", CWE: "CWE-502",
			Tags:    []string{"deserialization", "反序列化", "gadget"},
			Summary: "识别序列化格式和可控输入并不足够；需要可达 gadget、触发点及可观测副作用的证据。",
			Body:    "先定位 Cookie、请求体、缓存对象或消息字段中的序列化标记和实际解析路径。无副作用的类型标记可帮助判断类型混入或调用链是否触发，生产目标避免会造成真实破坏的 gadget。不同语言与库的序列化格式和过滤机制不同，不能把报错特征泛化为任意代码执行。确认版本、依赖类路径、回调条件与输出通道，并在受控环境给出最小可重复证明。",
			Source:  "ARTEX-NEXT built-in editorial",
		},
		{
			ID: "web-xxe-entities", Title: "XXE：解析器是否处理外部实体会因库和选项而异", Category: "vulnerability", Component: "web", CWE: "CWE-611",
			Tags:    []string{"xxe", "xml", "实体", "dtd"},
			Summary: "入口支持 XML 不等于存在 XXE；需确认外部实体或外部 DTD 被解析以及响应、报错或带外通道可观测。",
			Body:    "先确认正常 XML 请求可以影响应用结果，再用内部实体等无副作用对照。测试外部实体解析时优先通过受控合作者域名观察 DNS/HTTP，而不是直接读取敏感文件。错误信息可能被全局拦截，盲 XXE 需要验证回连来源与时序并排除普通网络探测噪声。外部 DTD、参数实体和 XInclude 是不同条件；修正应禁用外部实体和 DTD，或采用不解析非必要 XML 的格式。",
			Source:  "ARTEX-NEXT built-in editorial",
		},
		{
			ID: "web-jwt-signature", Title: "JWT 校验：算法名称不是信任依据", Category: "vulnerability", Component: "web", CWE: "CWE-347",
			Tags:    []string{"jwt", "oauth", "签名", "算法混淆"},
			Summary: "先确认服务端实际使用哪种密钥和算法校验，不把仅修改 alg 字段或能解码载荷当作漏洞。",
			Body:    "JWT 的头部和载荷本来就可读，泄露声明不是签名缺陷。测试时使用获准的测试身份与测试密钥，观察服务端是否严格限定预期算法和密钥类型，是否正确核对签名、iss、aud、exp、nbf 与主体绑定。保留原始令牌对照并避免把真实凭据写入报告。算法混淆需要公钥被错误当作 HMAC 密钥等实际条件，单独把 alg 改成 none 通常会被拒。",
			Source:  "ARTEX-NEXT built-in editorial",
		},
		{
			ID: "web-request-smuggling", Title: "请求走私：优先识别边界，避免污染共享连接", Category: "vulnerability", Component: "web", CWE: "CWE-444",
			Tags:    []string{"smuggling", "走私", "te", "cl", "代理"},
			Summary: "前后端对消息长度或传输编码的解释差异可能造成请求边界错位；生产共享链路上的实验风险较高。",
			Body:    "先识别反向代理、HTTP 版本、连接复用与规范化行为。仅在明确许可且有隔离条件的入口进行时延或无害标记对照，不应在正常用户共享的持久连接上投递会污染后续请求的载荷。CL.TE、TE.CL、TE.TE 等分类是假设，具体结果依赖代理和上游实现、降级规则及是否重用后端连接。证据应包含重复对照与边界行为解释，不能只凭单个 400 或超时。",
			Source:  "ARTEX-NEXT built-in editorial",
		},
		{
			ID: "middleware-java-log4j", Title: "中间件组件排查：先确认实际加载组件与版本", Category: "configuration", Component: "java-logging", CWE: "CWE-917",
			Tags:    []string{"java", "log4j", "中间件", "版本"},
			Summary: "依赖声明、二进制类路径和运行时可加载组件可能不同；从横幅或单个依赖文件推断版本容易误报。",
			Body:    "把组件证据分为直接响应、构建清单、打包内类和运行时配置，逐层记录来源与不确定性。同一应用可能嵌套多个日志库版本，升级声明不等于运行时类路径已替换。JNDI 等利用面取决于具体版本、配置、查找开关与可达协议出口，应在核对官方安全公告与补丁差异后验证条件。对外验证优先使用受控合作者域名做最小查找观测，不投递未知第三方代码。",
			Source:  "ARTEX-NEXT built-in editorial",
		},
	}
}

func readableCorpusText(field, value string) error {
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s must be valid UTF-8", field)
	}
	for _, r := range value {
		if r == 0 || r == 0x7f || (r < 0x20 && r != '\n' && r != '\r' && r != '\t') {
			return fmt.Errorf("%s contains a control character", field)
		}
	}
	return nil
}

func normalizeCorpusString(field, value string, required bool, maxBytes int) (string, error) {
	value = strings.TrimSpace(value)
	if value == "" && required {
		return "", fmt.Errorf("%s is required", field)
	}
	if len(value) > maxBytes {
		return "", fmt.Errorf("%s exceeds %d bytes", field, maxBytes)
	}
	if err := readableCorpusText(field, value); err != nil {
		return "", err
	}
	return value, nil
}

func normalizeCorpusID(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	if !corpusIDPattern.MatchString(value) {
		return "", errors.New("id must match [a-z0-9][a-z0-9_.-]{1,95}")
	}
	return value, nil
}

func normalizeCorpusTags(tags []string) ([]string, error) {
	seen := make(map[string]bool, len(tags))
	out := make([]string, 0, len(tags))
	for _, tag := range tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" {
			continue
		}
		if len(tag) > 64 {
			return nil, errors.New("each tag must be at most 64 bytes")
		}
		if err := readableCorpusText("tag", tag); err != nil {
			return nil, err
		}
		if !seen[tag] {
			seen[tag] = true
			out = append(out, tag)
		}
	}
	if len(out) > maxCorpusTags {
		return nil, fmt.Errorf("at most %d tags are allowed", maxCorpusTags)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeCorpusReferences(refs []string) ([]string, error) {
	seen := make(map[string]bool, len(refs))
	out := make([]string, 0, len(refs))
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			continue
		}
		parsed, parseErr := url.ParseRequestURI(ref)
		if len(ref) > 2048 || parseErr != nil || parsed.Host == "" || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.User != nil {
			return nil, errors.New("references must be http(s) URLs of at most 2048 bytes")
		}
		if err := readableCorpusText("reference", ref); err != nil {
			return nil, err
		}
		if !seen[ref] {
			seen[ref] = true
			out = append(out, ref)
		}
	}
	if len(out) > maxCorpusReferences {
		return nil, fmt.Errorf("at most %d references are allowed", maxCorpusReferences)
	}
	sort.Strings(out)
	return out, nil
}

func normalizeKnowledge(entry KnowledgeEntry) (KnowledgeEntry, [32]byte, error) {
	var digest [32]byte
	var err error
	if entry.ID, err = normalizeCorpusID(entry.ID); err != nil {
		return entry, digest, err
	}
	if entry.Title, err = normalizeCorpusString("title", entry.Title, true, 256); err != nil {
		return entry, digest, err
	}
	entry.Category = strings.ToLower(strings.TrimSpace(entry.Category))
	if !corpusSlugPattern.MatchString(entry.Category) {
		return entry, digest, errors.New("category must match [a-z][a-z0-9_-]{1,63}")
	}
	if entry.Component, err = normalizeCorpusString("component", entry.Component, false, 128); err != nil {
		return entry, digest, err
	}
	entry.CWE = strings.ToUpper(strings.TrimSpace(entry.CWE))
	if entry.CWE != "" && !cwePattern.MatchString(entry.CWE) {
		return entry, digest, errors.New("cwe must look like CWE-79")
	}
	if entry.Summary, err = normalizeCorpusString("summary", entry.Summary, true, 4096); err != nil {
		return entry, digest, err
	}
	if entry.Body, err = normalizeCorpusString("body", entry.Body, true, 256<<10); err != nil {
		return entry, digest, err
	}
	if entry.Source, err = normalizeCorpusString("source", entry.Source, false, 512); err != nil {
		return entry, digest, err
	}
	if entry.Tags, err = normalizeCorpusTags(entry.Tags); err != nil {
		return entry, digest, err
	}
	if entry.References, err = normalizeCorpusReferences(entry.References); err != nil {
		return entry, digest, err
	}
	raw, err := json.Marshal(entry)
	if err != nil {
		return entry, digest, err
	}
	digest = sha256.Sum256(raw)
	return entry, digest, nil
}

func normalizePoC(entry PoCEntry) (PoCEntry, [32]byte, error) {
	var digest [32]byte
	var err error
	if entry.ID, err = normalizeCorpusID(entry.ID); err != nil {
		return entry, digest, err
	}
	if entry.Title, err = normalizeCorpusString("title", entry.Title, true, 256); err != nil {
		return entry, digest, err
	}
	entry.CVE = strings.ToUpper(strings.TrimSpace(entry.CVE))
	if entry.CVE != "" && !cvePattern.MatchString(entry.CVE) {
		return entry, digest, errors.New("cve must look like CVE-2021-44228")
	}
	if entry.Component, err = normalizeCorpusString("component", entry.Component, true, 128); err != nil {
		return entry, digest, err
	}
	if entry.Product, err = normalizeCorpusString("product", entry.Product, false, 128); err != nil {
		return entry, digest, err
	}
	if entry.AffectedVersions, err = normalizeCorpusString("affected_versions", entry.AffectedVersions, false, 1024); err != nil {
		return entry, digest, err
	}
	if entry.Summary, err = normalizeCorpusString("summary", entry.Summary, true, 4096); err != nil {
		return entry, digest, err
	}
	if entry.Verification, err = normalizeCorpusString("verification", entry.Verification, true, 256<<10); err != nil {
		return entry, digest, err
	}
	if entry.Source, err = normalizeCorpusString("source", entry.Source, false, 512); err != nil {
		return entry, digest, err
	}
	if entry.Tags, err = normalizeCorpusTags(entry.Tags); err != nil {
		return entry, digest, err
	}
	if entry.References, err = normalizeCorpusReferences(entry.References); err != nil {
		return entry, digest, err
	}
	if len(entry.Prerequisites) > 32 {
		return entry, digest, errors.New("at most 32 prerequisites are allowed")
	}
	prereqs := make([]string, 0, len(entry.Prerequisites))
	for _, prerequisite := range entry.Prerequisites {
		if prerequisite, err = normalizeCorpusString("prerequisite", prerequisite, false, 1024); err != nil {
			return entry, digest, err
		}
		if prerequisite != "" {
			prereqs = append(prereqs, prerequisite)
		}
	}
	entry.Prerequisites = prereqs
	raw, err := json.Marshal(entry)
	if err != nil {
		return entry, digest, err
	}
	digest = sha256.Sum256(raw)
	return entry, digest, nil
}

func cloneKnowledge(e KnowledgeEntry) KnowledgeEntry {
	e.Tags = append([]string(nil), e.Tags...)
	e.References = append([]string(nil), e.References...)
	return e
}

func clonePoC(e PoCEntry) PoCEntry {
	e.Tags = append([]string(nil), e.Tags...)
	e.References = append([]string(nil), e.References...)
	e.Prerequisites = append([]string(nil), e.Prerequisites...)
	return e
}

// decodeCorpusLine is strict about unknown fields so misspelled metadata is not
// silently discarded while an entry still appears to import successfully.
func decodeCorpusLine(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("each line must contain exactly one JSON object")
	}
	return nil
}

// ImportKnowledgeJSONL atomically imports newline-delimited KnowledgeEntry
// objects. Exact duplicates are safe to resend; a different record with an
// existing ID is a conflict and rolls back the entire batch.
func (c *CorpusCatalog) ImportKnowledgeJSONL(ctx context.Context, input io.Reader) (CorpusImportReport, error) {
	var report CorpusImportReport
	if c == nil {
		return report, errors.New("knowledge catalog is nil")
	}
	staged := make(map[string]knowledgeRecord)
	scan := bufio.NewScanner(input)
	scan.Buffer(make([]byte, 64<<10), 2*maxCorpusRecordBytes)
	line := 0
	for scan.Scan() {
		line++
		if err := ctx.Err(); err != nil {
			return report, err
		}
		raw := bytes.TrimSpace(bytes.TrimPrefix(scan.Bytes(), []byte("\xef\xbb\xbf")))
		if len(raw) == 0 {
			continue
		}
		if len(raw) > maxCorpusRecordBytes {
			return report, fmt.Errorf("knowledge line %d: record exceeds %d bytes", line, maxCorpusRecordBytes)
		}
		var entry KnowledgeEntry
		if err := decodeCorpusLine(raw, &entry); err != nil {
			return report, fmt.Errorf("knowledge line %d: %v", line, err)
		}
		entry, digest, err := normalizeKnowledge(entry)
		if err != nil {
			return report, fmt.Errorf("knowledge line %d: %v", line, err)
		}
		if previous, ok := staged[entry.ID]; ok {
			if previous.digest == digest {
				report.Duplicates++
				continue
			}
			return report, fmt.Errorf("knowledge line %d: conflicting content for id %q", line, entry.ID)
		}
		staged[entry.ID] = knowledgeRecord{entry: entry, digest: digest}
	}
	if err := scan.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return report, fmt.Errorf("knowledge line %d: record exceeds %d bytes", line+1, maxCorpusRecordBytes)
		}
		return report, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, incoming := range staged {
		if existing, ok := c.knowledge[id]; ok {
			if existing.digest != incoming.digest {
				return report, fmt.Errorf("knowledge id %q already exists with different content", id)
			}
		}
	}
	newCount := 0
	for id, incoming := range staged {
		if existing, ok := c.knowledge[id]; !ok || existing.digest != incoming.digest {
			newCount++
		}
	}
	if len(c.knowledge)+newCount > maxKnowledgeEntries {
		return report, fmt.Errorf("knowledge catalog limit of %d entries would be exceeded", maxKnowledgeEntries)
	}
	added := make([]string, 0, newCount)
	for id, incoming := range staged {
		if existing, ok := c.knowledge[id]; ok && existing.digest == incoming.digest {
			report.Duplicates++
			continue
		}
		c.knowledge[id] = incoming
		added = append(added, id)
		report.Added++
	}
	if len(added) > 0 {
		if err := c.persistLocked(); err != nil {
			for _, id := range added {
				delete(c.knowledge, id)
			}
			return CorpusImportReport{}, fmt.Errorf("persist knowledge import: %w", err)
		}
	}
	report.Total = len(c.knowledge)
	return report, nil
}

// ImportPoCJSONL has the same atomic, duplicate-safe semantics as knowledge import.
func (c *CorpusCatalog) ImportPoCJSONL(ctx context.Context, input io.Reader) (CorpusImportReport, error) {
	var report CorpusImportReport
	if c == nil {
		return report, errors.New("poc catalog is nil")
	}
	staged := make(map[string]pocRecord)
	scan := bufio.NewScanner(input)
	scan.Buffer(make([]byte, 64<<10), 2*maxCorpusRecordBytes)
	line := 0
	for scan.Scan() {
		line++
		if err := ctx.Err(); err != nil {
			return report, err
		}
		raw := bytes.TrimSpace(bytes.TrimPrefix(scan.Bytes(), []byte("\xef\xbb\xbf")))
		if len(raw) == 0 {
			continue
		}
		if len(raw) > maxCorpusRecordBytes {
			return report, fmt.Errorf("poc line %d: record exceeds %d bytes", line, maxCorpusRecordBytes)
		}
		var entry PoCEntry
		if err := decodeCorpusLine(raw, &entry); err != nil {
			return report, fmt.Errorf("poc line %d: %v", line, err)
		}
		entry, digest, err := normalizePoC(entry)
		if err != nil {
			return report, fmt.Errorf("poc line %d: %v", line, err)
		}
		if previous, ok := staged[entry.ID]; ok {
			if previous.digest == digest {
				report.Duplicates++
				continue
			}
			return report, fmt.Errorf("poc line %d: conflicting content for id %q", line, entry.ID)
		}
		staged[entry.ID] = pocRecord{entry: entry, digest: digest}
	}
	if err := scan.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return report, fmt.Errorf("poc line %d: record exceeds %d bytes", line+1, maxCorpusRecordBytes)
		}
		return report, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, incoming := range staged {
		if existing, ok := c.pocs[id]; ok && existing.digest != incoming.digest {
			return report, fmt.Errorf("poc id %q already exists with different content", id)
		}
	}
	newCount := 0
	for id, incoming := range staged {
		if existing, ok := c.pocs[id]; !ok || existing.digest != incoming.digest {
			newCount++
		}
	}
	if len(c.pocs)+newCount > maxPoCEntries {
		return report, fmt.Errorf("poc catalog limit of %d entries would be exceeded", maxPoCEntries)
	}
	added := make([]string, 0, newCount)
	for id, incoming := range staged {
		if existing, ok := c.pocs[id]; ok && existing.digest == incoming.digest {
			report.Duplicates++
			continue
		}
		c.pocs[id] = incoming
		added = append(added, id)
		report.Added++
	}
	if len(added) > 0 {
		if err := c.persistLocked(); err != nil {
			for _, id := range added {
				delete(c.pocs, id)
			}
			return CorpusImportReport{}, fmt.Errorf("persist poc import: %w", err)
		}
	}
	report.Total = len(c.pocs)
	return report, nil
}

func (c *CorpusCatalog) Stats() CorpusStats {
	if c == nil {
		c = DefaultCorpusCatalog()
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	s := CorpusStats{
		KnowledgeCount: len(c.knowledge), PoCCount: len(c.pocs),
		KnowledgeTarget: KnowledgeCorpusTarget, PoCTarget: PoCCorpusTarget,
	}
	s.KnowledgeMet = s.KnowledgeCount >= s.KnowledgeTarget
	s.PoCMet = s.PoCCount >= s.PoCTarget
	s.GoalsMet = s.KnowledgeMet && s.PoCMet
	return s
}

func (c *CorpusCatalog) GetKnowledge(id string) (KnowledgeEntry, bool) {
	if c == nil {
		c = DefaultCorpusCatalog()
	}
	id = strings.ToLower(strings.TrimSpace(id))
	c.mu.RLock()
	defer c.mu.RUnlock()
	rec, ok := c.knowledge[id]
	if !ok {
		return KnowledgeEntry{}, false
	}
	return cloneKnowledge(rec.entry), true
}

func (c *CorpusCatalog) GetPoC(id string) (PoCEntry, bool) {
	if c == nil {
		c = DefaultCorpusCatalog()
	}
	id = strings.ToLower(strings.TrimSpace(id))
	c.mu.RLock()
	defer c.mu.RUnlock()
	rec, ok := c.pocs[id]
	if !ok {
		return PoCEntry{}, false
	}
	return clonePoC(rec.entry), true
}

func corpusLimit(limit int) (int, error) {
	if limit == 0 {
		return 20, nil
	}
	if limit < 0 || limit > 100 {
		return 0, errors.New("limit must be between 0 and 100")
	}
	return limit, nil
}

func queryTerms(query string) ([]string, error) {
	query = strings.ToLower(strings.TrimSpace(query))
	if len(query) > 512 {
		return nil, errors.New("query exceeds 512 bytes")
	}
	if err := readableCorpusText("query", query); err != nil {
		return nil, err
	}
	fields := strings.Fields(query)
	if len(fields) > 12 {
		return nil, errors.New("query has too many terms")
	}
	return fields, nil
}

// SearchKnowledge applies AND across query terms and filter fields, with a
// stable ranking and a bounded page size. Returned slices never alias catalog state.
func (c *CorpusCatalog) SearchKnowledge(opts CorpusSearchOptions) (KnowledgeSearchResult, error) {
	if c == nil {
		c = DefaultCorpusCatalog()
	}
	limit, err := corpusLimit(opts.Limit)
	if err != nil {
		return KnowledgeSearchResult{}, err
	}
	terms, err := queryTerms(opts.Query)
	if err != nil {
		return KnowledgeSearchResult{}, err
	}
	category := strings.ToLower(strings.TrimSpace(opts.Category))
	component := strings.ToLower(strings.TrimSpace(opts.Component))
	tag := strings.ToLower(strings.TrimSpace(opts.Tag))
	cwe := strings.ToUpper(strings.TrimSpace(opts.CWE))
	type scored struct {
		entry KnowledgeEntry
		score int
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	matches := make([]scored, 0)
	for _, rec := range c.knowledge {
		e := rec.entry
		if category != "" && e.Category != category || component != "" && strings.ToLower(e.Component) != component || cwe != "" && e.CWE != cwe {
			continue
		}
		if tag != "" {
			found := false
			for _, candidate := range e.Tags {
				if candidate == tag {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		haystack := strings.ToLower(strings.Join([]string{e.ID, e.Title, e.Category, e.Component, e.CWE, strings.Join(e.Tags, " "), e.Summary, e.Body}, "\n"))
		score := 0
		ok := true
		for _, term := range terms {
			count := strings.Count(haystack, term)
			if count == 0 {
				ok = false
				break
			}
			score += count
		}
		if !ok {
			continue
		}
		title := strings.ToLower(e.Title)
		id := strings.ToLower(e.ID)
		for _, term := range terms {
			if id == term {
				score += 1000
			} else if strings.Contains(id, term) {
				score += 100
			}
			if strings.Contains(title, term) {
				score += 30
			}
		}
		matches = append(matches, scored{entry: e, score: score})
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		if matches[i].entry.Title != matches[j].entry.Title {
			return matches[i].entry.Title < matches[j].entry.Title
		}
		return matches[i].entry.ID < matches[j].entry.ID
	})
	result := KnowledgeSearchResult{Total: len(matches), Items: make([]KnowledgeEntry, 0, min(len(matches), limit))}
	for i := 0; i < len(matches) && i < limit; i++ {
		result.Items = append(result.Items, cloneKnowledge(matches[i].entry))
	}
	result.Count = len(result.Items)
	return result, nil
}

func (c *CorpusCatalog) SearchPoC(opts CorpusSearchOptions) (PoCSearchResult, error) {
	if c == nil {
		c = DefaultCorpusCatalog()
	}
	limit, err := corpusLimit(opts.Limit)
	if err != nil {
		return PoCSearchResult{}, err
	}
	terms, err := queryTerms(opts.Query)
	if err != nil {
		return PoCSearchResult{}, err
	}
	component := strings.ToLower(strings.TrimSpace(opts.Component))
	tag := strings.ToLower(strings.TrimSpace(opts.Tag))
	cve := strings.ToUpper(strings.TrimSpace(opts.CVE))
	type scored struct {
		entry PoCEntry
		score int
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	matches := make([]scored, 0)
	for _, rec := range c.pocs {
		e := rec.entry
		if component != "" && strings.ToLower(e.Component) != component || cve != "" && e.CVE != cve {
			continue
		}
		if tag != "" {
			found := false
			for _, candidate := range e.Tags {
				if candidate == tag {
					found = true
					break
				}
			}
			if !found {
				continue
			}
		}
		haystack := strings.ToLower(strings.Join([]string{e.ID, e.Title, e.CVE, e.Component, e.Product, e.AffectedVersions, strings.Join(e.Tags, " "), e.Summary, e.Verification, strings.Join(e.Prerequisites, " ")}, "\n"))
		score := 0
		ok := true
		for _, term := range terms {
			count := strings.Count(haystack, term)
			if count == 0 {
				ok = false
				break
			}
			score += count
		}
		if !ok {
			continue
		}
		for _, term := range terms {
			if strings.ToLower(e.CVE) == term || strings.ToLower(e.ID) == term {
				score += 1000
			}
			if strings.Contains(strings.ToLower(e.Title), term) {
				score += 30
			}
		}
		matches = append(matches, scored{entry: e, score: score})
	}
	sort.Slice(matches, func(i, j int) bool {
		if matches[i].score != matches[j].score {
			return matches[i].score > matches[j].score
		}
		if matches[i].entry.Title != matches[j].entry.Title {
			return matches[i].entry.Title < matches[j].entry.Title
		}
		return matches[i].entry.ID < matches[j].entry.ID
	})
	result := PoCSearchResult{Total: len(matches), Items: make([]PoCEntry, 0, min(len(matches), limit))}
	for i := 0; i < len(matches) && i < limit; i++ {
		result.Items = append(result.Items, clonePoC(matches[i].entry))
	}
	result.Count = len(result.Items)
	return result, nil
}
