package server

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/next"
	actool "github.com/Autumn-27/norma/tool"
)

// mcpNextTools 将 Next 的只读方法库和工具索引作为外部 MCP 能力暴露。
// 全部为进程内常量读取，不接受目标、命令、文件路径或凭证，也不会触发扫描；
// 与任务相关的远控/重放能力仍只能通过受认证的 Next HTTP API 操作。
func (s *Server) mcpNextTools() []mcpTool {
	return []mcpTool{
		{
			Name: "list_security_skills", Scope: db.APIScopeRead,
			Description: "列出 Next 内置的 53 个渗透方法卡索引，可按阶段筛选。仅方法论，不执行扫描。",
			Schema: objSchema(map[string]any{
				"stage": map[string]any{"type": "string", "enum": []string{"recon", "enumeration", "vulnerability", "exploitation", "post-exploitation", "reporting", "all"}, "description": "可选：攻击链阶段"},
			}),
			Run: mcpListSecuritySkills,
		},
		{
			Name: "get_security_skill", Scope: db.APIScopeRead,
			Description: "按 id 获取一张方法卡的触发词、建议工具、操作顺序和验证要求。仅方法论，不代表已执行工具。",
			Schema:      objSchema(map[string]any{"id": strParam("方法卡 id，例如 sql_injection")}, "id"),
			Run:         mcpGetSecuritySkill,
		},
		{
			Name: "recommend_security_skills", Scope: db.APIScopeRead,
			Description: "按阶段和当前观察到的技术或现象推荐最多 10 张方法卡。返回完整步骤；只做本地路由，不访问目标。",
			Schema: objSchema(map[string]any{
				"stage": map[string]any{"type": "string", "enum": []string{"recon", "enumeration", "vulnerability", "exploitation", "post-exploitation", "reporting", "all"}},
				"query": strParam("目标技术或现象，例如 sql注入、webshell、JWT"),
				"limit": intParam("1..10，默认 5"),
			}, "query"),
			Run: mcpRecommendSecuritySkills,
		},
		{
			Name: "list_next_tools", Scope: db.APIScopeRead,
			Description: "列出 Next 自动渗透引擎内置工具的名称、分类、风险标注、版本和说明。只读元数据，不执行工具。",
			Schema:      objSchema(map[string]any{}),
			Run:         mcpListNextTools,
		},
		{
			Name: "get_next_tool", Scope: db.APIScopeRead,
			Description: "按名称查看 Next 内置工具的参数、风险标注与适用目标说明。只读元数据，不执行工具。",
			Schema:      objSchema(map[string]any{"name": strParam("内置工具名，例如 security_skill")}, "name"),
			Run:         mcpGetNextTool,
		},
		{
			Name: "get_corpus_stats", Scope: db.APIScopeRead,
			Description: "查看知识库与 PoC 配方的实际条目数、目标数和达标标记。达标标记只表示数量，不代表质量审核或已在目标上验证。",
			Schema:      objSchema(map[string]any{}),
			Run: func(_ context.Context, _ *db.APIToken, _ json.RawMessage) (actool.Result, error) {
				return jsonResult(s.nextCorpusCatalog().Stats())
			},
		},
		{
			Name: "search_knowledge_cards", Scope: db.APIScopeRead,
			Description: "在持久化知识卡中检索，可按分类、组件、标签、CWE 过滤，最多返回 50 条正文。仅资料检索，不访问目标、不执行正文。" + mcpUntrustedNote,
			Schema: objSchema(map[string]any{
				"query":     strParam("检索词，多个词按 AND 匹配；留空浏览全部"),
				"category":  strParam("可选：分类，例如 vulnerability"),
				"component": strParam("可选：组件，例如 web"),
				"tag":       strParam("可选：标签"),
				"cwe":       strParam("可选：CWE，例如 CWE-89"),
				"limit":     intParam("1..50，默认 10"),
			}),
			Run: s.mcpSearchKnowledgeCards,
		},
		{
			Name: "get_knowledge_card", Scope: db.APIScopeRead,
			Description: "按 id 获取一张知识卡的摘要、正文与来源。仅返回供推理的资料，不执行正文。" + mcpUntrustedNote,
			Schema:      objSchema(map[string]any{"id": strParam("知识卡 id，例如 web-sqli-verification")}, "id"),
			Run:         s.mcpGetKnowledgeCard,
		},
		{
			Name: "search_poc_recipes", Scope: db.APIScopeRead,
			Description: "在 PoC 配方数据中检索，可按组件、标签、CWE、CVE 过滤，最多返回 50 条。只返回复现条件和验证说明文本，绝不执行配方、载荷或对目标发起请求。" + mcpUntrustedNote,
			Schema: objSchema(map[string]any{
				"query":     strParam("检索词，多个词按 AND 匹配；留空浏览全部"),
				"component": strParam("可选：组件/产品"),
				"tag":       strParam("可选：标签"),
				"cwe":       strParam("可选：CWE"),
				"cve":       strParam("可选：CVE 编号"),
				"limit":     intParam("1..50，默认 10"),
			}),
			Run: s.mcpSearchPoCRecipes,
		},
		{
			Name: "get_poc_recipe", Scope: db.APIScopeRead,
			Description: "按 id 获取一条 PoC 配方的适用版本、前置条件、验证说明与参考来源。只返回不可信资料文本，不执行配方。" + mcpUntrustedNote,
			Schema:      objSchema(map[string]any{"id": strParam("PoC 配方 id")}, "id"),
			Run:         s.mcpGetPoCRecord,
		},
	}
}

func (s *Server) nextCorpusCatalog() *next.CorpusCatalog {
	if s != nil && s.nextSys != nil && s.nextSys.corpus != nil {
		return s.nextSys.corpus
	}
	return next.DefaultCorpusCatalog()
}

type mcpCorpusSearchArgs struct {
	Query     string `json:"query"`
	Category  string `json:"category"`
	Component string `json:"component"`
	Tag       string `json:"tag"`
	CWE       string `json:"cwe"`
	CVE       string `json:"cve"`
	Limit     *int   `json:"limit"`
}

func (a mcpCorpusSearchArgs) options() (next.CorpusSearchOptions, error) {
	limit := 10
	if a.Limit != nil {
		if *a.Limit < 1 || *a.Limit > 50 {
			return next.CorpusSearchOptions{}, errors.New("limit out of range")
		}
		limit = *a.Limit
	}
	return next.CorpusSearchOptions{
		Query: a.Query, Category: a.Category, Component: a.Component,
		Tag: a.Tag, CWE: a.CWE, CVE: a.CVE, Limit: limit,
	}, nil
}

func (s *Server) mcpSearchKnowledgeCards(_ context.Context, _ *db.APIToken, in json.RawMessage) (actool.Result, error) {
	var a mcpCorpusSearchArgs
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("参数无效: " + err.Error()), nil
	}
	opts, err := a.options()
	if err != nil {
		return actool.Errorf("limit 必须在 1..50"), nil
	}
	result, err := s.nextCorpusCatalog().SearchKnowledge(opts)
	if err != nil {
		return actool.Errorf("查询无效: " + err.Error()), nil
	}
	return jsonResult(result)
}

func (s *Server) mcpSearchPoCRecipes(_ context.Context, _ *db.APIToken, in json.RawMessage) (actool.Result, error) {
	var a mcpCorpusSearchArgs
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("参数无效: " + err.Error()), nil
	}
	opts, err := a.options()
	if err != nil {
		return actool.Errorf("limit 必须在 1..50"), nil
	}
	opts.Category = "" // PoC records have no knowledge category dimension.
	result, err := s.nextCorpusCatalog().SearchPoC(opts)
	if err != nil {
		return actool.Errorf("查询无效: " + err.Error()), nil
	}
	return jsonResult(result)
}

func (s *Server) mcpGetKnowledgeCard(_ context.Context, _ *db.APIToken, in json.RawMessage) (actool.Result, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.ID) == "" {
		return actool.Errorf("id 为必填"), nil
	}
	entry, ok := s.nextCorpusCatalog().GetKnowledge(a.ID)
	if !ok {
		return actool.Errorf("未找到知识卡: " + strings.TrimSpace(a.ID)), nil
	}
	return jsonResult(entry)
}

func (s *Server) mcpGetPoCRecord(_ context.Context, _ *db.APIToken, in json.RawMessage) (actool.Result, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.ID) == "" {
		return actool.Errorf("id 为必填"), nil
	}
	entry, ok := s.nextCorpusCatalog().GetPoC(a.ID)
	if !ok {
		return actool.Errorf("未找到 PoC 配方: " + strings.TrimSpace(a.ID)), nil
	}
	return jsonResult(entry)
}

func mcpListSecuritySkills(_ context.Context, _ *db.APIToken, in json.RawMessage) (actool.Result, error) {
	var a struct {
		Stage string `json:"stage"`
	}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Errorf("参数无效: " + err.Error()), nil
		}
	}
	a.Stage = strings.ToLower(strings.TrimSpace(a.Stage))
	if !mcpStageAllowed(a.Stage) {
		return actool.Errorf("stage 无效"), nil
	}
	out := []map[string]any{}
	for _, sk := range next.AllSecuritySkills() {
		if a.Stage == "" || a.Stage == "all" || sk.Stage == a.Stage {
			out = append(out, map[string]any{"id": sk.ID, "name": sk.Name, "stage": sk.Stage, "summary": sk.Summary})
		}
	}
	return jsonResult(map[string]any{"total": 53, "count": len(out), "skills": out})
}

func mcpStageAllowed(stage string) bool {
	switch stage {
	case "", "all", "recon", "enumeration", "vulnerability", "exploitation", "post-exploitation", "reporting":
		return true
	default:
		return false
	}
}

func mcpGetSecuritySkill(_ context.Context, _ *db.APIToken, in json.RawMessage) (actool.Result, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.ID) == "" {
		return actool.Errorf("id 为必填"), nil
	}
	sk, ok := next.GetSecuritySkill(a.ID)
	if !ok {
		return actool.Errorf("未找到方法卡: " + a.ID), nil
	}
	return jsonResult(sk)
}

func mcpRecommendSecuritySkills(_ context.Context, _ *db.APIToken, in json.RawMessage) (actool.Result, error) {
	var a struct {
		Stage string `json:"stage"`
		Query string `json:"query"`
		Limit *int   `json:"limit"`
	}
	if err := json.Unmarshal(in, &a); err != nil {
		return actool.Errorf("参数无效: " + err.Error()), nil
	}
	stage := strings.ToLower(strings.TrimSpace(a.Stage))
	query := strings.TrimSpace(a.Query)
	if query == "" {
		return actool.Errorf("query 为必填"), nil
	}
	if !mcpStageAllowed(stage) {
		return actool.Errorf("stage 无效"), nil
	}
	limit := 5
	if a.Limit != nil {
		if *a.Limit < 1 || *a.Limit > 10 {
			return actool.Errorf("limit 必须在 1..10"), nil
		}
		limit = *a.Limit
	}
	hits := next.RecommendSecuritySkills(stage, query, limit)
	return jsonResult(map[string]any{"stage": stage, "query": query, "count": len(hits), "skills": hits})
}

func mcpListNextTools(_ context.Context, _ *db.APIToken, _ json.RawMessage) (actool.Result, error) {
	defs := next.BuiltinTools()
	out := make([]map[string]any, 0, len(defs))
	for _, d := range defs {
		out = append(out, map[string]any{"name": d.Name, "category": d.Category, "risk": d.Risk, "version": d.Version, "description": d.Description})
	}
	return jsonResult(map[string]any{"count": len(out), "tools": out})
}

func mcpGetNextTool(_ context.Context, _ *db.APIToken, in json.RawMessage) (actool.Result, error) {
	var a struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(in, &a); err != nil || strings.TrimSpace(a.Name) == "" {
		return actool.Errorf("name 为必填"), nil
	}
	for _, d := range next.BuiltinTools() {
		if d.Name != a.Name {
			continue
		}
		params := make([]map[string]any, 0, len(d.Params))
		for _, p := range d.Params {
			params = append(params, map[string]any{"name": p.Name, "type": p.Type, "required": p.Required, "enum": p.Enum, "max_len": p.MaxLen})
		}
		return jsonResult(map[string]any{"name": d.Name, "category": d.Category, "risk": d.Risk, "version": d.Version, "description": d.Description, "params": params})
	}
	return actool.Errorf("未找到 Next 内置工具: " + a.Name), nil
}
