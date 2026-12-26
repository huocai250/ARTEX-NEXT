// ARTEX-NEXT LLM 双向同步（作者：火柴(huocai250)，AGPL-3.0）。
// 统一数据源：系统「模型接入」llm_profiles 是 Key 的唯一存放处；
// NEXT LLM 管理中心配置由 profiles 镜像生成（provider/model 一一对应，
// api_key_env 只存 profile:<id> 引用，不复制 Key）。管理中心改了
// 镜像条目的 BaseURL/模型/默认模型时，同步回 llm_profiles。
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/Autumn-27/artex/next"
)

// nextLLMSyncing 防双向同步回环（管理中心保存→回写 profiles→再镜像）。
var nextLLMSyncing atomic.Bool

// 镜像条目用 profile 真实名称（与「模型接入」页一致，如 deepseek-llm/magpie），
// 不再用 profile-<id> 内部名；镜像身份靠 APIKeyEnv 的 profile:<id> 引用识别，
// 旧版 profile-<id> 命名仍识别以便升级时清理替换。
func profileRefID(apiKeyEnv string) (int64, bool) {
	if !strings.HasPrefix(apiKeyEnv, "profile:") {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(apiKeyEnv, "profile:"), 10, 64)
	return id, err == nil && id > 0
}

func isLegacyProfileName(name string) (int64, bool) {
	if !strings.HasPrefix(name, "profile-") {
		return 0, false
	}
	id, err := strconv.ParseInt(strings.TrimPrefix(name, "profile-"), 10, 64)
	return id, err == nil && id > 0
}

// uniqueMirrorName 名称为空或与保留条目/已镜像条目重名时加后缀，避免引用串位。
func uniqueMirrorName(name string, used map[string]bool) string {
	name = strings.TrimSpace(name)
	if name == "" {
		name = "模型接入"
	}
	if !used[name] {
		used[name] = true
		return name
	}
	for i := 2; ; i++ {
		cand := fmt.Sprintf("%s (%d)", name, i)
		if !used[cand] {
			used[cand] = true
			return cand
		}
	}
}

// profileKindFormat 把模型接入 format 映射到 NEXT provider kind。
func profileKindFormat(format string) (kind, defaultBase string) {
	switch format {
	case "anthropic":
		return "anthropic", "https://api.anthropic.com"
	case "gemini":
		return "gemini", "https://generativelanguage.googleapis.com"
	default: // openai / openai-responses
		return "openai", "https://api.openai.com/v1"
	}
}

// syncNextLLMFromProfiles 把 llm_profiles 镜像进 NEXT 配置：
// 镜像条目（真实名称）全量替换，用户在管理中心自建的条目保留；
// 默认模型与 Agent 分配指向激活 profile。无 profile 时不动。
func (s *Server) syncNextLLMFromProfiles() {
	if s.nextLLMAdmin == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if !nextLLMSyncing.CompareAndSwap(false, true) {
		return
	}
	defer nextLLMSyncing.Store(false)

	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		log.Printf("[next] 警告: 读取模型接入 profile 失败，LLM 配置未镜像（管理中心可能显示旧值）: %v", err)
		return
	}
	if len(profiles) == 0 {
		// 无模型接入配置：已落库的出厂默认 deepseek（无真 Key）也清掉，
		// 管理中心保持空，不显示用不了的默认条目。
		s.stripDefaultSeedIfNoKey()
		return
	}
	stack := s.nextLLMAdmin.CurrentStack()
	if stack == nil {
		return
	}
	cfg := stack.Config
	beforeJSON, _ := json.Marshal(cfg) // 幂等判断：无变化不重建/不落库（读配置前同步用）

	// 保留非镜像条目。镜像 Provider 靠 profile:<id> Key 引用（或旧命名）识别，
	// 镜像模型 ID 与其 Provider 同名（真实名称），镜像 Gateway Kind=profile。
	// 无 Key 的出厂默认 deepseek 条目不展示：已有模型接入配置时去掉，
	// 只显示同步过来的（用户真设了 DEEPSEEK_API_KEY 则保留；
	// .env 里抄了示例占位符不算真 Key，照样去掉默认条目）。
	dropDefaultSeed := false
	for _, p := range cfg.Providers {
		if p.Name == "deepseek" && p.APIKeyEnv == "DEEPSEEK_API_KEY" && !next.EnvSecretConfigured("DEEPSEEK_API_KEY") {
			dropDefaultSeed = true
		}
	}
	managedProviders := map[string]bool{}
	for _, p := range cfg.Providers {
		if _, ok := profileRefID(p.APIKeyEnv); ok {
			managedProviders[p.Name] = true
		} else if _, ok := isLegacyProfileName(p.Name); ok {
			managedProviders[p.Name] = true
		}
	}
	providers := cfg.Providers[:0:0]
	usedNames := map[string]bool{}
	for _, p := range cfg.Providers {
		if dropDefaultSeed && p.Name == "deepseek" && p.APIKeyEnv == "DEEPSEEK_API_KEY" {
			continue
		}
		if !managedProviders[p.Name] {
			providers = append(providers, p)
			usedNames[p.Name] = true
		}
	}
	models := cfg.Models[:0:0]
	for _, m := range cfg.Models {
		if dropDefaultSeed && m.Provider == "deepseek" && m.ID == "deepseek-v4.1-flash" {
			continue
		}
		_, legacy := isLegacyProfileName(m.ID)
		if !legacy && !(managedProviders[m.Provider] && m.ID == m.Provider) {
			models = append(models, m)
			usedNames[m.ID] = true
		}
	}
	gateways := cfg.Gateways[:0:0]
	for _, g := range cfg.Gateways {
		if dropDefaultSeed && g.Name == "deepseek-official" {
			continue
		}
		_, legacy := isLegacyProfileName(g.Name)
		if g.Kind != "profile" && !legacy {
			gateways = append(gateways, g)
			usedNames[g.Name] = true
		}
	}

	var activeModel string
	for _, p := range profiles {
		if p.Format == "jev" || p.Model == "" {
			continue
		}
		kind, defBase := profileKindFormat(p.Format)
		base := strings.TrimSpace(p.BaseURL)
		if base == "" {
			base = defBase
		}
		name := uniqueMirrorName(p.Name, usedNames)
		providers = append(providers, next.ProviderEntry{
			Name: name, Kind: kind, BaseURL: base,
			APIKeyEnv:  fmt.Sprintf("profile:%d", p.ID),
			TimeoutSec: 120, MaxRetries: 2, MaxConcurrent: 4,
			Gateway: name, Enabled: true,
			SourceType: "profile", Protocol: p.Format,
		})
		gateways = append(gateways, next.GatewayEntry{
			Name: name, Kind: "profile", BaseURL: base, Enabled: true,
		})
		ctxTokens := p.ContextWindowK * 1000
		if ctxTokens <= 0 {
			ctxTokens = 256000
		}
		models = append(models, next.ModelEntry{
			ID: name, Provider: name, UpstreamModel: p.Model,
			Name: p.Name + " · " + p.Model, Gateway: name,
			ContextTokens: ctxTokens, MaxOutputTokens: 8192,
			Capabilities: []string{"chat", "reasoning", "tool-use", "json"},
			CapabilityStates: map[string]next.CapabilityState{
				"chat": next.CapDocumented, "reasoning": next.CapDocumented,
				"tool-use": next.CapDocumented, "json": next.CapDocumented,
			},
			Priority: 100 + p.Priority, Enabled: true,
		})
		if p.IsDefault {
			activeModel = name
		}
	}
	if activeModel == "" {
		return // 没有激活 profile，不动 NEXT 配置
	}
	cfg.Providers, cfg.Models, cfg.Gateways = providers, models, gateways
	cfg.DefaultModel = activeModel
	// Agent 分配指向激活模型（备用保留仍存在的模型）。
	exists := map[string]bool{}
	for _, m := range models {
		exists[m.ID] = true
	}
	for i := range cfg.Assignments {
		cfg.Assignments[i].ModelID = activeModel
		kept := cfg.Assignments[i].Fallbacks[:0:0]
		for _, fb := range cfg.Assignments[i].Fallbacks {
			if exists[fb] && fb != activeModel {
				kept = append(kept, fb)
			}
		}
		cfg.Assignments[i].Fallbacks = kept
	}
	if cfg.FallbackModel != "" && !exists[cfg.FallbackModel] {
		cfg.FallbackModel = ""
	}
	if afterJSON, _ := json.Marshal(cfg); string(afterJSON) == string(beforeJSON) {
		return // 已同步，无变化
	}
	if err := s.nextLLMAdmin.ReplaceConfig(context.Background(), cfg); err != nil {
		log.Printf("[next] LLM 同步（模型接入→管理中心）失败: %v", err)
		return
	}
	log.Printf("[next] LLM 已同步：模型接入 %d 个配置镜像到管理中心，默认模型 %s", len(profiles), activeModel)
}

// syncProfilesFromNext 管理中心保存后回写模型接入：镜像条目的
// BaseURL/上游模型改动写回 llm_profiles，默认模型为镜像时激活对应
// profile。Key 不回写（管理中心只有 profile:<id> 引用）。
func (s *Server) syncProfilesFromNext(cfg next.LLMConfig) {
	if s.m == nil || s.m.pg == nil || nextLLMSyncing.Load() {
		return
	}
	if !nextLLMSyncing.CompareAndSwap(false, true) {
		return
	}
	defer nextLLMSyncing.Store(false)

	providerProfile := map[string]int64{}
	for _, prov := range cfg.Providers {
		if id, ok := profileRefID(prov.APIKeyEnv); ok {
			providerProfile[prov.Name] = id
		} else if id, ok := isLegacyProfileName(prov.Name); ok {
			providerProfile[prov.Name] = id
		}
	}
	changed := false
	for _, m := range cfg.Models {
		id, managed := providerProfile[m.Provider]
		if !managed || (m.ID != m.Provider && func() bool { _, l := isLegacyProfileName(m.ID); return !l }()) {
			continue
		}
		p, err := s.m.pg.ProfileByID(id)
		if err != nil || p == nil {
			continue
		}
		base := ""
		for _, prov := range cfg.Providers {
			if prov.Name == m.Provider {
				base = strings.TrimSpace(prov.BaseURL)
			}
		}
		if m.UpstreamModel != "" && m.UpstreamModel != p.Model {
			p.Model = m.UpstreamModel
			changed = true
		}
		if base != "" && base != p.BaseURL {
			p.BaseURL = base
			changed = true
		}
		if changed {
			p.APIKey = "" // 空 Key 更新保留原 Key
			if _, err := s.m.pg.SaveProfile(p); err != nil {
				log.Printf("[next] LLM 同步回写 profile %d 失败: %v", id, err)
			}
			changed = false
		}
	}
	defaultProfileID, managed := int64(0), false
	for _, m := range cfg.Models {
		if m.ID == cfg.DefaultModel {
			defaultProfileID, managed = providerProfile[m.Provider]
		}
	}
	if id, legacy := isLegacyProfileName(cfg.DefaultModel); legacy {
		defaultProfileID, managed = id, true
	}
	if id := defaultProfileID; managed {
		if err := s.m.pg.SetActiveProfile(id); err == nil {
			s.invalidateProfileAgents()
			s.reapplyActiveProfile()
			log.Printf("[next] LLM 已同步：管理中心默认模型激活模型接入 profile %d", id)
		}
	}
}

// installProfileKeyResolver 注入 profile:<id> 密钥解析（读 llm_profiles）。
func (s *Server) installProfileKeyResolver() {
	next.ProfileKeyResolver = func(ctx context.Context, profileID string) (string, error) {
		id, err := strconv.ParseInt(profileID, 10, 64)
		if err != nil || s.m == nil || s.m.pg == nil {
			return "", fmt.Errorf("next: profile 引用无效")
		}
		p, err := s.m.pg.ProfileByID(id)
		if err != nil || p == nil {
			return "", fmt.Errorf("next: profile %d 不存在", id)
		}
		return p.APIKey, nil
	}
}

// stripDefaultSeedIfNoKey 无真 DEEPSEEK_API_KEY 时，从当前配置移除
// 出厂默认 deepseek Provider/Gateway/模型及指向它的默认/分配，落库。
func (s *Server) stripDefaultSeedIfNoKey() {
	if next.EnvSecretConfigured("DEEPSEEK_API_KEY") {
		return
	}
	stack := s.nextLLMAdmin.CurrentStack()
	if stack == nil {
		return
	}
	cfg := stack.Config
	hasSeed := false
	for _, p := range cfg.Providers {
		if p.Name == "deepseek" && p.APIKeyEnv == "DEEPSEEK_API_KEY" {
			hasSeed = true
		}
	}
	if !hasSeed {
		return
	}
	providers := cfg.Providers[:0:0]
	for _, p := range cfg.Providers {
		if !(p.Name == "deepseek" && p.APIKeyEnv == "DEEPSEEK_API_KEY") {
			providers = append(providers, p)
		}
	}
	gateways := cfg.Gateways[:0:0]
	for _, g := range cfg.Gateways {
		if g.Name != "deepseek-official" {
			gateways = append(gateways, g)
		}
	}
	models := cfg.Models[:0:0]
	exists := map[string]bool{}
	for _, m := range cfg.Models {
		if m.Provider == "deepseek" && m.ID == "deepseek-v4.1-flash" {
			continue
		}
		models = append(models, m)
		exists[m.ID] = true
	}
	cfg.Providers, cfg.Gateways, cfg.Models = providers, gateways, models
	if !exists[cfg.DefaultModel] {
		cfg.DefaultModel = ""
	}
	if !exists[cfg.FallbackModel] {
		cfg.FallbackModel = ""
	}
	assignments := cfg.Assignments[:0:0]
	for _, a := range cfg.Assignments {
		if exists[a.ModelID] {
			assignments = append(assignments, a)
		}
	}
	cfg.Assignments = assignments
	if err := s.nextLLMAdmin.ReplaceConfig(context.Background(), cfg); err != nil {
		log.Printf("[next] 清除默认 deepseek 条目失败: %v", err)
		return
	}
	log.Printf("[next] 无模型接入配置且无 DEEPSEEK_API_KEY，已清除默认 deepseek 条目")
}
