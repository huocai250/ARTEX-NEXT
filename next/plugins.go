// 插件目录加载（V4.0 8.5/第十一章，第二轮修复；第五轮 M3 真协议）：
//   - Provider 插件：目录内 *.json 清单声明独立协议
//     {kind, protocol:{base_kind, api_path, auth:{type,header,prefix},
//     headers, capabilities}}（旧 {kind, base_kind, api_path} 兼容），
//     按声明构造适配器并注册能力，管理中心即可配置该 kind，
//     无需改 Agent/调度代码；声明外能力请求明确拒绝。
//   - 工具插件：目录内 *.json 清单即 ToolDef（argv 模板/参数 Schema/
//     风险/平台声明），加载后经同一门控执行。
//
// 清单只声明配置不执行任意代码；路径经环境变量显式指定才加载。
// 作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ProviderPluginManifest Provider 插件清单。
type ProviderPluginManifest struct {
	Kind     string `json:"kind"`      // 新协议 kind 名
	BaseKind string `json:"base_kind"` // openai|anthropic|gemini（旧形态）
	APIPath  string `json:"api_path,omitempty"`
	// Protocol 真协议声明（第五轮 M3），优先于顶层 base_kind/api_path。
	Protocol *ProviderProtocolSpec `json:"protocol,omitempty"`
}

// ProviderProtocolSpec 插件协议声明：线缆基协议 + 路径 + 鉴权形态 +
// 固定头 + 能力声明。auth.type: ""（基协议默认）|bearer|header|none。
type ProviderProtocolSpec struct {
	BaseKind     string            `json:"base_kind"` // openai|anthropic|gemini|ollama|azure|custom
	APIPath      string            `json:"api_path,omitempty"`
	Auth         ProviderAuthSpec  `json:"auth,omitempty"`
	Headers      map[string]string `json:"headers,omitempty"`
	Capabilities []string          `json:"capabilities,omitempty"`
	// Mapping 第十一轮 M3：custom 异构协议声明式映射
	// （ollama/azure 预设可被 mapping 覆盖字段）。
	Mapping *ProviderMappingSpec `json:"mapping,omitempty"`
}

type ProviderAuthSpec struct {
	Type   string `json:"type,omitempty"` // bearer|header|none
	Header string `json:"header,omitempty"`
	Prefix string `json:"prefix,omitempty"`
}

// LoadProviderPluginsFromDir 加载目录内全部 Provider 插件清单并注册。
// 返回已注册 kind 列表；单个清单无效即报错（不静默跳过）。
func LoadProviderPluginsFromDir(dir string) ([]string, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("next: Provider 插件目录读取失败: %w", err)
	}
	var kinds []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return kinds, err
		}
		var m ProviderPluginManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return kinds, fmt.Errorf("next: Provider 插件 %s 清单无效: %w", e.Name(), err)
		}
		spec := ProviderProtocolSpec{BaseKind: m.BaseKind, APIPath: m.APIPath}
		if m.Protocol != nil {
			spec = *m.Protocol
		}
		switch spec.BaseKind {
		case "openai", "anthropic", "gemini", "ollama", "azure":
		case "custom":
			if err := spec.Mapping.validate(); err != nil {
				return kinds, fmt.Errorf("next: Provider 插件 %s %w", e.Name(), err)
			}
		default:
			return kinds, fmt.Errorf("next: Provider 插件 %s kind/base_kind 无效", e.Name())
		}
		if m.Kind == "" {
			return kinds, fmt.Errorf("next: Provider 插件 %s kind/base_kind 无效", e.Name())
		}
		switch spec.Auth.Type {
		case "", "bearer", "none":
		case "header":
			if spec.Auth.Header == "" {
				return kinds, fmt.Errorf("next: Provider 插件 %s auth.type=header 须声明 header", e.Name())
			}
		default:
			return kinds, fmt.Errorf("next: Provider 插件 %s auth.type %q 无效", e.Name(), spec.Auth.Type)
		}
		if err := RegisterProviderPluginWithCapabilities(m.Kind, func(cfg ProviderConfig) (Client, error) {
			// 第十一轮 M3：异构协议（ollama/azure/custom）走映射适配器。
			if spec.BaseKind == "ollama" || spec.BaseKind == "azure" || spec.BaseKind == "custom" {
				mapping, defPath, _ := presetMapping(spec.BaseKind)
				if spec.Mapping != nil {
					mapping = spec.Mapping
				}
				if cfg.APIPath == "" {
					cfg.APIPath = spec.APIPath
				}
				if len(spec.Headers) > 0 {
					merged := map[string]string{}
					for k, v := range spec.Headers {
						merged[k] = v
					}
					for k, v := range cfg.CustomHeaders {
						merged[k] = v
					}
					cfg.CustomHeaders = merged
				}
				switch spec.Auth.Type {
				case "none":
					cfg.NoAuth = true
				case "bearer":
					cfg.AuthHeader, cfg.AuthPrefix = "Authorization", "Bearer "
					if spec.Auth.Prefix != "" {
						cfg.AuthPrefix = spec.Auth.Prefix
					}
				case "header":
					cfg.AuthHeader, cfg.AuthPrefix = spec.Auth.Header, spec.Auth.Prefix
				}
				cfg.Kind = spec.BaseKind
				return newMappedAdapter(cfg, mapping, defPath)
			}
			cfg.Kind = spec.BaseKind
			if cfg.APIPath == "" {
				cfg.APIPath = spec.APIPath
			}
			// 协议固定头为底，Provider 配置的自定义头覆盖。
			if len(spec.Headers) > 0 {
				merged := map[string]string{}
				for k, v := range spec.Headers {
					merged[k] = v
				}
				for k, v := range cfg.CustomHeaders {
					merged[k] = v
				}
				cfg.CustomHeaders = merged
			}
			switch spec.Auth.Type {
			case "none":
				cfg.NoAuth = true
			case "bearer":
				cfg.AuthHeader, cfg.AuthPrefix = "Authorization", "Bearer "
				if spec.Auth.Prefix != "" {
					cfg.AuthPrefix = spec.Auth.Prefix
				}
			case "header":
				cfg.AuthHeader, cfg.AuthPrefix = spec.Auth.Header, spec.Auth.Prefix
			}
			return NewHTTPAdapter(cfg)
		}, spec.Capabilities); err != nil {
			return kinds, err
		}
		kinds = append(kinds, m.Kind)
	}
	return kinds, nil
}

// ToolPluginManifest 工具插件清单（ToolDef 的 JSON 形态）。
type ToolPluginManifest struct {
	Name         string      `json:"name"`
	Category     string      `json:"category"`
	Description  string      `json:"description"`
	Version      string      `json:"version"`
	Path         string      `json:"path"`
	Argv         []string    `json:"argv"`
	Params       []ParamSpec `json:"params"`
	Platforms    []string    `json:"platforms,omitempty"`
	Arch         []string    `json:"arch,omitempty"`
	Risk         string      `json:"risk"` // LOW|MEDIUM|HIGH|CRITICAL
	TimeoutSec   int         `json:"timeout_sec,omitempty"`
	OutputFormat string      `json:"output_format,omitempty"`
}

// LoadToolPluginsFromDir 加载工具插件清单并注册进 ToolSystem。
func LoadToolPluginsFromDir(dir string, tools *ToolSystem) ([]string, error) {
	if strings.TrimSpace(dir) == "" || tools == nil {
		return nil, nil
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("next: 工具插件目录读取失败: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return names, err
		}
		var m ToolPluginManifest
		if err := json.Unmarshal(raw, &m); err != nil {
			return names, fmt.Errorf("next: 工具插件 %s 清单无效: %w", e.Name(), err)
		}
		if m.Name == "" || m.Path == "" || len(m.Argv) == 0 { // category 缺省归 custom（第七轮放宽）
			return names, fmt.Errorf("next: 工具插件 %s name/path/argv 必填", e.Name())
		}
		timeout := time.Duration(m.TimeoutSec) * time.Second
		if timeout <= 0 {
			timeout = 2 * time.Minute
		}
		format := m.OutputFormat
		if format == "" {
			format = "text"
		}
		def := ToolDef{
			Name: m.Name, Category: m.Category, Description: m.Description,
			Version: m.Version, Path: m.Path, Argv: m.Argv, Params: m.Params,
			Platforms: m.Platforms, Arch: m.Arch, ExecMode: "command",
			Timeout: timeout, Risk: parseRiskLevel(m.Risk), OutputFormat: format,
			Permissions:   "授权范围内（插件声明）",
			ErrorHandling: "失败返回结构化错误与原始输出",
		}
		// 第七轮放宽：插件目录为本地显式配置面，允许解释器类
		// 工具（风险下限 HIGH、执行须审批，与 admin 注册同口径）。
		if err := tools.RegisterExternalDefAdmin(def); err != nil {
			return names, fmt.Errorf("next: 工具插件 %s 注册失败: %w", e.Name(), err)
		}
		names = append(names, m.Name)
	}
	return names, nil
}
