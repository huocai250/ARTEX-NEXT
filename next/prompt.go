package next

import (
	"bytes"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"text/template"
	"time"
)

// PromptTemplate 是版本化提示词模板。
type PromptTemplate struct {
	Name    string
	Version int
	Body    string // text/template 语法
	Updated time.Time
}

// PromptManager 管理提示词版本，渲染时按名取最新版（或指定版）。
type PromptManager struct {
	mu   sync.RWMutex
	tpls map[string][]PromptTemplate // name -> versions asc
}

func NewPromptManager() *PromptManager { return &PromptManager{tpls: map[string][]PromptTemplate{}} }

func (p *PromptManager) Register(name, body string) (PromptTemplate, error) {
	if name == "" || body == "" {
		return PromptTemplate{}, errors.New("next: prompt name/body 必填")
	}
	if _, err := template.New(name).Parse(body); err != nil {
		return PromptTemplate{}, fmt.Errorf("next: prompt %s 模板语法错误: %w", name, err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v := PromptTemplate{Name: name, Version: len(p.tpls[name]) + 1, Body: body, Updated: time.Now()}
	p.tpls[name] = append(p.tpls[name], v)
	return v, nil
}

// Render 用最新版渲染。version>0 时用指定版。
func (p *PromptManager) Render(name string, version int, data any) (string, error) {
	p.mu.RLock()
	vs := p.tpls[name]
	p.mu.RUnlock()
	if len(vs) == 0 {
		return "", fmt.Errorf("next: prompt %q 未注册", name)
	}
	t := vs[len(vs)-1]
	if version > 0 {
		if version > len(vs) {
			return "", fmt.Errorf("next: prompt %q 无版本 %d", name, version)
		}
		t = vs[version-1]
	}
	tpl, err := template.New(name).Option("missingkey=error").Parse(t.Body)
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		return "", fmt.Errorf("next: prompt %q 渲染失败: %w", name, err)
	}
	return buf.String(), nil
}

func (p *PromptManager) Names() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]string, 0, len(p.tpls))
	for n := range p.tpls {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// EstimateTokens 粗估 token 数（中英混合按字符/2 向上取整），仅用于预算裁剪。
func EstimateTokens(s string) int {
	n := len([]rune(s))
	return (n + 1) / 2
}

// ContextManager 按 token 预算组装上下文：system 永保留，其余从最新往前装。
type ContextManager struct {
	BudgetTokens int
}

func (c ContextManager) Build(system string, history []Message) []Message {
	budget := c.BudgetTokens
	if budget <= 0 {
		budget = 32000
	}
	used := EstimateTokens(system)
	var tail []Message
	for i := len(history) - 1; i >= 0; i-- {
		t := EstimateTokens(history[i].Content)
		if used+t > budget && len(tail) > 0 {
			break
		}
		used += t
		tail = append(tail, history[i])
	}
	out := make([]Message, 0, len(tail)+1)
	if strings.TrimSpace(system) != "" {
		out = append(out, Message{Role: RoleSystem, Content: system})
	}
	for i := len(tail) - 1; i >= 0; i-- {
		out = append(out, tail[i])
	}
	return out
}
