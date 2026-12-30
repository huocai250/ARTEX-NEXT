// Package automation holds the pure, DB-free logic behind optimisation
// items 17 (task-template one-click rerun), 18 (finding retest closure) and
// 20 (asset change monitoring). Item 19 (WeCom/DingTalk/Telegram) lives in
// the notify package. Keeping this logic free of db/server imports makes it
// unit-testable without PostgreSQL; server only wires it to stored data.
package automation

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// --- 17: task template one-click rerun -----------------------------------

// TemplateFields is the rerunnable part of a stored task template.
type TemplateFields struct {
	Name        string
	Description string
	Goal        string
	Remark      string
	WorkerCount int
}

// RunOverrides lets a single rerun deviate from the template without editing
// it. Pointer fields distinguish "not supplied" from an explicit empty/zero.
type RunOverrides struct {
	Name        *string
	Description *string
	Goal        *string
	Remark      *string
	WorkerCount *int
}

// RunPlan is the fully rendered task payload for one rerun.
type RunPlan struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Goal        string   `json:"goal"`
	Remark      string   `json:"remark"`
	WorkerCount int      `json:"worker_count"`
	Variables   []string `json:"variables"` // placeholders actually substituted, sorted
}

var placeholderRe = regexp.MustCompile(`\{\{\s*([A-Za-z0-9_.-]+)\s*\}\}`)

// Placeholders returns the distinct {{variable}} names in text, sorted.
func Placeholders(text string) []string {
	seen := map[string]bool{}
	for _, m := range placeholderRe.FindAllStringSubmatch(text, -1) {
		seen[m[1]] = true
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// MissingVariablesError lists placeholders with no supplied value. A rerun
// must fail loudly instead of launching a task whose goal still contains a
// literal "{{target}}".
type MissingVariablesError struct{ Missing []string }

func (e *MissingVariablesError) Error() string {
	return "缺少模板变量: " + strings.Join(e.Missing, ", ")
}

// Render substitutes {{name}} placeholders. Unknown placeholders are an
// error (see MissingVariablesError); supplied-but-unused variables are fine.
func Render(text string, vars map[string]string) (string, error) {
	var missing []string
	out := placeholderRe.ReplaceAllStringFunc(text, func(ph string) string {
		name := placeholderRe.FindStringSubmatch(ph)[1]
		if v, ok := vars[name]; ok {
			return v
		}
		missing = append(missing, name)
		return ph
	})
	if len(missing) > 0 {
		sort.Strings(missing)
		// Dedupe after sorting.
		uniq := missing[:1]
		for _, m := range missing[1:] {
			if m != uniq[len(uniq)-1] {
				uniq = append(uniq, m)
			}
		}
		return "", &MissingVariablesError{Missing: uniq}
	}
	return out, nil
}

// BuildRunPlan renders a template (plus optional overrides) into a task
// payload. Overrides are rendered too, so a caller may override only the
// goal with "复测 {{target}}" and still get substitution. The task name
// defaults to the template name so reruns are recognisable in the task list.
func BuildRunPlan(t TemplateFields, ov RunOverrides, vars map[string]string) (RunPlan, error) {
	pick := func(override *string, base string) string {
		if override != nil {
			return *override
		}
		return base
	}
	raw := RunPlan{
		Name:        pick(ov.Name, t.Name),
		Description: pick(ov.Description, t.Description),
		Goal:        pick(ov.Goal, t.Goal),
		Remark:      pick(ov.Remark, t.Remark),
		WorkerCount: t.WorkerCount,
	}
	if ov.WorkerCount != nil {
		raw.WorkerCount = *ov.WorkerCount
	}
	if raw.WorkerCount < 0 {
		return RunPlan{}, fmt.Errorf("worker_count 不能为负数")
	}
	used := map[string]bool{}
	render := func(s string) (string, error) {
		for _, p := range Placeholders(s) {
			used[p] = true
		}
		return Render(s, vars)
	}
	var err error
	if raw.Name, err = render(raw.Name); err != nil {
		return RunPlan{}, err
	}
	if raw.Description, err = render(raw.Description); err != nil {
		return RunPlan{}, err
	}
	if raw.Goal, err = render(raw.Goal); err != nil {
		return RunPlan{}, err
	}
	if raw.Remark, err = render(raw.Remark); err != nil {
		return RunPlan{}, err
	}
	raw.Name = strings.TrimSpace(raw.Name)
	raw.Description = strings.TrimSpace(raw.Description)
	raw.Goal = strings.TrimSpace(raw.Goal)
	raw.Remark = strings.TrimSpace(raw.Remark)
	if raw.Description == "" {
		return RunPlan{}, fmt.Errorf("description 不能为空")
	}
	if raw.Goal == "" {
		return RunPlan{}, fmt.Errorf("goal 不能为空")
	}
	raw.Variables = make([]string, 0, len(used))
	for k := range used {
		raw.Variables = append(raw.Variables, k)
	}
	sort.Strings(raw.Variables)
	return raw, nil
}
