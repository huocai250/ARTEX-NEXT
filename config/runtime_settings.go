package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Runtime settings center: a small, validated overlay for ordinary process
// environment variables. It is intentionally not a replacement for the
// database-backed application settings. Only values an operator explicitly
// overrides are stored; infrastructure-owned and already-persisted stronger
// controls are shown read-only by runtime_env_policy.go.
const (
	runtimeSettingsVersion  = 1
	runtimeSettingsFileName = "runtime-env.json"
	maxRuntimeValueBytes    = 32 * 1024
	maxRuntimeSettingsFile  = 1 << 20
)

type runtimeSettingsFile struct {
	Version   int               `json:"version"`
	Revision  uint64            `json:"revision"`
	UpdatedAt time.Time         `json:"updated_at"`
	Values    map[string]string `json:"values"`
}

// RuntimeEnvItem is the redacted, operator-facing view of one registry entry.
// A secret never carries Value/Default; HasValue reports whether a non-empty
// effective value exists without disclosing it.
type RuntimeEnvItem struct {
	Name           string   `json:"name"`
	Category       string   `json:"category"`
	Description    string   `json:"description"`
	Kind           string   `json:"kind"`
	Apply          string   `json:"apply"`
	Options        []string `json:"options,omitempty"`
	Warning        string   `json:"warning,omitempty"`
	ReadOnlyReason string   `json:"read_only_reason,omitempty"`
	Value          string   `json:"value"`
	Default        string   `json:"default"`
	Source         string   `json:"source"`
	HasValue       bool     `json:"has_value"`
	Overridden     bool     `json:"overridden"`
	PendingRestart bool     `json:"pending_restart"`
	Editable       bool     `json:"editable"`
	Secret         bool     `json:"secret"`
}

// RuntimeSettingsView is returned by GET and by mutations. Values and
// revision are the saved desired state. Restart-class pending_restart flags
// show which saved values are not yet active in the running process.
type RuntimeSettingsView struct {
	Revision  uint64           `json:"revision"`
	UpdatedAt string           `json:"updated_at,omitempty"`
	Items     []RuntimeEnvItem `json:"items"`
}

// RuntimeEnvUpdateError is safe to serialize: Fields contains variable names
// and validation guidance, never submitted values.
type RuntimeEnvUpdateError struct {
	Fields   map[string]string
	Conflict bool
	Expected uint64
	Actual   uint64
}

func (e *RuntimeEnvUpdateError) Error() string {
	if e.Conflict {
		return "环境设置已被其他修改更新，请刷新后重试"
	}
	names := make([]string, 0, len(e.Fields))
	for name := range e.Fields {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) == 1 {
		return names[0] + ": " + e.Fields[names[0]]
	}
	return fmt.Sprintf("%d 项环境设置校验失败", len(names))
}

// RuntimeSettings serializes all reads/writes of the overlay and keeps a
// snapshot of the pre-overlay environment for reset and pending detection.
type RuntimeSettings struct {
	mu        sync.Mutex
	dir       string
	lookup    func(string) (string, bool)
	setenv    func(string, string) error
	unsetenv  func(string) error
	baseline  map[string]string
	overlay   map[string]string
	revision  uint64
	updatedAt time.Time
}

func NewRuntimeSettings(dataDir string) *RuntimeSettings {
	return newRuntimeSettings(dataDir, os.LookupEnv, os.Setenv, os.Unsetenv)
}

func newRuntimeSettings(
	dataDir string,
	lookup func(string) (string, bool),
	setenv func(string, string) error,
	unsetenv func(string) error,
) *RuntimeSettings {
	if strings.TrimSpace(dataDir) == "" {
		dataDir = "."
	}
	r := &RuntimeSettings{
		dir:      dataDir,
		lookup:   lookup,
		setenv:   setenv,
		unsetenv: unsetenv,
		baseline: make(map[string]string),
		overlay:  make(map[string]string),
	}
	for _, e := range envRegistry {
		if e.Pattern {
			continue
		}
		if value, ok := lookup(e.Name); ok {
			r.baseline[e.Name] = value
		}
	}
	return r
}

func (r *RuntimeSettings) path() string { return filepath.Join(r.dir, runtimeSettingsFileName) }

// Load reads the durable overlay, rejects anything unsafe or invalid, and
// applies allowed values to the process environment. A missing file is a
// clean first start. Errors never include submitted secret values.
func (r *RuntimeSettings) Load() error {
	r.mu.Lock()
	defer r.mu.Unlock()

	path := r.path()
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			r.overlay = make(map[string]string)
			r.revision = 0
			r.updatedAt = time.Time{}
			return nil
		}
		return fmt.Errorf("读取环境设置文件: %w", err)
	}
	if len(data) > maxRuntimeSettingsFile {
		return fmt.Errorf("环境设置文件超过 %d KiB 限制", maxRuntimeSettingsFile/1024)
	}
	var file runtimeSettingsFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&file); err != nil {
		return fmt.Errorf("解析环境设置文件: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return fmt.Errorf("环境设置文件包含多余内容")
	}
	if file.Version != runtimeSettingsVersion || file.Revision == 0 || file.UpdatedAt.IsZero() {
		return fmt.Errorf("环境设置文件版本或修订信息无效")
	}
	if file.Values == nil {
		return fmt.Errorf("环境设置文件缺少 values")
	}
	names := make([]string, 0, len(file.Values))
	for name := range file.Values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		value := file.Values[name]
		e, ok := LookupEnvVar(name)
		if !ok {
			return fmt.Errorf("环境设置文件包含未注册变量 %q", name)
		}
		if policy := runtimePolicyForEnv(e); policy.Apply != runtimeApplyHot && policy.Apply != runtimeApplyRestart {
			return fmt.Errorf("环境设置文件试图覆盖只读变量 %s", name)
		}
		if problem := validateRuntimeEnvValue(e, name, value); problem != "" {
			return fmt.Errorf("%s: %s", name, problem)
		}
	}

	type previousValue struct {
		name  string
		value string
		had   bool
	}
	applied := make([]previousValue, 0, len(names))
	for _, name := range names {
		old, had := r.lookup(name)
		if err := r.setenv(name, file.Values[name]); err != nil {
			for i := len(applied) - 1; i >= 0; i-- {
				p := applied[i]
				if p.had {
					_ = r.setenv(p.name, p.value)
				} else {
					_ = r.unsetenv(p.name)
				}
			}
			return fmt.Errorf("应用环境设置 %s 失败: %w", name, err)
		}
		applied = append(applied, previousValue{name: name, value: old, had: had})
	}
	r.overlay = cloneStringMap(file.Values)
	r.revision = file.Revision
	r.updatedAt = file.UpdatedAt
	return nil
}

// Update atomically saves validated overrides/resets and immediately applies
// hot values to this process. A nil *string resets that name to its original
// environment baseline; an empty non-nil string is an explicit empty override.
func (r *RuntimeSettings) Update(expected uint64, changes map[string]*string) (RuntimeSettingsView, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if expected != r.revision {
		return RuntimeSettingsView{}, &RuntimeEnvUpdateError{Conflict: true, Expected: expected, Actual: r.revision}
	}
	fields := make(map[string]string)
	normalized := make(map[string]string)
	var resetNames []string
	for name, rawPtr := range changes {
		e, ok := LookupEnvVar(name)
		if !ok {
			fields[name] = "未在环境变量目录中注册，或不是可单独设置的动态工具路径。"
			continue
		}
		policy := runtimePolicyForEnv(e)
		if policy.Apply != runtimeApplyHot && policy.Apply != runtimeApplyRestart {
			reason := policy.Reason
			if reason == "" {
				reason = "该变量由部署或已有配置管理，不能在此修改。"
			}
			fields[name] = reason
			continue
		}
		if rawPtr == nil {
			resetNames = append(resetNames, name)
			continue
		}
		value := strings.TrimSpace(*rawPtr)
		if problem := validateRuntimeEnvValue(e, name, value); problem != "" {
			fields[name] = problem
			continue
		}
		normalized[name] = value
	}
	if len(fields) > 0 {
		return RuntimeSettingsView{}, &RuntimeEnvUpdateError{Fields: fields}
	}

	next := cloneStringMap(r.overlay)
	dirty := make(map[string]bool)
	for name, value := range normalized {
		if old, ok := next[name]; ok {
			if old != value {
				next[name] = value
				dirty[name] = true
			}
			continue
		}
		// Setting the same value as the effective baseline is already a no-op;
		// Reset (nil) is the explicit way to remove an existing override.
		if value == r.baseline[name] {
			continue
		}
		next[name] = value
		dirty[name] = true
	}
	for _, name := range resetNames {
		if _, ok := next[name]; ok {
			delete(next, name)
			dirty[name] = true
		}
	}
	if len(dirty) == 0 {
		return r.viewLocked(), nil
	}

	type previousValue struct {
		value string
		had   bool
	}
	hotPrevious := make(map[string]previousValue)
	hotNames := make([]string, 0, len(dirty))
	for name := range dirty {
		e, _ := LookupEnvVar(name)
		if runtimePolicyForEnv(e).Apply != runtimeApplyHot {
			continue
		}
		old, had := r.lookup(name)
		hotPrevious[name] = previousValue{value: old, had: had}
		hotNames = append(hotNames, name)
	}
	sort.Strings(hotNames)
	restoreHot := func() {
		for i := len(hotNames) - 1; i >= 0; i-- {
			name := hotNames[i]
			old := hotPrevious[name]
			if old.had {
				_ = r.setenv(name, old.value)
			} else {
				_ = r.unsetenv(name)
			}
		}
	}
	for _, name := range hotNames {
		if value, ok := next[name]; ok {
			if err := r.setenv(name, value); err != nil {
				restoreHot()
				return RuntimeSettingsView{}, &RuntimeEnvUpdateError{Fields: map[string]string{name: "写入运行进程环境失败，未保存本次修改。"}}
			}
			continue
		}
		baseline := r.baseline[name]
		if baseline != "" {
			if err := r.setenv(name, baseline); err != nil {
				restoreHot()
				return RuntimeSettingsView{}, &RuntimeEnvUpdateError{Fields: map[string]string{name: "恢复运行进程环境失败，未保存本次修改。"}}
			}
		} else if err := r.unsetenv(name); err != nil {
			restoreHot()
			return RuntimeSettingsView{}, &RuntimeEnvUpdateError{Fields: map[string]string{name: "恢复运行进程环境失败，未保存本次修改。"}}
		}
	}

	updatedAt := time.Now().UTC()
	file := runtimeSettingsFile{
		Version:   runtimeSettingsVersion,
		Revision:  r.revision + 1,
		UpdatedAt: updatedAt,
		Values:    cloneStringMap(next),
	}
	if err := r.persist(file); err != nil {
		restoreHot()
		// Keep infrastructure details in the server log, not in the API body.
		return RuntimeSettingsView{}, fmt.Errorf("保存环境设置失败: %w", err)
	}
	r.overlay = next
	r.revision = file.Revision
	r.updatedAt = updatedAt
	return r.viewLocked(), nil
}

// View returns the redacted, saved view of every literal registry entry.
func (r *RuntimeSettings) View() RuntimeSettingsView {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.viewLocked()
}

func (r *RuntimeSettings) viewLocked() RuntimeSettingsView {
	view := RuntimeSettingsView{Revision: r.revision, Items: make([]RuntimeEnvItem, 0, len(envRegistry))}
	if !r.updatedAt.IsZero() {
		view.UpdatedAt = r.updatedAt.UTC().Format(time.RFC3339)
	}
	for _, e := range envRegistry {
		if e.Pattern {
			continue
		}
		policy := runtimePolicyForEnv(e)
		item := RuntimeEnvItem{
			Name:           e.Name,
			Category:       e.Category,
			Description:    e.Description,
			Kind:           policy.Kind,
			Apply:          policy.Apply,
			Options:        append([]string(nil), policy.Options...),
			Warning:        policy.Warning,
			ReadOnlyReason: policy.Reason,
			Editable:       policy.Apply == runtimeApplyHot || policy.Apply == runtimeApplyRestart,
			Secret:         e.Secret,
		}
		if override, ok := r.overlay[e.Name]; ok {
			item.Overridden = true
			item.Source = "override"
			if e.Secret {
				item.HasValue = override != ""
			} else {
				item.Value = override
				item.HasValue = override != ""
			}
		} else {
			baseline := r.baseline[e.Name]
			if e.Secret {
				item.HasValue = strings.TrimSpace(baseline) != ""
			} else {
				item.Value = baseline
				item.HasValue = strings.TrimSpace(baseline) != ""
			}
			if item.HasValue {
				item.Source = "environment"
			} else {
				item.Source = "default"
			}
		}
		if e.Secret {
			item.Value = ""
			item.Default = ""
		} else {
			item.Default = e.Default
			if strings.TrimSpace(item.Value) == "" {
				item.Value = e.Default
			}
		}
		if policy.Apply == runtimeApplyRestart {
			desired := r.baseline[e.Name]
			if override, ok := r.overlay[e.Name]; ok {
				desired = override
			}
			current, _ := r.lookup(e.Name)
			// A rollout applies restart-class overrides before readers start.
			// Pending therefore means the saved desired value differs from the
			// environment this process is actually running with, including
			// after a reset back to the original baseline.
			item.PendingRestart = current != desired
		}
		view.Items = append(view.Items, item)
	}
	return view
}

func validateRuntimeEnvValue(e EnvVar, name, value string) string {
	if len(value) > maxRuntimeValueBytes {
		return fmt.Sprintf("值过长（最多 %d 字节）。", maxRuntimeValueBytes)
	}
	for _, ch := range value {
		if unicode.IsControl(ch) {
			return "不能包含换行、制表符或其他控制字符。"
		}
	}
	if name == "ARTEX_HTTP_USER_AGENT" {
		for _, ch := range value {
			if ch < 0x20 || ch > 0x7e {
				return "User-Agent 只能包含可打印 ASCII 字符，否则运行时不会采用该值。"
			}
		}
	}
	if problem := ValidateEnvValue(e.Name, value); problem != "" {
		return problem
	}
	return ""
}

func (r *RuntimeSettings) persist(file runtimeSettingsFile) error {
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(r.dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(r.dir, ".runtime-env-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, r.path()); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func cloneStringMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

var activeRuntimeSettings struct {
	sync.RWMutex
	value *RuntimeSettings
}

// ActivateRuntimeSettings loads the durable overlay before the database and
// subsystem readers are initialized. The caller must invoke it after reading
// .env and before constructing services that snapshot their configuration.
func ActivateRuntimeSettings(dataDir string) (*RuntimeSettings, error) {
	settings := NewRuntimeSettings(dataDir)
	if err := settings.Load(); err != nil {
		return nil, err
	}
	activeRuntimeSettings.Lock()
	activeRuntimeSettings.value = settings
	activeRuntimeSettings.Unlock()
	return settings, nil
}

// ActiveRuntimeSettings returns the process-wide manager installed by
// ActivateRuntimeSettings, or nil in tests/embedders that do not start main.
func ActiveRuntimeSettings() *RuntimeSettings {
	activeRuntimeSettings.RLock()
	defer activeRuntimeSettings.RUnlock()
	return activeRuntimeSettings.value
}
