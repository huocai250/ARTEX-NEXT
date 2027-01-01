package config

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

type runtimeFakeEnv struct {
	values map[string]string
}

func newRuntimeFakeEnv(initial map[string]string) *runtimeFakeEnv {
	f := &runtimeFakeEnv{values: make(map[string]string, len(initial))}
	for k, v := range initial {
		f.values[k] = v
	}
	return f
}

func (f *runtimeFakeEnv) lookup(name string) (string, bool) {
	v, ok := f.values[name]
	return v, ok
}

func (f *runtimeFakeEnv) setenv(name, value string) error {
	f.values[name] = value
	return nil
}

func (f *runtimeFakeEnv) unsetenv(name string) error {
	delete(f.values, name)
	return nil
}

func newRuntimeSettingsForTest(t *testing.T, dir string, env map[string]string) (*RuntimeSettings, *runtimeFakeEnv) {
	t.Helper()
	fake := newRuntimeFakeEnv(env)
	r := newRuntimeSettings(dir, fake.lookup, fake.setenv, fake.unsetenv)
	if err := r.Load(); err != nil {
		t.Fatalf("Load: %v", err)
	}
	return r, fake
}

func runtimeItem(t *testing.T, view RuntimeSettingsView, name string) RuntimeEnvItem {
	t.Helper()
	for _, item := range view.Items {
		if item.Name == name {
			return item
		}
	}
	t.Fatalf("runtime view missing %s", name)
	return RuntimeEnvItem{}
}

func ptrString(value string) *string { return &value }

func TestRuntimeSettingsPolicyCoversRegistryHonestly(t *testing.T) {
	validApply := map[string]bool{
		runtimeApplyHot: true, runtimeApplyRestart: true, runtimeApplyDeploy: true, runtimeApplyManaged: true,
	}
	hot, literal, patterns := 0, 0, 0
	for _, entry := range EnvRegistry() {
		if entry.Pattern {
			patterns++
			continue
		}
		literal++
		policy := runtimePolicyForEnv(entry)
		if !validApply[policy.Apply] {
			t.Errorf("%s has invalid apply class %q", entry.Name, policy.Apply)
		}
		if policy.Kind == "" {
			t.Errorf("%s has no input kind", entry.Name)
		}
		if entry.Secret && policy.Kind != "secret" {
			t.Errorf("secret %s exposed as kind %q", entry.Name, policy.Kind)
		}
		if policy.Apply == runtimeApplyHot {
			hot++
			if !runtimeEnvHot[entry.Name] {
				t.Errorf("unexpected hot variable %s", entry.Name)
			}
		}
		if policy.Apply == runtimeApplyDeploy || policy.Apply == runtimeApplyManaged {
			if strings.TrimSpace(policy.Reason) == "" {
				t.Errorf("read-only variable %s has no reason", entry.Name)
			}
		}
		if policy.Kind == "enum" && len(policy.Options) == 0 {
			t.Errorf("enum %s has no options", entry.Name)
		}
	}
	if hot != 11 {
		t.Fatalf("hot variable count=%d, want 11 verified readers; add a hook before classifying another hot", hot)
	}
	if literal < 100 || patterns == 0 {
		t.Fatalf("unexpected registry coverage: literals=%d patterns=%d", literal, patterns)
	}
	// The two startup hot readers must not regress to optimistic classification.
	if p := runtimePolicyForEnv(EnvVar{Name: "ARTEX_HTTP_USER_AGENT"}); p.Apply != runtimeApplyHot || p.Kind != "text" {
		t.Fatalf("User-Agent policy=%+v", p)
	}
	if p := runtimePolicyForEnv(EnvVar{Name: "ARTEX_REPEATER_ALLOW_LOCAL"}); p.Apply != runtimeApplyHot || p.Kind != "boolean" {
		t.Fatalf("repeater policy=%+v", p)
	}
	if p := runtimePolicyForEnv(EnvVar{Name: "ARTEX_NEXT_MAX_ADVICE"}); p.Apply != runtimeApplyRestart || p.Kind != "integer" {
		t.Fatalf("restart-class advice limit policy=%+v", p)
	}
	if p := runtimePolicyForEnv(EnvVar{Name: "ARTEX_PORT"}); p.Apply != runtimeApplyDeploy || p.Editable() {
		t.Fatalf("host-published port must stay deployment-owned: %+v", p)
	}
	for _, tc := range []struct {
		name, kind string
	}{
		{"ARTEX_LOG_HTTP", "boolean"}, {"ARTEX_NEXT_BUDGET_SAVER_TOKENS", "integer"},
		{"ARTEX_NEXT_BUDGET_BALANCED_OUTPUT", "integer"}, {"ARTEX_NEXT_BUDGET_SAVER_COST", "number"},
		{"ARTEX_NEXT_BUDGET_BALANCED_COST", "number"}, {"ARTEX_SKILL_MARKET_DIR", "text"},
		{"ARTEX_WORKER_STALE_SECONDS", "integer"},
	} {
		if p := runtimePolicyForEnv(EnvVar{Name: tc.name}); p.Apply != runtimeApplyHot || p.Kind != tc.kind {
			t.Errorf("%s hot policy=%+v, want kind %s", tc.name, p, tc.kind)
		}
	}
	for _, tc := range []struct {
		name, kind string
	}{
		{"ARTEX_MODEL_PRICES_JSON", "text"}, {"ARTEX_COST_CURRENCY", "text"},
		{"ARTEX_NEXT_BUDGET_MODE", "text"}, {"ARTEX_NEXT_BUDGET_CURRENCY", "text"},
		{"ARTEX_LOG_LEVEL", "text"}, {"ARTEX_LOG_FORMAT", "enum"}, {"ARTEX_LOG_OUTPUT", "enum"},
		{"ARTEX_SLOW_REQUEST_MS", "integer"}, {"DOCKER_HOST", "text"}, {"FOFA_API_URL", "url"},
	} {
		if p := runtimePolicyForEnv(EnvVar{Name: tc.name}); p.Apply != runtimeApplyRestart || !p.Editable() || p.Kind != tc.kind {
			t.Errorf("%s restart policy=%+v, want editable kind %s", tc.name, p, tc.kind)
		}
	}
	for _, name := range []string{"ARTEX_NEXT_MIANSHA_ENROLL_TOKEN", "FOFA_KEY"} {
		entry, ok := LookupEnvVar(name)
		if !ok {
			t.Fatalf("missing secret registry entry %s", name)
		}
		if p := runtimePolicyForEnv(entry); p.Kind != "secret" || p.Apply != runtimeApplyRestart {
			t.Errorf("%s must be writable secret but never hot: %+v", name, p)
		}
	}
	for _, name := range []string{"ARTEX_MIANSHA_STATE", "ARTEX_MIANSHA_SERVICE_STATE"} {
		if p := runtimePolicyForEnv(EnvVar{Name: name}); p.Apply != runtimeApplyDeploy || p.Editable() || p.Reason == "" {
			t.Errorf("agent-host %s must not look editable from control plane: %+v", name, p)
		}
	}
}

func (p runtimeEnvPolicy) Editable() bool {
	return p.Apply == runtimeApplyHot || p.Apply == runtimeApplyRestart
}

func TestRuntimeSettingsHotRestartResetAndReload(t *testing.T) {
	dir := t.TempDir()
	initial := map[string]string{
		"ARTEX_HTTP_USER_AGENT": "BaseAgent/1.0",
		"ARTEX_NEXT_MAX_ADVICE": "12",
		"POSTGRES_PASSWORD":     "baseline-db-secret",
		"ARTEX_NEXT_LLM_MODEL":  "org/model-default",
		"ARTEX_PORT":            "8787",
		"ARTEX_NEXT_TOOL_EXEC":  "on",
	}
	r, fake := newRuntimeSettingsForTest(t, dir, initial)
	before := r.View()
	if before.Revision != 0 || before.UpdatedAt != "" {
		t.Fatalf("first start revision=%d updated=%q", before.Revision, before.UpdatedAt)
	}
	if len(before.Items) == 0 {
		t.Fatal("empty environment catalog")
	}
	for _, item := range before.Items {
		if strings.Contains(item.Name, "<NAME>") {
			t.Fatalf("dynamic pattern leaked into literal catalog: %s", item.Name)
		}
		if item.Secret && (item.Value != "" || item.Default != "") {
			t.Fatalf("secret value leaked in initial view for %s", item.Name)
		}
	}
	if item := runtimeItem(t, before, "ARTEX_HTTP_USER_AGENT"); item.Value != "BaseAgent/1.0" || item.Source != "environment" || !item.Editable || item.Apply != "hot" {
		t.Fatalf("initial UA item=%+v", item)
	}
	if item := runtimeItem(t, before, "ARTEX_NEXT_MAX_ADVICE"); item.Value != "12" || item.Source != "environment" || item.Apply != "restart" || item.PendingRestart {
		t.Fatalf("initial advice item=%+v", item)
	}
	if item := runtimeItem(t, before, "POSTGRES_PASSWORD"); !item.HasValue || item.Value != "" || item.Editable || item.Apply != "deployment" {
		t.Fatalf("secret/readonly item=%+v", item)
	}

	after, err := r.Update(0, map[string]*string{
		"ARTEX_HTTP_USER_AGENT": ptrString("Mozilla/5.0 ArtexSettings/1.0"),
		"ARTEX_NEXT_MAX_ADVICE": ptrString("30"),
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if after.Revision != 1 || after.UpdatedAt == "" {
		t.Fatalf("after update revision=%d updated=%q", after.Revision, after.UpdatedAt)
	}
	if fake.values["ARTEX_HTTP_USER_AGENT"] != "Mozilla/5.0 ArtexSettings/1.0" {
		t.Fatal("hot User-Agent was not applied immediately")
	}
	if fake.values["ARTEX_NEXT_MAX_ADVICE"] != "12" {
		t.Fatalf("restart-class limit changed live environment to %q", fake.values["ARTEX_NEXT_MAX_ADVICE"])
	}
	ua := runtimeItem(t, after, "ARTEX_HTTP_USER_AGENT")
	if !ua.Overridden || ua.PendingRestart || ua.Value != "Mozilla/5.0 ArtexSettings/1.0" || ua.Source != "override" {
		t.Fatalf("hot updated item=%+v", ua)
	}
	advice := runtimeItem(t, after, "ARTEX_NEXT_MAX_ADVICE")
	if !advice.Overridden || !advice.PendingRestart || advice.Value != "30" {
		t.Fatalf("restart pending item=%+v", advice)
	}
	encoded, err := json.Marshal(after)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"baseline-db-secret"} {
		if strings.Contains(string(encoded), secret) {
			t.Fatalf("baseline secret leaked from view: %s", secret)
		}
	}

	disk, err := os.ReadFile(filepath.Join(dir, runtimeSettingsFileName))
	if err != nil {
		t.Fatalf("read persisted settings: %v", err)
	}
	var saved runtimeSettingsFile
	if err := json.Unmarshal(disk, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Version != 1 || saved.Revision != 1 || len(saved.Values) != 2 {
		t.Fatalf("saved file=%+v", saved)
	}
	if strings.Contains(string(disk), "baseline-db-secret") || strings.Contains(string(disk), "org/model-default") {
		t.Fatal("non-overridden baseline values were copied into the overlay file")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(dir, runtimeSettingsFileName))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("runtime-env.json mode=%o, want 0600", info.Mode().Perm())
		}
	}

	// A fresh process starts with the original deployment env, then Load applies
	// both saved overrides before any readers initialize.
	restarted, fake2 := newRuntimeSettingsForTest(t, dir, initial)
	if fake2.values["ARTEX_HTTP_USER_AGENT"] != "Mozilla/5.0 ArtexSettings/1.0" || fake2.values["ARTEX_NEXT_MAX_ADVICE"] != "30" {
		t.Fatalf("reload did not apply overlay: %+v", fake2.values)
	}
	reloadedView := restarted.View()
	if reloadedView.Revision != 1 || runtimeItem(t, reloadedView, "ARTEX_NEXT_MAX_ADVICE").PendingRestart || runtimeItem(t, reloadedView, "ARTEX_HTTP_USER_AGENT").PendingRestart {
		t.Fatalf("reloaded view still reports pending: %+v", reloadedView)
	}

	// Reset both. Hot UA returns to its original process env immediately. The
	// restart-class limit has changed desired state, but the live env stays at
	// its previously applied value until the next process start.
	resetView, err := restarted.Update(1, map[string]*string{
		"ARTEX_HTTP_USER_AGENT": nil,
		"ARTEX_NEXT_MAX_ADVICE": nil,
	})
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if resetView.Revision != 2 {
		t.Fatalf("reset revision=%d", resetView.Revision)
	}
	if fake2.values["ARTEX_HTTP_USER_AGENT"] != "BaseAgent/1.0" {
		t.Fatalf("hot reset env=%q", fake2.values["ARTEX_HTTP_USER_AGENT"])
	}
	if fake2.values["ARTEX_NEXT_MAX_ADVICE"] != "30" {
		t.Fatalf("restart reset changed live env to %q", fake2.values["ARTEX_NEXT_MAX_ADVICE"])
	}
	if item := runtimeItem(t, resetView, "ARTEX_HTTP_USER_AGENT"); item.Overridden || item.PendingRestart || item.Value != "BaseAgent/1.0" || item.Source != "environment" {
		t.Fatalf("hot reset item=%+v", item)
	}
	if item := runtimeItem(t, resetView, "ARTEX_NEXT_MAX_ADVICE"); item.Overridden || !item.PendingRestart || item.Value != "12" {
		t.Fatalf("restart reset item=%+v", item)
	}
	data, err := os.ReadFile(filepath.Join(dir, runtimeSettingsFileName))
	if err != nil {
		t.Fatal(err)
	}
	saved = runtimeSettingsFile{}
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Revision != 2 || len(saved.Values) != 0 {
		t.Fatalf("after reset file=%+v", saved)
	}

	// Once more from a clean process environment, no override is pending.
	finalRun, _ := newRuntimeSettingsForTest(t, dir, initial)
	finalView := finalRun.View()
	if finalView.Revision != 2 || runtimeItem(t, finalView, "ARTEX_NEXT_MAX_ADVICE").PendingRestart || runtimeItem(t, finalView, "ARTEX_HTTP_USER_AGENT").PendingRestart {
		t.Fatalf("final clean reload view=%+v", finalView)
	}
}

func TestRuntimeSettingsSecretWriteOnlyAndExplicitClear(t *testing.T) {
	dir := t.TempDir()
	initial := map[string]string{"DEEPSEEK_API_KEY": "sk-old-baseline-secret"}
	r, fake := newRuntimeSettingsForTest(t, dir, initial)
	before := r.View()
	if item := runtimeItem(t, before, "DEEPSEEK_API_KEY"); !item.HasValue || item.Value != "" || !item.Secret || item.Kind != "secret" || !item.Editable {
		t.Fatalf("initial secret metadata=%+v", item)
	}

	const newSecret = "sk-new-overlay-secret"
	view, err := r.Update(0, map[string]*string{"DEEPSEEK_API_KEY": ptrString(newSecret)})
	if err != nil {
		t.Fatal(err)
	}
	if fake.values["DEEPSEEK_API_KEY"] != "sk-old-baseline-secret" {
		t.Fatal("restart-class secret changed the running process before restart")
	}
	item := runtimeItem(t, view, "DEEPSEEK_API_KEY")
	if !item.HasValue || !item.Overridden || item.Value != "" || !item.PendingRestart {
		t.Fatalf("updated secret metadata=%+v", item)
	}
	response, _ := json.Marshal(view)
	for _, secret := range []string{newSecret, "sk-old-baseline-secret"} {
		if strings.Contains(string(response), secret) {
			t.Fatalf("secret %q leaked in API-shaped view", secret)
		}
	}
	restarted, fakeRestart := newRuntimeSettingsForTest(t, dir, initial)
	if fakeRestart.values["DEEPSEEK_API_KEY"] != newSecret {
		t.Fatal("saved secret overlay was not applied on the next start")
	}
	if item := runtimeItem(t, restarted.View(), "DEEPSEEK_API_KEY"); !item.HasValue || item.PendingRestart || item.Value != "" {
		t.Fatalf("restarted secret metadata=%+v", item)
	}

	// An explicit empty string is different from nil/reset: it suppresses the
	// baseline key and records that choice durably without disclosing it.
	cleared, err := restarted.Update(1, map[string]*string{"DEEPSEEK_API_KEY": ptrString("")})
	if err != nil {
		t.Fatal(err)
	}
	item = runtimeItem(t, cleared, "DEEPSEEK_API_KEY")
	if item.HasValue || !item.Overridden || item.Value != "" || !item.PendingRestart || cleared.Revision != 2 {
		t.Fatalf("cleared secret metadata=%+v revision=%d", item, cleared.Revision)
	}
	if value, ok := fakeRestart.lookup("DEEPSEEK_API_KEY"); !ok || value != newSecret {
		t.Fatalf("explicit clear changed running env before restart: (%q,%v)", value, ok)
	}
	disk, err := os.ReadFile(filepath.Join(dir, runtimeSettingsFileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(disk), "sk-old-baseline-secret") {
		t.Fatal("baseline secret persisted on clear")
	}
	var saved runtimeSettingsFile
	if err := json.Unmarshal(disk, &saved); err != nil {
		t.Fatal(err)
	}
	if value, ok := saved.Values["DEEPSEEK_API_KEY"]; !ok || value != "" {
		t.Fatalf("clear was not persisted as an explicit empty override: %+v", saved.Values)
	}

	clearedRun, fakeCleared := newRuntimeSettingsForTest(t, dir, initial)
	if value, ok := fakeCleared.lookup("DEEPSEEK_API_KEY"); !ok || value != "" {
		t.Fatalf("cleared env=(%q,%v), want present empty", value, ok)
	}
	if item := runtimeItem(t, clearedRun.View(), "DEEPSEEK_API_KEY"); item.HasValue || item.PendingRestart || !item.Overridden {
		t.Fatalf("cleared process metadata=%+v", item)
	}
	restored, err := clearedRun.Update(2, map[string]*string{"DEEPSEEK_API_KEY": nil})
	if err != nil {
		t.Fatal(err)
	}
	if item := runtimeItem(t, restored, "DEEPSEEK_API_KEY"); item.Overridden || !item.HasValue || !item.PendingRestart {
		t.Fatalf("reset scheduled baseline restore but item=%+v", item)
	}
	if strings.Contains(string(mustJSON(t, restored)), "sk-old-baseline-secret") {
		t.Fatal("secret leaked after reset")
	}
	restoredRun, fakeRestored := newRuntimeSettingsForTest(t, dir, initial)
	if fakeRestored.values["DEEPSEEK_API_KEY"] != "sk-old-baseline-secret" {
		t.Fatal("reset did not restore original baseline after restart")
	}
	if item := runtimeItem(t, restoredRun.View(), "DEEPSEEK_API_KEY"); item.Overridden || !item.HasValue || item.PendingRestart {
		t.Fatalf("restored process metadata=%+v", item)
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestRuntimeSettingsRejectsInvalidReadOnlyAndStaleUpdates(t *testing.T) {
	dir := t.TempDir()
	initial := map[string]string{"ARTEX_HTTP_USER_AGENT": "OriginalUA/1", "ARTEX_NEXT_MAX_ADVICE": "12"}
	r, fake := newRuntimeSettingsForTest(t, dir, initial)
	bad := map[string]*string{
		"ARTEX_HTTP_USER_AGENT":       ptrString("Bad\nAgent"),
		"ARTEX_NEXT_MAX_ADVICE":       ptrString("not-an-int"),
		"ARTEX_SANDBOX_MODE":          ptrString("podman"),
		"ARTEX_NEXT_EGRESS_ADDR":      ptrString("missing-port"),
		"ARTEX_PG_DSN":                ptrString("mysql://user:must-not-leak@db/name"),
		"ARTEX_NOT_A_REAL_SETTING":    ptrString("x"),
		"ARTEX_NEXT_TOOL_<NAME>_PATH": ptrString("/bin/echo"),
		"ARTEX_PORT":                  ptrString("9000"),
		"POSTGRES_PASSWORD":           ptrString("must-not-be-accepted"),
		"ARTEX_GATEWAY_TOKEN":         ptrString("shared-secret-must-not-leak"),
		"ARTEX_NEXT_TOOL_EXEC":        ptrString("off"),
		"ARTEX_NEXT_LLM_MODEL":        ptrString("changed/model"),
		"ARTEX_MASTER_KEY":            ptrString("bad-master-key"),
		"ARTEX_NEXT_PROMPTS_DIR":      ptrString(strings.Repeat("x", maxRuntimeValueBytes+1)),
	}
	_, err := r.Update(0, bad)
	var updateErr *RuntimeEnvUpdateError
	if !errors.As(err, &updateErr) || updateErr.Conflict {
		t.Fatalf("invalid update error=%v", err)
	}
	if len(updateErr.Fields) != len(bad) {
		t.Fatalf("field errors=%d want=%d: %+v", len(updateErr.Fields), len(bad), updateErr.Fields)
	}
	for name, message := range updateErr.Fields {
		if strings.TrimSpace(message) == "" {
			t.Errorf("no message for rejected %s", name)
		}
		for _, secret := range []string{"must-not-leak", "must-not-be-accepted", "must-not-leak", "shared-secret", "bad-master-key"} {
			if strings.Contains(message, secret) {
				t.Errorf("%s error echoed submitted secret", name)
			}
		}
	}
	if r.View().Revision != 0 || fake.values["ARTEX_HTTP_USER_AGENT"] != "OriginalUA/1" || fake.values["ARTEX_NEXT_MAX_ADVICE"] != "12" {
		t.Fatal("rejected batch mutated state")
	}
	if _, err := os.Stat(filepath.Join(dir, runtimeSettingsFileName)); !os.IsNotExist(err) {
		t.Fatalf("rejected batch created file: %v", err)
	}

	// Mixed valid and invalid batch is atomic at validation level too.
	_, err = r.Update(0, map[string]*string{
		"ARTEX_HTTP_USER_AGENT": ptrString("WouldBeValid/1"),
		"ARTEX_NEXT_MAX_ADVICE": ptrString("-1"),
	})
	if err == nil || fake.values["ARTEX_HTTP_USER_AGENT"] != "OriginalUA/1" {
		t.Fatal("partially valid batch leaked a change")
	}

	// User Agent must be printable ASCII for the hot reader to accept it.
	_, err = r.Update(0, map[string]*string{"ARTEX_HTTP_USER_AGENT": ptrString("浏览器/1.0")})
	if !errors.As(err, &updateErr) || updateErr.Fields["ARTEX_HTTP_USER_AGENT"] == "" {
		t.Fatalf("non-ASCII UA accepted: %v", err)
	}

	// A true no-op equal to current baseline does not bump revision or create
	// a file; explicit reset of a non-existent override is also a no-op.
	noop, err := r.Update(0, map[string]*string{"ARTEX_NEXT_MAX_ADVICE": ptrString("12")})
	if err != nil || noop.Revision != 0 {
		t.Fatalf("no-op update: rev=%d err=%v", noop.Revision, err)
	}
	if _, err := os.Stat(filepath.Join(dir, runtimeSettingsFileName)); !os.IsNotExist(err) {
		t.Fatal("no-op created an overlay file")
	}

	view, err := r.Update(0, map[string]*string{"ARTEX_HTTP_USER_AGENT": ptrString("UpdatedUA/2")})
	if err != nil || view.Revision != 1 || fake.values["ARTEX_HTTP_USER_AGENT"] != "UpdatedUA/2" {
		t.Fatalf("valid update: rev=%d err=%v", view.Revision, err)
	}
	_, err = r.Update(0, map[string]*string{"ARTEX_HTTP_USER_AGENT": ptrString("StaleWriter/3")})
	if !errors.As(err, &updateErr) || !updateErr.Conflict || updateErr.Expected != 0 || updateErr.Actual != 1 {
		t.Fatalf("stale update error=%v", err)
	}
	if fake.values["ARTEX_HTTP_USER_AGENT"] != "UpdatedUA/2" || r.View().Revision != 1 {
		t.Fatal("stale update changed state")
	}
}

func TestRuntimeSettingsLoadRejectsTamperedOverlay(t *testing.T) {
	cases := []struct {
		name string
		file string
		want string
	}{
		{"malformed", `{not-json`, "解析"},
		{"version", `{"version":2,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{}}`, "版本"},
		{"zero-revision", `{"version":1,"revision":0,"updated_at":"2027-01-01T00:00:00Z","values":{}}`, "版本"},
		{"unknown-field", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{},"extra":true}`, "解析"},
		{"unknown-name", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{"EVIL_SETTING":"x"}}`, "未注册"},
		{"pattern-name", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{"ARTEX_NEXT_TOOL_<NAME>_PATH":"/bin/sh"}}`, "未注册"},
		{"deployment-owned", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{"ARTEX_PORT":"9999"}}`, "只读"},
		{"managed-control", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{"ARTEX_NEXT_TOOL_EXEC":"off"}}`, "只读"},
		{"shared-secret", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{"ARTEX_MASTER_KEY":"attack-value"}}`, "只读"},
		{"invalid-typed", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{"ARTEX_NEXT_MAX_ADVICE":"-4"}}`, "正整数"},
		{"control-character", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{"ARTEX_HTTP_USER_AGENT":"a\nb"}}`, "控制字符"},
		{"invalid-secret-dsn", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{"ARTEX_PG_DSN":"mysql://u:supersecret@db/x"}}`, "postgres"},
		{"too-large", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{"ARTEX_HTTP_USER_AGENT":"` + strings.Repeat("a", maxRuntimeValueBytes+1) + `"}}`, "过长"},
		{"trailing-json", `{"version":1,"revision":1,"updated_at":"2027-01-01T00:00:00Z","values":{}} {}`, "多余"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, runtimeSettingsFileName), []byte(tc.file), 0o600); err != nil {
				t.Fatal(err)
			}
			fake := newRuntimeFakeEnv(map[string]string{"ARTEX_HTTP_USER_AGENT": "DeploymentUA/1"})
			r := newRuntimeSettings(dir, fake.lookup, fake.setenv, fake.unsetenv)
			err := r.Load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error=%v, want substring %q", err, tc.want)
			}
			if fake.values["ARTEX_HTTP_USER_AGENT"] != "DeploymentUA/1" || len(fake.values) != 1 {
				t.Fatalf("rejected file changed process env: %+v", fake.values)
			}
			for _, secret := range []string{"supersecret", "attack-value"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("error echoed secret %q: %v", secret, err)
				}
			}
			if r.View().Revision != 0 {
				t.Fatal("rejected file changed revision")
			}
		})
	}

	// Oversized file is rejected before parsing and does not echo content.
	dir := t.TempDir()
	big := strings.Repeat("secret-material ", (maxRuntimeSettingsFile/16)+1)
	if err := os.WriteFile(filepath.Join(dir, runtimeSettingsFileName), []byte(big), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := newRuntimeFakeEnv(nil)
	r := newRuntimeSettings(dir, fake.lookup, fake.setenv, fake.unsetenv)
	if err := r.Load(); err == nil || strings.Contains(err.Error(), "secret-material") {
		t.Fatalf("oversized file error=%v", err)
	}
}

func TestRuntimeSettingsPersistFailureRestoresHotEnv(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "not-a-directory")
	if err := os.WriteFile(blocker, []byte("occupied"), 0o600); err != nil {
		t.Fatal(err)
	}
	fake := newRuntimeFakeEnv(map[string]string{"ARTEX_HTTP_USER_AGENT": "StableUA/1", "ARTEX_REPEATER_ALLOW_LOCAL": "false"})
	r := newRuntimeSettings(blocker, fake.lookup, fake.setenv, fake.unsetenv)
	_, err := r.Update(0, map[string]*string{
		"ARTEX_HTTP_USER_AGENT":      ptrString("WouldBeUnpersisted/2"),
		"ARTEX_REPEATER_ALLOW_LOCAL": ptrString("true"),
	})
	if err == nil {
		t.Fatal("update unexpectedly persisted below a regular file")
	}
	if fake.values["ARTEX_HTTP_USER_AGENT"] != "StableUA/1" || fake.values["ARTEX_REPEATER_ALLOW_LOCAL"] != "false" {
		t.Fatalf("hot env not rolled back after persist failure: %+v", fake.values)
	}
	if view := r.View(); view.Revision != 0 {
		t.Fatalf("revision advanced after failed persist: %d", view.Revision)
	}
}
