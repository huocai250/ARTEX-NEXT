package automation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// --- 20: asset change monitoring -----------------------------------------
//
// A Monitor keeps the last observed snapshot per scope (e.g. a task id or
// "global") and diffs each new observation against it, reporting added /
// removed / field-changed assets. The first observation of a scope only
// establishes the baseline (no alert flood for pre-existing assets) unless
// the caller asks otherwise. State is in-memory: after a restart the next
// observation re-baselines, which is the safe failure mode (miss one diff
// window rather than re-alerting the whole inventory).

// AssetSnapshot is one asset's monitored fields. Key is its stable identity
// (domain, IP, URL, "type:id", ...); Fields holds comparable attributes
// (status_code, title, technologies, open_ports, ...).
type AssetSnapshot struct {
	Key    string         `json:"key"`
	Fields map[string]any `json:"fields,omitempty"`
}

// FieldChange is one attribute difference on a changed asset.
type FieldChange struct {
	Field string `json:"field"`
	Old   any    `json:"old,omitempty"`
	New   any    `json:"new,omitempty"`
}

// AssetChange is one added/removed/changed asset.
type AssetChange struct {
	Kind   string        `json:"kind"` // added | removed | changed
	Key    string        `json:"key"`
	Fields []FieldChange `json:"fields,omitempty"` // changed only
}

// ChangeSet is the result of one observation.
type ChangeSet struct {
	Scope     string        `json:"scope"`
	Baseline  bool          `json:"baseline"` // true when this observation only set the baseline
	At        time.Time     `json:"at"`
	Added     []AssetChange `json:"added"`
	Removed   []AssetChange `json:"removed"`
	Changed   []AssetChange `json:"changed"`
	Unchanged int           `json:"unchanged"`
}

// Total returns the number of changes in the set.
func (c ChangeSet) Total() int { return len(c.Added) + len(c.Removed) + len(c.Changed) }

// Summary renders a one-line human summary, suitable for a notification body.
func (c ChangeSet) Summary() string {
	if c.Baseline {
		return fmt.Sprintf("资产监控基线已建立（scope=%s）", c.Scope)
	}
	parts := []string{}
	if len(c.Added) > 0 {
		parts = append(parts, fmt.Sprintf("新增 %d", len(c.Added)))
	}
	if len(c.Removed) > 0 {
		parts = append(parts, fmt.Sprintf("消失 %d", len(c.Removed)))
	}
	if len(c.Changed) > 0 {
		parts = append(parts, fmt.Sprintf("变更 %d", len(c.Changed)))
	}
	if len(parts) == 0 {
		return "资产无变化"
	}
	keys := make([]string, 0, c.Total())
	for _, ch := range append(append(append([]AssetChange{}, c.Added...), c.Removed...), c.Changed...) {
		keys = append(keys, ch.Kind+" "+ch.Key)
	}
	return "资产变更：" + strings.Join(parts, "，") + "（" + strings.Join(keys, "; ") + "）"
}

// Fingerprint is a stable hash of a snapshot set, independent of input
// order and map iteration order. Equal fingerprints imply no diff.
func Fingerprint(assets []AssetSnapshot) string {
	sorted := append([]AssetSnapshot(nil), assets...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Key < sorted[j].Key })
	raw, _ := json.Marshal(sorted) // map keys are marshalled sorted by encoding/json
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// DiffSnapshots compares two snapshot sets. ignoreFields names volatile
// attributes (e.g. last_seen) excluded from comparison. Duplicate keys in a
// set: the last occurrence wins. Output is sorted by key.
func DiffSnapshots(oldSet, newSet []AssetSnapshot, ignoreFields ...string) (added, removed, changed []AssetChange, unchanged int) {
	ignore := map[string]bool{}
	for _, f := range ignoreFields {
		ignore[f] = true
	}
	index := func(set []AssetSnapshot) map[string]map[string]any {
		m := make(map[string]map[string]any, len(set))
		for _, a := range set {
			fields := make(map[string]any, len(a.Fields))
			for k, v := range a.Fields {
				if !ignore[k] {
					fields[k] = v
				}
			}
			m[a.Key] = fields
		}
		return m
	}
	oldIdx, newIdx := index(oldSet), index(newSet)
	added, removed, changed = []AssetChange{}, []AssetChange{}, []AssetChange{}
	for key, nf := range newIdx {
		of, ok := oldIdx[key]
		if !ok {
			added = append(added, AssetChange{Kind: "added", Key: key})
			continue
		}
		if fc := diffFields(of, nf); len(fc) > 0 {
			changed = append(changed, AssetChange{Kind: "changed", Key: key, Fields: fc})
		} else {
			unchanged++
		}
	}
	for key := range oldIdx {
		if _, ok := newIdx[key]; !ok {
			removed = append(removed, AssetChange{Kind: "removed", Key: key})
		}
	}
	for _, list := range [][]AssetChange{added, removed, changed} {
		sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })
	}
	return added, removed, changed, unchanged
}

func diffFields(oldF, newF map[string]any) []FieldChange {
	keys := map[string]bool{}
	for k := range oldF {
		keys[k] = true
	}
	for k := range newF {
		keys[k] = true
	}
	var out []FieldChange
	for k := range keys {
		ov, ook := oldF[k]
		nv, nok := newF[k]
		if ook && nok && canonical(ov) == canonical(nv) {
			continue
		}
		out = append(out, FieldChange{Field: k, Old: ov, New: nv})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Field < out[j].Field })
	return out
}

// canonical renders a JSON-ish value deterministically for comparison, so
// e.g. []any{"a","b"} from JSON equals the same slice built in Go, and
// numeric 200 (int) equals 200.0 (float64 from JSON).
func canonical(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("%v", v)
	}
	// Round-trip through any to normalise numbers to float64.
	var norm any
	if err := json.Unmarshal(raw, &norm); err != nil {
		return string(raw)
	}
	raw, _ = json.Marshal(norm)
	return string(raw)
}

// Monitor is a concurrency-safe, in-memory asset change monitor.
type Monitor struct {
	mu           sync.Mutex
	ignoreFields []string
	baselines    map[string][]AssetSnapshot
	history      map[string][]ChangeSet
	historyLimit int
	now          func() time.Time
}

// NewMonitor creates a Monitor. ignoreFields are excluded from diffs
// (volatile attributes such as last_seen). historyLimit <= 0 keeps 50
// change sets per scope.
func NewMonitor(historyLimit int, ignoreFields ...string) *Monitor {
	if historyLimit <= 0 {
		historyLimit = 50
	}
	return &Monitor{
		ignoreFields: append([]string(nil), ignoreFields...),
		baselines:    map[string][]AssetSnapshot{},
		history:      map[string][]ChangeSet{},
		historyLimit: historyLimit,
		now:          time.Now,
	}
}

// Observe records a new snapshot set for scope and returns the diff against
// the previous one. The first observation (or the first after Reset) only
// establishes the baseline and reports no changes.
func (m *Monitor) Observe(scope string, assets []AssetSnapshot) ChangeSet {
	m.mu.Lock()
	defer m.mu.Unlock()
	cs := ChangeSet{Scope: scope, At: m.now(), Added: []AssetChange{}, Removed: []AssetChange{}, Changed: []AssetChange{}}
	prev, seen := m.baselines[scope]
	m.baselines[scope] = append([]AssetSnapshot(nil), assets...)
	if !seen {
		cs.Baseline = true
		cs.Unchanged = len(assets)
		return cs
	}
	cs.Added, cs.Removed, cs.Changed, cs.Unchanged = DiffSnapshots(prev, assets, m.ignoreFields...)
	if cs.Total() > 0 {
		h := append(m.history[scope], cs)
		if len(h) > m.historyLimit {
			h = h[len(h)-m.historyLimit:]
		}
		m.history[scope] = h
	}
	return cs
}

// History returns recorded (non-empty) change sets for scope, oldest first.
func (m *Monitor) History(scope string) []ChangeSet {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]ChangeSet(nil), m.history[scope]...)
}

// Reset drops the baseline and history for scope; the next Observe
// re-baselines without alerting.
func (m *Monitor) Reset(scope string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.baselines, scope)
	delete(m.history, scope)
}

// Scopes returns the scopes with an established baseline, sorted.
func (m *Monitor) Scopes() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.baselines))
	for s := range m.baselines {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
