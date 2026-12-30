package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	pgdb "github.com/Autumn-27/artex/db"
)

// Worker pool configuration for Manager: pool/slot types, validation,
// expansion, and the concurrency/worker-count settings persisted through
// the settings store. Split out of manager.go (pure move, no logic change).

// WorkerPool binds a number of worker slots to one LLM profile. Profile IDs are
// encoded as JSON strings to match the frontend LLMProfile API.
type WorkerPool struct {
	ProfileID int64 `json:"profile_id,string"`
	Workers   int   `json:"workers"`
}

func (p *WorkerPool) UnmarshalJSON(data []byte) error {
	var raw struct {
		ProfileID json.RawMessage `json:"profile_id"`
		Workers   int             `json:"workers"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	var id int64
	if err := json.Unmarshal(raw.ProfileID, &id); err != nil {
		var text string
		if err := json.Unmarshal(raw.ProfileID, &text); err != nil {
			return fmt.Errorf("profile_id 必须是整数或数字字符串")
		}
		parsed, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
		if err != nil {
			return fmt.Errorf("profile_id 必须是整数或数字字符串")
		}
		id = parsed
	}
	p.ProfileID, p.Workers = id, raw.Workers
	return nil
}

// WorkerSlot is the concrete routing plan for one task run.
type WorkerSlot struct {
	Name      string
	ProfileID int64 // zero means legacy task-router resolution
}

// ValidateWorkerPools validates pool shape without requiring a database. Pool
// entries with duplicate profile IDs are rejected so each profile has one
// unambiguous slot group in the saved order.
func ValidateWorkerPools(pools []WorkerPool) error {
	if len(pools) == 0 {
		return nil
	}
	seen := make(map[int64]bool, len(pools))
	total := 0
	for _, pool := range pools {
		if pool.ProfileID <= 0 {
			return fmt.Errorf("worker_pools 中 profile_id 必须大于 0")
		}
		if pool.Workers <= 0 {
			return fmt.Errorf("worker_pools 中 workers 必须大于 0")
		}
		if seen[pool.ProfileID] {
			return fmt.Errorf("worker_pools 中 profile_id %d 重复", pool.ProfileID)
		}
		seen[pool.ProfileID] = true
		if total > 50-pool.Workers {
			return fmt.Errorf("worker_pools 的 Worker 总数必须在 1 到 50 之间")
		}
		total += pool.Workers
	}
	if total < 1 || total > 50 {
		return fmt.Errorf("worker_pools 的 Worker 总数必须在 1 到 50 之间")
	}
	return nil
}

// ExpandWorkerSlots expands pools in their saved order; invalid or empty legacy
// settings use the historical worker count (default 3).
func ExpandWorkerSlots(pools []WorkerPool, legacy int) ([]WorkerSlot, error) {
	if err := ValidateWorkerPools(pools); err != nil {
		return nil, err
	}
	if len(pools) == 0 {
		if legacy <= 0 {
			legacy = defaultWorkers
		}
		if legacy > pgdb.MaxTaskWorkerCount {
			legacy = pgdb.MaxTaskWorkerCount
		}
		slots := make([]WorkerSlot, legacy)
		for i := range slots {
			slots[i] = WorkerSlot{Name: fmt.Sprintf("work#%d", i+1)}
		}
		return slots, nil
	}
	slots := make([]WorkerSlot, 0)
	for _, pool := range pools {
		for i := 0; i < pool.Workers; i++ {
			slots = append(slots, WorkerSlot{ProfileID: pool.ProfileID})
		}
	}
	for i := range slots {
		slots[i].Name = fmt.Sprintf("work#%d", i+1)
	}
	return slots, nil
}

// ConcurrencyLimit returns whether the simultaneous-running-task cap is enabled and
// its limit (default 5 when enabled but unset). limit is always >=1 when enabled.
func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, _, _ := m.pg.GetSetting(settingConcurrencyOn)
	if strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

// SetConcurrency persists the running-task concurrency cap. limit<1 is clamped to 1.
func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

// Workers returns the configured concurrent work-agent count (default 3),
// capped at the supported maximum even for settings saved by older versions.
func (m *Manager) Workers() int {
	v, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil || !ok {
		return defaultWorkers
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return defaultWorkers
	}
	if n > pgdb.MaxTaskWorkerCount {
		return pgdb.MaxTaskWorkerCount
	}
	return n
}

func (m *Manager) WorkerPools() []WorkerPool {
	v, ok, err := m.pg.GetSetting(settingWorkerPools)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return []WorkerPool{}
	}
	var pools []WorkerPool
	if json.Unmarshal([]byte(v), &pools) != nil || ValidateWorkerPools(pools) != nil {
		return []WorkerPool{}
	}
	if pools == nil {
		return []WorkerPool{}
	}
	return pools
}

// SetWorkerPools validates profile references at save time and atomically
// synchronizes the legacy workers setting with the pool total. An empty slice
// restores legacy mode; an optional legacy count is used when clearing pools.
func (m *Manager) SetWorkerPools(pools []WorkerPool, legacyWorkers ...int) error {
	if pools == nil {
		pools = []WorkerPool{}
	}
	if err := ValidateWorkerPools(pools); err != nil {
		return err
	}
	if len(pools) > 0 {
		for _, pool := range pools {
			profile, err := m.pg.ProfileByID(pool.ProfileID)
			if err != nil {
				return err
			}
			if profile == nil {
				return fmt.Errorf("worker_pools 中 profile_id %d 不存在", pool.ProfileID)
			}
			if profile.Format == "jev" {
				return pgdb.ErrJevProfileJudgeOnly
			}
		}
	}
	b, err := json.Marshal(pools)
	if err != nil {
		return err
	}
	workerCount := m.Workers()
	if len(pools) > 0 {
		workerCount = 0
		for _, pool := range pools {
			workerCount += pool.Workers
		}
	} else if len(legacyWorkers) > 0 {
		if legacyWorkers[0] <= 0 || legacyWorkers[0] > pgdb.MaxTaskWorkerCount {
			return fmt.Errorf("workers 必须在 1 到 %d 之间", pgdb.MaxTaskWorkerCount)
		}
		workerCount = legacyWorkers[0]
	}
	if err := m.pg.SetSettingsAtomic(context.Background(), map[string]string{
		settingWorkerPools: string(b),
		settingWorkers:     strconv.Itoa(workerCount),
	}); err != nil {
		return err
	}
	m.notifyWorkerConfigChanged()
	return nil
}

// SetWorkers persists the concurrent work-agent count and reconciles live tasks.
func (m *Manager) SetWorkers(n int) error {
	if n <= 0 || n > pgdb.MaxTaskWorkerCount {
		return fmt.Errorf("workers 必须在 1 到 %d 之间", pgdb.MaxTaskWorkerCount)
	}
	if err := m.pg.SetSetting(settingWorkers, strconv.Itoa(n)); err != nil {
		return err
	}
	m.notifyWorkerConfigChanged()
	return nil
}
