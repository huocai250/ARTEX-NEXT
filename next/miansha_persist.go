package next

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const mianshaSnapshotVersion = 1

type mianshaPersistedAgent struct {
	Info        MianshaAgentView `json:"info"`
	TokenHash   string           `json:"token_hash"`
	Pending     []MianshaCommand `json:"pending,omitempty"`
	Inflight    []MianshaCommand `json:"inflight,omitempty"`
	Results     []MianshaResult  `json:"results,omitempty"`
	Finished    []MianshaCommand `json:"finished,omitempty"`
	ResultOrder []string         `json:"-"`
}

type mianshaSnapshot struct {
	Version        int                     `json:"version"`
	Agents         []mianshaPersistedAgent `json:"agents"`
	CancelledTasks map[string]time.Time    `json:"cancelled_tasks,omitempty"`
}

// OpenPersistentMianshaHub opens or creates the snapshot-backed control plane.
// Missing files start an empty hub; malformed files fail closed instead of
// silently discarding enrolled agents. A loaded agent is offline until it
// actually polls again. Only token hashes are written, never bearer tokens.
func OpenPersistentMianshaHub(path string) (*MianshaHub, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("miansha: empty persistence path")
	}
	hub := NewMianshaHub()
	hub.storePath = path
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return hub, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read miansha snapshot: %w", err)
	}
	var snapshot mianshaSnapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		return nil, fmt.Errorf("decode miansha snapshot: %w", err)
	}
	if snapshot.Version != mianshaSnapshotVersion {
		return nil, fmt.Errorf("unsupported miansha snapshot version %d", snapshot.Version)
	}
	if len(snapshot.Agents) > mianshaMaxAgents {
		return nil, errors.New("miansha snapshot exceeds agent limit")
	}
	for _, persisted := range snapshot.Agents {
		info := persisted.Info
		id := strings.TrimSpace(info.ID)
		if id == "" || id != info.ID {
			return nil, errors.New("miansha snapshot contains invalid agent id")
		}
		if _, exists := hub.agents[id]; exists {
			return nil, fmt.Errorf("miansha snapshot contains duplicate agent %q", id)
		}
		hash, err := hex.DecodeString(persisted.TokenHash)
		if err != nil || len(hash) != 32 {
			return nil, fmt.Errorf("miansha snapshot agent %q has invalid token hash", id)
		}
		if len(persisted.Pending)+len(persisted.Inflight) > mianshaMaxPending || len(persisted.Results) > mianshaMaxResults {
			return nil, fmt.Errorf("miansha snapshot agent %q exceeds queue limits", id)
		}
		// Never trust a persisted liveness timestamp across process restarts.
		info.LastSeen = time.Time{}
		info.Online = false
		info.Pending, info.Inflight, info.ResultCount = 0, 0, 0
		rec := &mianshaAgentRecord{info: info, inflight: make(map[string]MianshaCommand), results: make(map[string]MianshaResult), finished: make(map[string]MianshaCommand)}
		copy(rec.tokenHash[:], hash)
		seenCommands := make(map[string]struct{}, len(persisted.Pending)+len(persisted.Inflight))
		for _, cmd := range persisted.Pending {
			cmdCopy := cmd
			if err := validateMianshaCommand(&cmdCopy); err != nil || cmdCopy.ID == "" {
				return nil, fmt.Errorf("miansha snapshot agent %q has invalid pending command", id)
			}
			if err := validateMianshaPersistedTaskID(cmdCopy.TaskID); err != nil {
				return nil, fmt.Errorf("miansha snapshot agent %q pending command: %w", id, err)
			}
			if cmdCopy.Attempts < 0 || cmdCopy.Attempts >= mianshaMaxAttempts || !cmdCopy.LeaseUntil.IsZero() {
				return nil, fmt.Errorf("miansha snapshot agent %q has invalid pending delivery metadata", id)
			}
			if _, duplicate := seenCommands[cmdCopy.ID]; duplicate {
				return nil, fmt.Errorf("miansha snapshot agent %q has duplicate command %q", id, cmdCopy.ID)
			}
			seenCommands[cmdCopy.ID] = struct{}{}
			rec.pending = append(rec.pending, cmdCopy)
		}
		for _, cmd := range persisted.Inflight {
			cmdCopy := cmd
			if err := validateMianshaCommand(&cmdCopy); err != nil || cmdCopy.ID == "" {
				return nil, fmt.Errorf("miansha snapshot agent %q has invalid inflight command", id)
			}
			if err := validateMianshaPersistedTaskID(cmdCopy.TaskID); err != nil {
				return nil, fmt.Errorf("miansha snapshot agent %q inflight command: %w", id, err)
			}
			// Snapshots written before lease metadata existed are migrated to
			// one active attempt; newer snapshots must carry coherent values.
			if cmdCopy.Attempts == 0 && cmdCopy.LeaseUntil.IsZero() {
				cmdCopy.Attempts = 1
				cmdCopy.LeaseUntil = time.Now().Add(mianshaLeaseDuration(cmdCopy))
			} else if cmdCopy.Attempts < 1 || cmdCopy.Attempts > mianshaMaxAttempts || cmdCopy.LeaseUntil.IsZero() {
				return nil, fmt.Errorf("miansha snapshot agent %q has invalid inflight delivery metadata", id)
			}
			if _, duplicate := seenCommands[cmdCopy.ID]; duplicate {
				return nil, fmt.Errorf("miansha snapshot agent %q has duplicate command %q", id, cmdCopy.ID)
			}
			seenCommands[cmdCopy.ID] = struct{}{}
			rec.inflight[cmdCopy.ID] = cmdCopy
		}
		for _, result := range persisted.Results {
			if result.CommandID == "" {
				return nil, fmt.Errorf("miansha snapshot agent %q has invalid result", id)
			}
			if result.Cancelled && result.OK {
				return nil, fmt.Errorf("miansha snapshot agent %q has invalid cancelled result %q", id, result.CommandID)
			}
			if _, duplicate := rec.results[result.CommandID]; duplicate {
				return nil, fmt.Errorf("miansha snapshot agent %q has duplicate result %q", id, result.CommandID)
			}
			if _, leased := rec.inflight[result.CommandID]; leased {
				return nil, fmt.Errorf("miansha snapshot agent %q has both inflight command and result %q", id, result.CommandID)
			}
			rec.results[result.CommandID] = result
			rec.resultOrder = append(rec.resultOrder, result.CommandID)
		}
		seenFinished := make(map[string]struct{}, len(persisted.Finished))
		for _, cmd := range persisted.Finished {
			cmdCopy := cmd
			if err := validateMianshaCommand(&cmdCopy); err != nil || cmdCopy.ID == "" {
				return nil, fmt.Errorf("miansha snapshot agent %q has invalid finished command", id)
			}
			if err := validateMianshaPersistedTaskID(cmdCopy.TaskID); err != nil {
				return nil, fmt.Errorf("miansha snapshot agent %q finished command: %w", id, err)
			}
			if _, duplicate := seenFinished[cmdCopy.ID]; duplicate {
				return nil, fmt.Errorf("miansha snapshot agent %q has duplicate finished command %q", id, cmdCopy.ID)
			}
			if _, hasResult := rec.results[cmdCopy.ID]; !hasResult {
				return nil, fmt.Errorf("miansha snapshot agent %q has finished command without receipt %q", id, cmdCopy.ID)
			}
			seenFinished[cmdCopy.ID] = struct{}{}
			rec.finished[cmdCopy.ID] = cmdCopy
		}
		hub.agents[id] = rec
	}
	if len(snapshot.CancelledTasks) > mianshaMaxCancelledTasks {
		return nil, errors.New("miansha snapshot exceeds cancelled task limit")
	}
	for taskID, at := range snapshot.CancelledTasks {
		if taskID == "" || taskID != strings.TrimSpace(taskID) || len(taskID) > 128 || at.IsZero() {
			return nil, errors.New("miansha snapshot contains invalid cancelled task marker")
		}
		hub.cancelledTasks[taskID] = at
	}
	return hub, nil
}

func validateMianshaPersistedTaskID(taskID string) error {
	if len(taskID) > 128 || taskID != strings.TrimSpace(taskID) {
		return errors.New("invalid owning task id")
	}
	return nil
}

func (h *MianshaHub) snapshotStateLocked() mianshaSnapshot {
	ids := make([]string, 0, len(h.agents))
	for id := range h.agents {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	snapshot := mianshaSnapshot{Version: mianshaSnapshotVersion, Agents: make([]mianshaPersistedAgent, 0, len(ids))}
	if len(h.cancelledTasks) > 0 {
		snapshot.CancelledTasks = make(map[string]time.Time, len(h.cancelledTasks))
		for taskID, at := range h.cancelledTasks {
			snapshot.CancelledTasks[taskID] = at
		}
	}
	for _, id := range ids {
		rec := h.agents[id]
		info := rec.info
		info.Pending, info.Inflight, info.ResultCount, info.Online = 0, 0, 0, false
		persisted := mianshaPersistedAgent{Info: info, TokenHash: hex.EncodeToString(rec.tokenHash[:])}
		persisted.Pending = append(persisted.Pending, rec.pending...)
		inflightIDs := make([]string, 0, len(rec.inflight))
		for commandID := range rec.inflight {
			inflightIDs = append(inflightIDs, commandID)
		}
		sort.Strings(inflightIDs)
		for _, commandID := range inflightIDs {
			persisted.Inflight = append(persisted.Inflight, rec.inflight[commandID])
		}
		for _, commandID := range rec.resultOrder {
			if result, ok := rec.results[commandID]; ok {
				persisted.Results = append(persisted.Results, result)
			}
			if cmd, ok := rec.finished[commandID]; ok {
				persisted.Finished = append(persisted.Finished, cmd)
			}
		}
		snapshot.Agents = append(snapshot.Agents, persisted)
	}
	return snapshot
}

func (h *MianshaHub) saveLocked() error {
	if h.storePath == "" {
		return nil
	}
	raw, err := json.MarshalIndent(h.snapshotStateLocked(), "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(h.storePath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp := h.storePath + ".tmp"
	file, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	cleanup := func() {
		_ = file.Close()
		_ = os.Remove(tmp)
	}
	if _, err := file.Write(raw); err != nil {
		cleanup()
		return err
	}
	if err := file.Sync(); err != nil {
		cleanup()
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, h.storePath); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (h *MianshaHub) cloneStateLocked() map[string]*mianshaAgentRecord {
	clone := make(map[string]*mianshaAgentRecord, len(h.agents))
	for id, rec := range h.agents {
		nextRec := &mianshaAgentRecord{
			info: rec.info, tokenHash: rec.tokenHash,
			pending:     append([]MianshaCommand(nil), rec.pending...),
			inflight:    make(map[string]MianshaCommand, len(rec.inflight)),
			results:     make(map[string]MianshaResult, len(rec.results)),
			resultOrder: append([]string(nil), rec.resultOrder...),
			finished:    make(map[string]MianshaCommand, len(rec.finished)),
		}
		for commandID, cmd := range rec.inflight {
			nextRec.inflight[commandID] = cmd
		}
		for commandID, result := range rec.results {
			nextRec.results[commandID] = result
		}
		for commandID, cmd := range rec.finished {
			nextRec.finished[commandID] = cmd
		}
		clone[id] = nextRec
	}
	return clone
}

// commitLocked persists the current state and restores the supplied pre-change
// snapshot if the write fails, so a failed response never leaves an unpersisted
// in-memory mutation behind.
func (h *MianshaHub) commitLocked(before map[string]*mianshaAgentRecord) error {
	if err := h.saveLocked(); err != nil {
		h.agents = before
		return fmt.Errorf("persist miansha state: %w", err)
	}
	return nil
}
