package next

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	corpusSnapshotVersion = 1
	// The snapshot is a local trusted data file, not a public upload route.
	// This bound prevents an accidental or corrupt multi-gigabyte file from
	// exhausting memory during startup; the active index remains bounded separately.
	maxCorpusSnapshotBytes = int64(512 << 20)
)

type corpusSnapshot struct {
	Version   int              `json:"version"`
	Knowledge []KnowledgeEntry `json:"knowledge"`
	PoC       []PoCEntry       `json:"poc"`
}

func builtinKnowledgeIDSet() map[string]struct{} {
	ids := make(map[string]struct{}, len(builtinKnowledgeEntries()))
	for _, entry := range builtinKnowledgeEntries() {
		ids[strings.ToLower(strings.TrimSpace(entry.ID))] = struct{}{}
	}
	return ids
}

// OpenPersistentCorpusCatalog loads user imports from path and combines them
// with current built-in editorial cards. A missing file is an empty user corpus.
// Corrupt, unknown-version or conflicting snapshots fail closed instead of being
// silently overwritten by the next import.
func OpenPersistentCorpusCatalog(path string) (*CorpusCatalog, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return nil, errors.New("corpus persistence path is empty")
	}
	c := mustSeedCorpusCatalog()
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		c.storePath = path
		return c, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open corpus snapshot: %w", err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("stat corpus snapshot: %w", err)
	}
	if info.Size() > maxCorpusSnapshotBytes {
		return nil, fmt.Errorf("corpus snapshot exceeds %d bytes", maxCorpusSnapshotBytes)
	}
	snap, err := decodeCorpusSnapshot(f)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.mergeSnapshotLocked(snap, false); err != nil {
		return nil, err
	}
	c.storePath = path
	return c, nil
}

// decodeCorpusSnapshot reads one bounded, versioned corpus document. Callers
// that own an *os.File enforce the file-size limit before calling this helper;
// archive readers rely on the decoder reaching EOF and the entry limits below.
func decodeCorpusSnapshot(r io.Reader) (corpusSnapshot, error) {
	var snap corpusSnapshot
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&snap); err != nil {
		return snap, fmt.Errorf("decode corpus snapshot: %w", err)
	}
	if err := requireSingleJSONValue(dec); err != nil {
		return snap, fmt.Errorf("decode corpus snapshot: %w", err)
	}
	if snap.Version != corpusSnapshotVersion {
		return snap, fmt.Errorf("unsupported corpus snapshot version %d", snap.Version)
	}
	if len(snap.Knowledge) > maxKnowledgeEntries || len(snap.PoC) > maxPoCEntries {
		return snap, errors.New("corpus snapshot exceeds entry limits")
	}
	return snap, nil
}

// mergeSnapshotLocked validates the entire incoming snapshot before mutating
// the catalog. Read-only entries are merged with the same conflict rules as
// user imports, but are never copied back into the writable user snapshot.
func (c *CorpusCatalog) mergeSnapshotLocked(snap corpusSnapshot, readonly bool) error {
	pendingKnowledge := make(map[string]knowledgeRecord, len(snap.Knowledge))
	for index, raw := range snap.Knowledge {
		entry, digest, err := normalizeKnowledge(raw)
		if err != nil {
			return fmt.Errorf("corpus snapshot knowledge[%d]: %w", index, err)
		}
		if existing, ok := c.knowledge[entry.ID]; ok {
			if existing.digest != digest {
				return fmt.Errorf("corpus snapshot knowledge id %q conflicts with existing entry", entry.ID)
			}
			continue
		}
		if previous, ok := pendingKnowledge[entry.ID]; ok {
			if previous.digest != digest {
				return fmt.Errorf("corpus snapshot knowledge id %q conflicts with itself", entry.ID)
			}
			continue
		}
		pendingKnowledge[entry.ID] = knowledgeRecord{entry: entry, digest: digest}
	}
	pendingPoCs := make(map[string]pocRecord, len(snap.PoC))
	for index, raw := range snap.PoC {
		entry, digest, err := normalizePoC(raw)
		if err != nil {
			return fmt.Errorf("corpus snapshot poc[%d]: %w", index, err)
		}
		if existing, ok := c.pocs[entry.ID]; ok {
			if existing.digest != digest {
				return fmt.Errorf("corpus snapshot poc id %q conflicts with existing entry", entry.ID)
			}
			continue
		}
		if previous, ok := pendingPoCs[entry.ID]; ok {
			if previous.digest != digest {
				return fmt.Errorf("corpus snapshot poc id %q conflicts with itself", entry.ID)
			}
			continue
		}
		pendingPoCs[entry.ID] = pocRecord{entry: entry, digest: digest}
	}
	if len(c.knowledge)+len(pendingKnowledge) > maxKnowledgeEntries || len(c.pocs)+len(pendingPoCs) > maxPoCEntries {
		return errors.New("corpus snapshot exceeds entry limits after existing entries")
	}
	for id, record := range pendingKnowledge {
		c.knowledge[id] = record
		if readonly {
			c.readonlyKnowledge[id] = struct{}{}
		}
	}
	for id, record := range pendingPoCs {
		c.pocs[id] = record
		if readonly {
			c.readonlyPoC[id] = struct{}{}
		}
	}
	return nil
}

// persistLocked writes only user-imported entries. Built-in cards stay in code
// and can evolve without being pinned to an older on-disk copy. The caller holds c.mu.
func (c *CorpusCatalog) persistLocked() error {
	if c.storePath == "" {
		return nil
	}
	builtins := builtinKnowledgeIDSet()
	snap := corpusSnapshot{Version: corpusSnapshotVersion}
	snap.Knowledge = make([]KnowledgeEntry, 0, len(c.knowledge))
	for id, record := range c.knowledge {
		_, isBuiltin := builtins[id]
		_, isReadonly := c.readonlyKnowledge[id]
		if !isBuiltin && !isReadonly {
			snap.Knowledge = append(snap.Knowledge, cloneKnowledge(record.entry))
		}
	}
	sort.Slice(snap.Knowledge, func(i, j int) bool { return snap.Knowledge[i].ID < snap.Knowledge[j].ID })
	snap.PoC = make([]PoCEntry, 0, len(c.pocs))
	for id, record := range c.pocs {
		if _, isReadonly := c.readonlyPoC[id]; !isReadonly {
			snap.PoC = append(snap.PoC, clonePoC(record.entry))
		}
	}
	sort.Slice(snap.PoC, func(i, j int) bool { return snap.PoC[i].ID < snap.PoC[j].ID })

	dir := filepath.Dir(c.storePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create corpus directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".artex-corpus-*.tmp")
	if err != nil {
		return fmt.Errorf("create corpus staging file: %w", err)
	}
	tmpName := tmp.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("protect corpus staging file: %w", err)
	}
	enc := json.NewEncoder(tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(snap); err != nil {
		return fmt.Errorf("encode corpus snapshot: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("sync corpus snapshot: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close corpus snapshot: %w", err)
	}
	if err := os.Rename(tmpName, c.storePath); err != nil {
		return fmt.Errorf("replace corpus snapshot: %w", err)
	}
	committed = true
	return nil
}
