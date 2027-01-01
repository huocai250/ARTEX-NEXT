package next

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"errors"
	"fmt"
	"sync"
)

// public_corpus.json.gz is a reproducible read-only snapshot built from public
// upstream metadata by scripts/build_public_corpus.py. It is embedded so a
// fresh installation has useful knowledge and PoC indexes without a first-run
// download or network dependency.
//
//go:embed public_corpus.json.gz
var embeddedPublicCorpusGZ []byte

// normalizedPublicCorpus is the immutable result of decompressing, decoding,
// validating and hashing the embedded snapshot. Building it is expensive for
// ~90k records, so all catalogs share this one normalized copy. Each catalog
// still receives its own entry slices (see cloneKnowledge/clonePoC).
type normalizedPublicCorpus struct {
	knowledge map[string]knowledgeRecord
	pocs      map[string]pocRecord
}

var embeddedPublicCorpusCache struct {
	once sync.Once
	data *normalizedPublicCorpus
	err  error
}

func loadEmbeddedPublicCorpus() (*normalizedPublicCorpus, error) {
	embeddedPublicCorpusCache.once.Do(func() {
		embeddedPublicCorpusCache.data, embeddedPublicCorpusCache.err = decodeEmbeddedPublicCorpus()
	})
	return embeddedPublicCorpusCache.data, embeddedPublicCorpusCache.err
}

func decodeEmbeddedPublicCorpus() (*normalizedPublicCorpus, error) {
	gz, err := gzip.NewReader(bytes.NewReader(embeddedPublicCorpusGZ))
	if err != nil {
		return nil, fmt.Errorf("open embedded public corpus: %w", err)
	}
	snap, err := decodeCorpusSnapshot(gz)
	closeErr := gz.Close()
	if err != nil {
		return nil, fmt.Errorf("read embedded public corpus: %w", err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("close embedded public corpus: %w", closeErr)
	}
	if len(snap.Knowledge) < 50000 || len(snap.PoC) < 30000 {
		return nil, fmt.Errorf("embedded public corpus is incomplete: knowledge=%d poc=%d", len(snap.Knowledge), len(snap.PoC))
	}
	normalized := &normalizedPublicCorpus{
		knowledge: make(map[string]knowledgeRecord, len(snap.Knowledge)),
		pocs:      make(map[string]pocRecord, len(snap.PoC)),
	}
	for index, raw := range snap.Knowledge {
		entry, digest, err := normalizeKnowledge(raw)
		if err != nil {
			return nil, fmt.Errorf("embedded corpus knowledge[%d]: %w", index, err)
		}
		if previous, exists := normalized.knowledge[entry.ID]; exists {
			if previous.digest != digest {
				return nil, fmt.Errorf("embedded corpus knowledge id %q conflicts with itself", entry.ID)
			}
			continue
		}
		normalized.knowledge[entry.ID] = knowledgeRecord{entry: entry, digest: digest}
	}
	for index, raw := range snap.PoC {
		entry, digest, err := normalizePoC(raw)
		if err != nil {
			return nil, fmt.Errorf("embedded corpus poc[%d]: %w", index, err)
		}
		if previous, exists := normalized.pocs[entry.ID]; exists {
			if previous.digest != digest {
				return nil, fmt.Errorf("embedded corpus poc id %q conflicts with itself", entry.ID)
			}
			continue
		}
		normalized.pocs[entry.ID] = pocRecord{entry: entry, digest: digest}
	}
	return normalized, nil
}

// MergeEmbeddedPublicCorpus adds the bundled public snapshot to c as read-only
// entries. Built-in editorial cards and user-imported entries are preserved;
// a conflicting or malformed snapshot fails without partially changing c.
// Calling it again with the same snapshot is idempotent.
func MergeEmbeddedPublicCorpus(c *CorpusCatalog) error {
	if c == nil {
		return errors.New("merge embedded public corpus: catalog is nil")
	}
	normalized, err := loadEmbeddedPublicCorpus()
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.mergeNormalizedPublicCorpusLocked(normalized); err != nil {
		return fmt.Errorf("merge embedded public corpus: %w", err)
	}
	return nil
}

// mergeNormalizedPublicCorpusLocked preserves the snapshot's all-or-nothing
// conflict semantics. The expensive normalization happened once in the cache;
// here every catalog only compares digests and copies the missing entries.
func (c *CorpusCatalog) mergeNormalizedPublicCorpusLocked(normalized *normalizedPublicCorpus) error {
	newKnowledge, newPoCs := 0, 0
	for id, incoming := range normalized.knowledge {
		if existing, exists := c.knowledge[id]; exists {
			if existing.digest != incoming.digest {
				return fmt.Errorf("corpus snapshot knowledge id %q conflicts with existing entry", id)
			}
			continue
		}
		newKnowledge++
	}
	for id, incoming := range normalized.pocs {
		if existing, exists := c.pocs[id]; exists {
			if existing.digest != incoming.digest {
				return fmt.Errorf("corpus snapshot poc id %q conflicts with existing entry", id)
			}
			continue
		}
		newPoCs++
	}
	if len(c.knowledge)+newKnowledge > maxKnowledgeEntries || len(c.pocs)+newPoCs > maxPoCEntries {
		return errors.New("corpus snapshot exceeds entry limits after existing entries")
	}
	for id, incoming := range normalized.knowledge {
		if _, exists := c.knowledge[id]; exists {
			continue
		}
		incoming.entry = cloneKnowledge(incoming.entry)
		c.knowledge[id] = incoming
		c.readonlyKnowledge[id] = struct{}{}
	}
	for id, incoming := range normalized.pocs {
		if _, exists := c.pocs[id]; exists {
			continue
		}
		incoming.entry = clonePoC(incoming.entry)
		c.pocs[id] = incoming
		c.readonlyPoC[id] = struct{}{}
	}
	return nil
}

// The process-wide catalog backs the API and the read-only MCP tools. Prepare
// the shipped public snapshot during package initialization so the first
// request (and lightweight handlers that call Server.Handler) do not pay the
// one-time decode/normalization cost. A corrupt embedded snapshot fails fast.
func init() {
	if err := MergeEmbeddedPublicCorpus(defaultCorpusCatalog); err != nil {
		panic("prepare default public corpus: " + err.Error())
	}
}
