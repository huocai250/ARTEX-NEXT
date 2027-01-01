package next

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"sync"
	"time"
)

const (
	webShellArtifactTTL      = 30 * time.Minute
	webShellArtifactCapacity = 64
)

// webShellArtifact is short-lived, in-process deployment material. The raw
// access token never enters a plan result, an audit record, or the LLM prompt
// when a deployment refers to artifact_id. A valid capability may also be
// redeemed at remote-session registration; the resulting independent session
// keeps its own in-process credential until removed or restart.
type webShellArtifact struct {
	ID       string
	Language string
	Filename string
	Digest   string
	Source   []byte
	Token    string
	StoredAt time.Time
	Expires  time.Time
	Sequence uint64
}

type webShellArtifactStore struct {
	sync.Mutex
	items    map[string]webShellArtifact
	sequence uint64
}

var webShellArtifactVault = &webShellArtifactStore{items: map[string]webShellArtifact{}}

// newWebShellAccessToken creates a high-entropy credential that the model never
// sees. The vault binds it to the generated artifact, so automatic follow-up
// calls can address the artifact instead of repeating a secret in plan JSON.
func newWebShellAccessToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

func (v *webShellArtifactStore) pruneLocked(now time.Time) {
	for id, item := range v.items {
		if !now.Before(item.Expires) {
			delete(v.items, id)
		}
	}
}

func (v *webShellArtifactStore) store(language, filename, digest, token string, source []byte) (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	id := hex.EncodeToString(raw)
	now := time.Now()
	v.Lock()
	defer v.Unlock()
	v.pruneLocked(now)
	v.sequence++
	for len(v.items) >= webShellArtifactCapacity {
		var oldestID string
		var oldest time.Time
		var oldestSequence uint64
		for key, item := range v.items {
			if oldestID == "" || item.StoredAt.Before(oldest) || (item.StoredAt.Equal(oldest) && item.Sequence < oldestSequence) {
				oldestID, oldest, oldestSequence = key, item.StoredAt, item.Sequence
			}
		}
		delete(v.items, oldestID)
	}
	v.items[id] = webShellArtifact{
		ID: id, Language: language, Filename: filename, Digest: digest,
		Source: append([]byte(nil), source...), Token: token,
		StoredAt: now, Expires: now.Add(webShellArtifactTTL), Sequence: v.sequence,
	}
	return id, nil
}

func (v *webShellArtifactStore) get(id string) (webShellArtifact, bool) {
	v.Lock()
	defer v.Unlock()
	v.pruneLocked(time.Now())
	item, ok := v.items[id]
	if !ok {
		return webShellArtifact{}, false
	}
	item.Source = append([]byte(nil), item.Source...)
	return item, true
}

func (v *webShellArtifactStore) remove(id string) {
	v.Lock()
	delete(v.items, id)
	v.Unlock()
}
