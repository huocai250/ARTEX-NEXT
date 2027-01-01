package next

import (
	"sort"
	"time"
)

const mianshaPlannerInventoryLimit = 24

// PlannerMianshaAgent is the credential-free MianSha endpoint inventory shown
// to automatic planners. MianSha endpoints belong to the deployment-wide
// operator inventory rather than an individual task; tokens, hashes and
// command payloads never enter this type.
type PlannerMianshaAgent struct {
	ID       string    `json:"id"`
	Name     string    `json:"name,omitempty"`
	Hostname string    `json:"hostname,omitempty"`
	Username string    `json:"username,omitempty"`
	OS       string    `json:"os,omitempty"`
	Arch     string    `json:"arch,omitempty"`
	Version  string    `json:"version,omitempty"`
	Online   bool      `json:"online"`
	Pending  int       `json:"pending,omitempty"`
	Inflight int       `json:"inflight,omitempty"`
	LastSeen time.Time `json:"last_seen,omitempty"`
}

// PlannerAgents returns a bounded, deterministic inventory that puts online
// endpoints and the most recently seen endpoints first. A non-positive limit
// uses the planner default; an oversized limit is clamped to that default so
// an unbounded endpoint table can never consume the model context.
func (h *MianshaHub) PlannerAgents(limit int) []PlannerMianshaAgent {
	if h == nil {
		return nil
	}
	if limit <= 0 || limit > mianshaPlannerInventoryLimit {
		limit = mianshaPlannerInventoryLimit
	}
	views := h.ListAgents()
	sort.Slice(views, func(i, j int) bool {
		if views[i].Online != views[j].Online {
			return views[i].Online
		}
		if !views[i].LastSeen.Equal(views[j].LastSeen) {
			return views[i].LastSeen.After(views[j].LastSeen)
		}
		return views[i].ID < views[j].ID
	})
	if len(views) > limit {
		views = views[:limit]
	}
	out := make([]PlannerMianshaAgent, 0, len(views))
	for _, v := range views {
		out = append(out, PlannerMianshaAgent{
			ID: v.ID, Name: v.Name, Hostname: v.Hostname, Username: v.Username,
			OS: v.OS, Arch: v.Arch, Version: v.Version, Online: v.Online,
			Pending: v.Pending, Inflight: v.Inflight, LastSeen: v.LastSeen,
		})
	}
	return out
}
