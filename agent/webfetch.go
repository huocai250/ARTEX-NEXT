package agent

import (
	"sync"

	"github.com/Autumn-27/artex/internal/webfetch"
	"github.com/Autumn-27/norma/agentcore"
	actool "github.com/Autumn-27/norma/tool"
)

// agentSession wraps the SDK session so session teardown also releases
// resources ARTEX attached to it — currently the WebFetch tool's pooled
// idle HTTP connections (one Transport per session, two with a proxy
// fallback). Without this they would linger until IdleConnTimeout, and
// a long-lived process running many sessions would accumulate sockets.
type agentSession struct {
	*agentcore.Session
	closeIdle func()
	closeOnce sync.Once
}

// Close releases the WebFetch idle connections, then the SDK session's
// background-task manager. Idempotent: callers defer it, and a second
// call must not double-close either layer.
func (s *agentSession) Close() {
	s.closeOnce.Do(func() {
		if s.closeIdle != nil {
			s.closeIdle()
		}
		if s.Session != nil {
			s.Session.Close()
		}
	})
}

// newAgentSession installs ARTEX's resource-guarded Bash tool and configurable
// WebFetch before the SDK builds the registry, so every agent role gets the
// same memory/timeout guards and proxy/TLS settings.
func newAgentSession(opts agentcore.Options) *agentSession {
	if opts.Tools == nil {
		opts.Tools = guardedDefaultTools()
	} else if opts.EnableWebFetch {
		opts.Tools = append([]actool.CoreTool{}, opts.Tools...)
	}
	var closeIdle func()
	if opts.EnableWebFetch {
		opts.EnableWebFetch = false
		var tool actool.CoreTool
		tool, closeIdle = webfetch.NewSessionTool(actool.WebFetchConfig{
			Proxy:       opts.WebFetchProxy,
			CACert:      opts.WebFetchCACert,
			InsecureTLS: opts.WebFetchInsecureTLS,
		})
		opts.Tools = append(opts.Tools, tool)
	}
	return &agentSession{Session: agentcore.NewSession(opts), closeIdle: closeIdle}
}
