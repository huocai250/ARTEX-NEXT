package observability

import (
	"net/http"
	"net/http/pprof"
	"strings"
)

// RegisterPprof mounts the standard runtime profiles under prefix (no
// trailing slash), e.g. RegisterPprof(mux, "/api/debug/pprof") exposes
// /api/debug/pprof/, .../goroutine, .../heap, .../profile?seconds=30,
// .../trace?seconds=5, .../symbol, .../cmdline.
//
// It registers on the caller's mux only — importing net/http/pprof does not
// touch http.DefaultServeMux here. Mount it inside the authenticated API mux
// (the server does): profiles expose goroutine stacks and heap contents and
// must not be reachable anonymously. This is the existing JWT/Basic-Auth
// boundary, not a new approval gate.
func RegisterPprof(mux *http.ServeMux, prefix string) {
	prefix = "/" + strings.Trim(prefix, "/")
	mux.HandleFunc("GET "+prefix+"/", pprof.Index)
	mux.HandleFunc("GET "+prefix+"/cmdline", pprof.Cmdline)
	mux.HandleFunc("GET "+prefix+"/profile", pprof.Profile)
	mux.HandleFunc("GET "+prefix+"/symbol", pprof.Symbol)
	mux.HandleFunc("POST "+prefix+"/symbol", pprof.Symbol)
	mux.HandleFunc("GET "+prefix+"/trace", pprof.Trace)
	// Named runtime profiles (goroutine, heap, allocs, threadcreate, block,
	// mutex). Registered explicitly so the mux pattern stays exact instead
	// of a catch-all that would shadow sibling /api/debug routes.
	for _, name := range []string{"goroutine", "heap", "allocs", "threadcreate", "block", "mutex"} {
		mux.Handle("GET "+prefix+"/"+name, pprof.Handler(name))
	}
}
