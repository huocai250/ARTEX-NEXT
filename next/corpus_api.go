package next

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

const maxCorpusImportBytes int64 = 256 << 20

// CorpusAPI exposes local knowledge and PoC metadata as a read/search index.
// Imports provide data only and never cause a tool or network request to run.
type CorpusAPI struct {
	Catalog *CorpusCatalog
}

func (api *CorpusAPI) catalog() *CorpusCatalog {
	if api.Catalog == nil {
		return DefaultCorpusCatalog()
	}
	return api.Catalog
}

func (api *CorpusAPI) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/next/corpus/stats", api.stats)
	mux.HandleFunc("GET /api/next/corpus/knowledge", api.searchKnowledge)
	mux.HandleFunc("GET /api/next/corpus/knowledge/{id}", api.getKnowledge)
	mux.HandleFunc("POST /api/next/corpus/knowledge/import", api.importKnowledge)
	mux.HandleFunc("GET /api/next/corpus/poc", api.searchPoC)
	mux.HandleFunc("GET /api/next/corpus/poc/{id}", api.getPoC)
	mux.HandleFunc("POST /api/next/corpus/poc/import", api.importPoC)
}

func parseCorpusSearchOptions(r *http.Request) (CorpusSearchOptions, error) {
	q := r.URL.Query()
	opts := CorpusSearchOptions{
		Query: q.Get("q"), Category: q.Get("category"), Component: q.Get("component"),
		Tag: q.Get("tag"), CWE: q.Get("cwe"), CVE: q.Get("cve"),
	}
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		limit, err := strconv.Atoi(raw)
		if err != nil {
			return opts, errors.New("limit must be an integer between 0 and 100")
		}
		opts.Limit = limit
	}
	return opts, nil
}

func (api *CorpusAPI) stats(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, api.catalog().Stats())
}

func (api *CorpusAPI) searchKnowledge(w http.ResponseWriter, r *http.Request) {
	opts, err := parseCorpusSearchOptions(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	result, err := api.catalog().SearchKnowledge(opts)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (api *CorpusAPI) getKnowledge(w http.ResponseWriter, r *http.Request) {
	id, err := normalizeCorpusID(r.PathValue("id"))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	entry, ok := api.catalog().GetKnowledge(id)
	if !ok {
		writeAPIError(w, http.StatusNotFound, "not_found", "知识条目不存在")
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

func (api *CorpusAPI) searchPoC(w http.ResponseWriter, r *http.Request) {
	opts, err := parseCorpusSearchOptions(r)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	result, err := api.catalog().SearchPoC(opts)
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func (api *CorpusAPI) getPoC(w http.ResponseWriter, r *http.Request) {
	id, err := normalizeCorpusID(r.PathValue("id"))
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	entry, ok := api.catalog().GetPoC(id)
	if !ok {
		writeAPIError(w, http.StatusNotFound, "not_found", "PoC 条目不存在")
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

func (api *CorpusAPI) importKnowledge(w http.ResponseWriter, r *http.Request) {
	api.importJSONL(w, r, true)
}

func (api *CorpusAPI) importPoC(w http.ResponseWriter, r *http.Request) {
	api.importJSONL(w, r, false)
}

func (api *CorpusAPI) importJSONL(w http.ResponseWriter, r *http.Request, knowledge bool) {
	if r.Body == nil {
		writeAPIError(w, http.StatusBadRequest, "bad_request", "请求正文为空")
		return
	}
	// The streaming import limit is independent from ordinary control JSON.
	// MaxBytesReader stops an unbounded upload before it can exhaust memory.
	limited := http.MaxBytesReader(w, r.Body, maxCorpusImportBytes)
	var (
		report CorpusImportReport
		err    error
	)
	if knowledge {
		report, err = api.catalog().ImportKnowledgeJSONL(r.Context(), limited)
	} else {
		report, err = api.catalog().ImportPoCJSONL(r.Context(), limited)
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeAPIError(w, http.StatusRequestEntityTooLarge, "payload_too_large", "语料导入超过大小上限")
			return
		}
		writeAPIError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": report})
}
