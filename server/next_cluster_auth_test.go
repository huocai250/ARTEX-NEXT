// cluster Worker 鉴权豁免测试（终核轮）。作者：火柴(huocai250)，AGPL-3.0。
// 设了 ARTEX_CLUSTER_TOKEN 且 X-Cluster-Token 匹配时 /api/next/cluster/*
// 免 JWT 放行；不匹配/未设 token 时仍走 JWT（401）。
package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestClusterTokenAuthExemption(t *testing.T) {
	s := &Server{}
	ok := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := s.requireAuth(ok)

	t.Setenv("ARTEX_CLUSTER_TOKEN", "secret-token")
	req := httptest.NewRequest("POST", "/api/next/cluster/register", nil)
	req.Header.Set("X-Cluster-Token", "secret-token")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("cluster token 匹配应放行，实际 %d", rec.Code)
	}

	req = httptest.NewRequest("POST", "/api/next/cluster/register", nil)
	req.Header.Set("X-Cluster-Token", "wrong")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("cluster token 不匹配应 401，实际 %d", rec.Code)
	}

	// 豁免只限 cluster 路径，其它 /api/next/* 带 cluster token 仍 401。
	req = httptest.NewRequest("GET", "/api/next/health", nil)
	req.Header.Set("X-Cluster-Token", "secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("非 cluster 路径不应豁免，实际 %d", rec.Code)
	}

	t.Setenv("ARTEX_CLUSTER_TOKEN", "")
	req = httptest.NewRequest("POST", "/api/next/cluster/register", nil)
	req.Header.Set("X-Cluster-Token", "secret-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("未设 token 时不应豁免，实际 %d", rec.Code)
	}
}
