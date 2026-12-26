package server

import (
	"testing"

	"github.com/Autumn-27/artex/next"
	"github.com/Autumn-27/norma/llm"
)

// 桥接转换必须带上缓存读/写子集：此前只带 input/output，经
// llmpool 兜底的调用在 next 记账里丢缓存（成本全价、命中不可见）。
func TestNextUsageFromNormaKeepsCacheSubsets(t *testing.T) {
	got := nextUsageFromNorma(llm.Usage{
		InputTokens: 150, OutputTokens: 20, CacheReadTokens: 40, CacheWriteTokens: 10,
	})
	want := next.Usage{InputTokens: 150, OutputTokens: 20, CachedTokens: 40, CacheWriteTokens: 10}
	if got != want {
		t.Fatalf("nextUsageFromNorma=%+v, want %+v", got, want)
	}
	if got.Total() != 170 {
		t.Fatalf("Total=%d, want 170（缓存子集不重复计）", got.Total())
	}
	if zero := nextUsageFromNorma(llm.Usage{}); zero != (next.Usage{}) {
		t.Fatalf("零用量转换=%+v", zero)
	}
}
