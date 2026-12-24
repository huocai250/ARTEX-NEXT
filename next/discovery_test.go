// 资产发现接线测试（补完项 B）。作者：火柴(huocai250)，AGPL-3.0。
// 探测全部为 mock，不发真实网络请求。
package next

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func discoverCfg() DiscoverConfig {
	return DiscoverConfig{
		Enabled: true,
		Scope:   Scope{Domains: []string{"example.com"}, CIDRs: []string{"10.0.0.0/8"}},
	}
}

func TestDiscoverDisabledByDefault(t *testing.T) {
	called := false
	probe := func(ctx context.Context, a Asset) (map[string]string, error) {
		called = true
		return nil, nil
	}
	_, err := DiscoverAssets(context.Background(), DiscoverConfig{
		Scope: Scope{Domains: []string{"example.com"}},
	}, []Asset{{ID: "a1", Target: "www.example.com"}}, probe)
	if !errors.Is(err, ErrDiscoveryDisabled) || called {
		t.Fatalf("默认关应拒绝且零探测: err=%v called=%v", err, called)
	}
}

func TestDiscoverNilProbeUnavailable(t *testing.T) {
	_, err := DiscoverAssets(context.Background(), discoverCfg(),
		[]Asset{{ID: "a1", Target: "www.example.com"}}, nil)
	if !errors.Is(err, ErrProbeUnavailable) {
		t.Fatalf("nil probe 应明确 unavailable, got %v", err)
	}
}

func TestDiscoverOutOfScopeRejectsWholeRound(t *testing.T) {
	var calls atomic.Int32
	probe := func(ctx context.Context, a Asset) (map[string]string, error) {
		calls.Add(1)
		return map[string]string{"ok": "1"}, nil
	}
	targets := []Asset{
		{ID: "a1", Target: "www.example.com"},
		{ID: "a2", Target: "evil.other.com"}, // 越界
	}
	_, err := DiscoverAssets(context.Background(), discoverCfg(), targets, probe)
	if !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("越界应整轮拒绝, got %v", err)
	}
	if calls.Load() != 0 {
		t.Fatalf("越界时不应发出任何探测, calls=%d", calls.Load())
	}
	// 空 Scope 全拒。
	cfg := discoverCfg()
	cfg.Scope = Scope{}
	if _, err := DiscoverAssets(context.Background(), cfg, targets[:1], probe); !errors.Is(err, ErrOutOfScope) {
		t.Fatalf("空 Scope 应拒绝, got %v", err)
	}
}

func TestDiscoverNormalMock(t *testing.T) {
	probe := func(ctx context.Context, a Asset) (map[string]string, error) {
		if a.Target == "bad.example.com" {
			return nil, fmt.Errorf("probe failed")
		}
		return map[string]string{"service": "https", "host": a.Target}, nil
	}
	cfg := discoverCfg()
	cfg.RatePerSec = 1000
	targets := []Asset{
		{ID: "a1", Target: "www.example.com"},
		{ID: "a2", Target: "10.1.2.3"},
		{ID: "a3", Target: "bad.example.com"},
	}
	res, err := DiscoverAssets(context.Background(), cfg, targets, probe)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 3 || res[0].Target != "www.example.com" || res[1].Target != "10.1.2.3" {
		t.Fatalf("结果应与目标同序: %+v", res)
	}
	if res[0].Attrs["service"] != "https" || res[0].Error != "" {
		t.Fatalf("正常探测结果不对: %+v", res[0])
	}
	if res[2].Error == "" {
		t.Fatalf("单目标失败应记入 Error 不中断整轮: %+v", res[2])
	}
}

func TestDiscoverRateLimitAndConcurrencyCap(t *testing.T) {
	var mu sync.Mutex
	var starts []time.Time
	var cur, maxCur atomic.Int32
	probe := func(ctx context.Context, a Asset) (map[string]string, error) {
		c := cur.Add(1)
		for {
			m := maxCur.Load()
			if c <= m || maxCur.CompareAndSwap(m, c) {
				break
			}
		}
		mu.Lock()
		starts = append(starts, time.Now())
		mu.Unlock()
		time.Sleep(30 * time.Millisecond)
		cur.Add(-1)
		return map[string]string{"ok": "1"}, nil
	}
	cfg := discoverCfg()
	cfg.RatePerSec = 20 // 起始间隔 50ms
	cfg.MaxConcurrent = 2
	targets := []Asset{
		{ID: "a1", Target: "a.example.com"},
		{ID: "a2", Target: "b.example.com"},
		{ID: "a3", Target: "c.example.com"},
		{ID: "a4", Target: "d.example.com"},
	}
	start := time.Now()
	res, err := DiscoverAssets(context.Background(), cfg, targets, probe)
	elapsed := time.Since(start)
	if err != nil || len(res) != 4 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	// 第 4 个起始至少在 150ms 后（3 个间隔），留余量断言 120ms。
	if elapsed < 120*time.Millisecond {
		t.Fatalf("限速未生效: 总耗时 %v", elapsed)
	}
	if maxCur.Load() > 2 {
		t.Fatalf("并发超上限: max=%d", maxCur.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(starts) != 4 {
		t.Fatalf("应探测 4 次: %d", len(starts))
	}
}

func TestDiscoverPerTargetTimeout(t *testing.T) {
	probe := func(ctx context.Context, a Asset) (map[string]string, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	cfg := discoverCfg()
	cfg.Timeout = 50 * time.Millisecond
	cfg.RatePerSec = 1000
	start := time.Now()
	res, err := DiscoverAssets(context.Background(), cfg,
		[]Asset{{ID: "a1", Target: "www.example.com"}}, probe)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Error == "" {
		t.Fatalf("超时应记入结果 Error: %+v", res)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("单目标超时未生效")
	}
}

func TestWellKnownServiceAndExpandCIDR(t *testing.T) {
	for port, want := range map[int]string{445: "smb", 22: "ssh", 3389: "rdp",
		5985: "winrm-http", 389: "ldap", 88: "kerberos", 3306: "mysql"} {
		if name, ok := WellKnownService(port); !ok || name != want {
			t.Errorf("WellKnownService(%d)=%q,%v want %s", port, name, ok, want)
		}
	}
	if _, ok := WellKnownService(65535); ok {
		t.Fatal("未知端口应 false")
	}
	// /30 跳过网络/广播，只剩 2 个主机。
	targets, err := ExpandCIDRTargets("10.0.0.0/30", 0)
	if err != nil || len(targets) != 2 || targets[0].Target != "10.0.0.1" || targets[1].Target != "10.0.0.2" {
		t.Fatalf("/30 展开不对: %+v err=%v", targets, err)
	}
	if targets[0].Kind != AssetIP || targets[0].Evidence == "" {
		t.Fatalf("展开资产应带 kind/evidence: %+v", targets[0])
	}
	// 超上限明确报错。
	if _, err := ExpandCIDRTargets("10.0.0.0/24", 10); err == nil {
		t.Fatal("超上限应报错")
	}
	if _, err := ExpandCIDRTargets("not-a-cidr", 0); err == nil {
		t.Fatal("无效 CIDR 应报错")
	}
}
