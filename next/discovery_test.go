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
	got, err := DiscoverAssets(context.Background(), DiscoverConfig{
		Scope: Scope{Domains: []string{"example.com"}},
	}, []Asset{{ID: "a1", Target: "www.example.com"}}, probe)
	if err != nil || !called || len(got) != 1 {
		t.Fatalf("Enabled 不再门控: err=%v called=%v got=%+v", err, called, got)
	}
}

func TestDiscoverNilProbeUnavailable(t *testing.T) {
	_, err := DiscoverAssets(context.Background(), discoverCfg(),
		[]Asset{{ID: "a1", Target: "www.example.com"}}, nil)
	if !errors.Is(err, ErrProbeUnavailable) {
		t.Fatalf("nil probe 应明确 unavailable, got %v", err)
	}
}

func TestDiscoverNoScopeGate(t *testing.T) {
	var calls atomic.Int32
	probe := func(ctx context.Context, a Asset) (map[string]string, error) {
		calls.Add(1)
		return map[string]string{"ok": "1"}, nil
	}
	targets := []Asset{
		{ID: "a1", Target: "www.example.com"},
		{ID: "a2", Target: "evil.other.com"},
	}
	got, err := DiscoverAssets(context.Background(), discoverCfg(), targets, probe)
	if err != nil || len(got) != 2 {
		t.Fatalf("不应按范围拒绝, err=%v got=%+v", err, got)
	}
	if calls.Load() != 2 {
		t.Fatalf("应探测全部目标, calls=%d", calls.Load())
	}
	// 空 Scope 不再拒绝。
	cfg := discoverCfg()
	cfg.Scope = Scope{}
	if _, err := DiscoverAssets(context.Background(), cfg, targets[:1], probe); err != nil {
		t.Fatalf("空 Scope 不应拒绝, got %v", err)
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

func TestDiscoverIgnoresLegacyRateAndConcurrencyFields(t *testing.T) {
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
	// RatePerSec/MaxConcurrent 仅为兼容字段，不再限速或限制并发。
	// 不用墙钟上限做断言，避免 CI 抖动；只要求所有目标完成且确实出现过
	// 超过旧 MaxConcurrent=2 的并行度。探测函数内部 sleep 30ms，足以稳定重叠。
	if elapsed < 30*time.Millisecond {
		t.Fatalf("探测函数未实际运行: 总耗时 %v", elapsed)
	}
	if maxCur.Load() <= 2 {
		t.Fatalf("并发仍被旧 MaxConcurrent 限制: max=%d", maxCur.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if len(starts) != 4 {
		t.Fatalf("应探测 4 次: %d", len(starts))
	}
}

func TestDiscoverIgnoresLegacyPerTargetTimeout(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	probe := func(ctx context.Context, a Asset) (map[string]string, error) {
		close(started)
		select {
		case <-release:
			return map[string]string{"service": "slow-but-allowed"}, nil
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	cfg := discoverCfg()
	cfg.Timeout = 20 * time.Millisecond // 兼容字段，不再取消探测
	cfg.RatePerSec = 1000
	type outcome struct {
		res []DiscoveryResult
		err error
	}
	done := make(chan outcome, 1)
	go func() {
		res, err := DiscoverAssets(context.Background(), cfg,
			[]Asset{{ID: "a1", Target: "www.example.com"}}, probe)
		done <- outcome{res, err}
	}()
	<-started
	select {
	case got := <-done:
		close(release)
		t.Fatalf("Timeout 兼容字段不应提前结束探测: %+v err=%v", got.res, got.err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	select {
	case got := <-done:
		if got.err != nil || len(got.res) != 1 || got.res[0].Error != "" ||
			got.res[0].Attrs["service"] != "slow-but-allowed" {
			t.Fatalf("慢探测应按调用方自身生命周期完成: %+v err=%v", got.res, got.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("释放 probe 后 DiscoverAssets 未及时返回")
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
	// max 仅兼容保留，不再限制展开数量，/24 应完整返回 254 个主机。
	if wide, err := ExpandCIDRTargets("10.0.0.0/24", 10); err != nil || len(wide) != 254 {
		t.Fatalf("max 不应限制 CIDR 展开，期望 254 且无错，得 %d err=%v", len(wide), err)
	}
	if _, err := ExpandCIDRTargets("not-a-cidr", 0); err == nil {
		t.Fatal("无效 CIDR 应报错")
	}
}
