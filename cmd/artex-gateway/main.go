// Command artex-gateway runs the dedicated transparent proxy gateway for ARTEX
// sandbox containers (#218 Phase 3). Only this lightweight container holds
// CAP_NET_ADMIN; sandbox containers remain non-root with CapDrop: ALL.
//
// In default TUN mode (ARTEX_GATEWAY_MODE=tun), all non-sandbox-subnet traffic
// from artex-sandbox is policy-routed into artex-tun0 and processed by gVisor
// netstack with deferred TCP handshakes so nmap/nc observe accurate open,
// closed (RST), and filtered (timeout) port states with zero false positives.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/config"
	"github.com/Autumn-27/artex/traffic"
)

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

// envInt 整数配置：缺省用 def；填了无效值用 def 并警告（不静默）。
func envInt(key string, def int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil {
		config.WarnInvalidEnv(key, raw, fmt.Sprintf("默认值 %d", def))
		return def
	}
	return n
}

// envPort 端口配置：1..65535，超出/无效用 def 并警告。
func envPort(key string, def int) int {
	n := envInt(key, def)
	if n < 1 || n > 65535 {
		config.WarnInvalidEnv(key, strings.TrimSpace(os.Getenv(key)), fmt.Sprintf("默认值 %d", def))
		return def
	}
	return n
}

// envBool 统一布尔方言（on/true/1/yes、off/false/0/no）：
// 此前 =on 静默不应用 iptables、垃圾值静默变 false。
func envBool(key string, def bool) bool {
	return config.BoolFromEnv(key, def)
}

type eventBuffer struct {
	mu          sync.Mutex
	netFlows    []traffic.NetFlowRecord
	dnsQueries  []traffic.DNSQueryRecord
	blockEvents []traffic.EgressBlockEvent
}

func (b *eventBuffer) addFlow(r traffic.NetFlowRecord) {
	b.mu.Lock()
	if len(b.netFlows) < 2048 {
		b.netFlows = append(b.netFlows, r)
	}
	b.mu.Unlock()
}

func (b *eventBuffer) addDNS(r traffic.DNSQueryRecord) {
	b.mu.Lock()
	if len(b.dnsQueries) < 2048 {
		b.dnsQueries = append(b.dnsQueries, r)
	}
	b.mu.Unlock()
}

func (b *eventBuffer) addBlock(ev traffic.EgressBlockEvent) {
	b.mu.Lock()
	if len(b.blockEvents) < 512 {
		b.blockEvents = append(b.blockEvents, ev)
	}
	b.mu.Unlock()
}

func (b *eventBuffer) drain(gatewayID string) (traffic.GatewayEventBatch, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.netFlows) == 0 && len(b.dnsQueries) == 0 && len(b.blockEvents) == 0 {
		return traffic.GatewayEventBatch{}, false
	}
	batch := traffic.GatewayEventBatch{
		GatewayID:   gatewayID,
		NetFlows:    b.netFlows,
		DNSQueries:  b.dnsQueries,
		BlockEvents: b.blockEvents,
	}
	b.netFlows = nil
	b.dnsQueries = nil
	b.blockEvents = nil
	return batch, true
}

func main() {
	controlURL := strings.TrimRight(envStr("ARTEX_GATEWAY_CONTROL_URL", "http://127.0.0.1:8787"), "/")
	mitmAddr := envStr("ARTEX_GATEWAY_MITM_ADDR", "127.0.0.1:8788")
	token := envStr("ARTEX_GATEWAY_TOKEN", "")
	subnet := envStr("ARTEX_SANDBOX_SUBNET", "172.30.0.0/16")
	gatewayIP := envStr("ARTEX_SANDBOX_GATEWAY", "172.30.0.1")
	mode := strings.ToLower(envStr("ARTEX_GATEWAY_MODE", "tun"))
	if mode != "tun" && mode != "redirect" {
		config.WarnInvalidEnv("ARTEX_GATEWAY_MODE", mode, "redirect 模式（有效值 tun|redirect）")
		mode = "redirect"
	}
	tcpPort := envPort("ARTEX_GATEWAY_TCP_PORT", 15001)
	udpPort := envPort("ARTEX_GATEWAY_UDP_PORT", 15002)
	dnsPort := envPort("ARTEX_GATEWAY_DNS_PORT", 15053)
	proxyPort := envPort("ARTEX_GATEWAY_MITM_PORT", 8788)
	adminPort := envPort("ARTEX_GATEWAY_ADMIN_PORT", 8787)
	dialTimeoutSec := envInt("ARTEX_GATEWAY_DIAL_TIMEOUT_S", 5)
	if dialTimeoutSec <= 0 {
		config.WarnInvalidEnv("ARTEX_GATEWAY_DIAL_TIMEOUT_S", strings.TrimSpace(os.Getenv("ARTEX_GATEWAY_DIAL_TIMEOUT_S")), "默认值 5")
		dialTimeoutSec = 5
	}
	var blockedCIDRsMu sync.Mutex
	blockedCIDRs := parseBlockedCIDRList(envStr("ARTEX_INTERNAL_SUBNET", ""), subnet)
	var (
		gw              *traffic.TransparentGateway
		netstackGW      *traffic.NetstackGateway
		iptCfg          iptablesConfig
		tunModeActive   bool
		iptablesApplied bool
	)
	applyRules := envBool("ARTEX_GATEWAY_APPLY_IPTABLES", runtime.GOOS == "linux")
	gatewayID, _ := os.Hostname()
	if gatewayID == "" {
		gatewayID = "artex-gateway"
	}

	buf := &eventBuffer{}
	state := traffic.NewRemotePolicyState(token, buf.addFlow, buf.addDNS, buf.addBlock)
	// 真实状态（回报控制面+启动汇总日志）：策略是否同步成功、
	// iptables 是否真应用、事件丢弃计数。心跳本身不证明管控生效。
	var policySynced atomic.Bool
	var eventsDropped atomic.Int64

	httpClient := &http.Client{Timeout: 5 * time.Second}
	syncPolicy := func() {
		// 随策略拉取回报真实状态，控制面据此标 degraded，
		// 不再仅凭心跳判定出口已管控。
		statusQ := fmt.Sprintf("&mode=%s&policy_synced=%v&apply_iptables=%v&iptables_applied=%v&events_dropped=%d",
			mode, policySynced.Load(), applyRules, iptablesApplied, eventsDropped.Load())
		req, err := http.NewRequest(http.MethodGet, controlURL+"/api/internal/gateway/policy?gateway_id="+gatewayID+statusQ, nil)
		if err != nil {
			log.Printf("[gateway] policy request build failed: %v", err)
			return
		}
		if token != "" {
			req.Header.Set("X-Artex-Gateway-Token", token)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			log.Printf("[gateway] policy sync failed: %v", err)
			return
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			log.Printf("[gateway] policy sync HTTP %d", resp.StatusCode)
			return
		}
		var snap traffic.GatewayPolicySnapshot
		if err := json.NewDecoder(resp.Body).Decode(&snap); err != nil {
			log.Printf("[gateway] policy decode failed: %v", err)
			return
		}
		state.Apply(snap)
		policySynced.Store(true)
		if snap.SSRF != nil && len(snap.SSRF.BlockedCIDRs) > 0 {
			next := normalizeBlockedCIDRs(snap.SSRF.BlockedCIDRs, subnet)
			blockedCIDRsMu.Lock()
			changed := !slices.Equal(blockedCIDRs, next)
			if changed {
				blockedCIDRs = next
				iptCfg.BlockedCIDRs = append([]string(nil), next...)
			}
			applied := iptablesApplied
			cfgCopy := iptCfg
			blockedCIDRsMu.Unlock()
			if changed && applied && applyRules {
				ensureFwdBlockedCIDRs(cfgCopy)
			}
		}
	}

	flushEvents := func() {
		batch, ok := buf.drain(gatewayID)
		if !ok {
			return
		}
		dropped := len(batch.NetFlows) + len(batch.DNSQueries) + len(batch.BlockEvents)
		payload, err := json.Marshal(batch)
		if err != nil {
			eventsDropped.Add(int64(dropped))
			log.Printf("[gateway] flush events marshal failed, dropped %d events (total dropped %d): %v", dropped, eventsDropped.Load(), err)
			return
		}
		req, err := http.NewRequest(http.MethodPost, controlURL+"/api/internal/gateway/events", bytes.NewReader(payload))
		if err != nil {
			eventsDropped.Add(int64(dropped))
			log.Printf("[gateway] flush events request build failed, dropped %d events (total dropped %d): %v", dropped, eventsDropped.Load(), err)
			return
		}
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("X-Artex-Gateway-Token", token)
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			eventsDropped.Add(int64(dropped))
			log.Printf("[gateway] flush events failed, dropped %d events (total dropped %d): %v", dropped, eventsDropped.Load(), err)
			return
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			eventsDropped.Add(int64(dropped))
			log.Printf("[gateway] flush events HTTP %d, dropped %d events (total dropped %d)", resp.StatusCode, dropped, eventsDropped.Load())
		}
	}

	// Initial policy fetch (best effort; retries continuously in background).
	syncPolicy()

	if mode == "tun" && runtime.GOOS == "linux" {
		tunDev, tunErr := openTUN(tunDeviceName)
		if tunErr != nil {
			log.Printf("[gateway] warn: open TUN failed (%v); falling back to iptables REDIRECT mode", tunErr)
			mode = "redirect"
		} else {
			ns, nsErr := traffic.NewNetstackGateway(tunDev, traffic.NetstackConfig{
				MITMProxyAddr:  mitmAddr,
				DialTimeout:    time.Duration(dialTimeoutSec) * time.Second,
				AllowedSrcCIDR: subnet,
				DeniedSrcIPs:   []string{gatewayIP},
			}, state)
			if nsErr != nil {
				_ = tunDev.Close()
				log.Fatalf("[gateway] init netstack failed: %v", nsErr)
			}
			netstackGW = ns
			tunModeActive = true

			// Also listen on DNS port (:15053) for bridge-gateway DNS queries (172.30.0.1:53).
			gw = traffic.NewTransparentGateway(traffic.TransparentConfig{
				DNSAddr:       fmt.Sprintf("0.0.0.0:%d", dnsPort),
				MITMProxyAddr: mitmAddr,
			}, state)
			if err := gw.Start(); err != nil {
				_ = netstackGW.Close()
				log.Fatalf("[gateway] start dns listener failed: %v", err)
			}
			log.Printf("[gateway] mode=tun listeners started (gVisor netstack; iptables/routing not yet applied) tun=%s dns=:%d mitm=%s control=%s",
				tunDeviceName, dnsPort, mitmAddr, controlURL)
		}
	}

	if !tunModeActive {
		gw = traffic.NewTransparentGateway(traffic.TransparentConfig{
			TCPAddr:       fmt.Sprintf("0.0.0.0:%d", tcpPort),
			DNSAddr:       fmt.Sprintf("0.0.0.0:%d", dnsPort),
			UDPAddr:       fmt.Sprintf("0.0.0.0:%d", udpPort),
			MITMProxyAddr: mitmAddr,
			DialTimeout:   time.Duration(dialTimeoutSec) * time.Second,
		}, state)
		if err := gw.Start(); err != nil {
			log.Fatalf("[gateway] start failed: %v", err)
		}
		log.Printf("[gateway] mode=redirect listeners started (iptables not yet applied) tcp=:%d dns=:%d udp=:%d mitm=%s control=%s",
			tcpPort, dnsPort, udpPort, mitmAddr, controlURL)
	}

	if applyRules {
		blockedCIDRsMu.Lock()
		initBlocked := append([]string(nil), blockedCIDRs...)
		blockedCIDRsMu.Unlock()
		iptCfg = iptablesConfig{
			Subnet:       subnet,
			GatewayIP:    gatewayIP,
			TCPPort:      tcpPort,
			UDPPort:      udpPort,
			DNSPort:      dnsPort,
			ProxyPort:    proxyPort,
			AdminPort:    adminPort,
			BlockedCIDRs: initBlocked,
		}
		br, err := discoverSandboxBridge(subnet, gatewayIP, 30*time.Second)
		if err != nil {
			log.Printf("[gateway] warn: %v (listeners running; check ARTEX_SANDBOX_SUBNET)", err)
		} else {
			iptCfg.BridgeName = br
			if tunModeActive {
				if err := applyTunRouting(iptCfg); err != nil {
					log.Printf("[gateway] warn: apply TUN routing failed: %v", err)
				} else {
					iptablesApplied = true
				}
			} else {
				if err := applyIPTables(iptCfg); err != nil {
					log.Printf("[gateway] warn: apply iptables failed: %v", err)
				} else {
					iptablesApplied = true
				}
			}
		}
	}
	// 启动状态汇总：策略未同步/iptables 未应用时明确 degraded，
	// 不宣称 mode active 即已管控。
	log.Printf("[gateway] status: mode=%s policy_synced=%v apply_iptables=%v iptables_applied=%v degraded=%v",
		mode, policySynced.Load(), applyRules, iptablesApplied,
		!policySynced.Load() || (applyRules && !iptablesApplied))
	// Start netstack TUN packet pumps AFTER applyTunRouting brings artex-tun0 UP.
	if netstackGW != nil {
		netstackGW.Start()
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	policyTicker := time.NewTicker(2 * time.Second)
	flushTicker := time.NewTicker(500 * time.Millisecond)
	routeTicker := time.NewTicker(15 * time.Second)
	defer policyTicker.Stop()
	defer flushTicker.Stop()
	defer routeTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Println("[gateway] shutting down...")
			if iptablesApplied {
				if tunModeActive {
					cleanupTunRouting(iptCfg)
				} else {
					cleanupIPTables(iptCfg)
				}
			}
			if netstackGW != nil {
				_ = netstackGW.Close()
			}
			if gw != nil {
				_ = gw.Close()
			}
			flushEvents()
			return
		case <-policyTicker.C:
			syncPolicy()
		case <-flushTicker.C:
			flushEvents()
		case <-routeTicker.C:
			if applyRules && tunModeActive {
				if reconcileTunRouting(&iptCfg) {
					iptablesApplied = true
				}
			}
		}
	}
}

func parseBlockedCIDRList(raw, sandboxSubnet string) []string {
	var parts []string
	for _, p := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	}) {
		parts = append(parts, p)
	}
	return normalizeBlockedCIDRs(parts, sandboxSubnet)
}

func normalizeBlockedCIDRs(raw []string, sandboxSubnet string) []string {
	sandboxNorm := ""
	if _, sn, err := net.ParseCIDR(strings.TrimSpace(sandboxSubnet)); err == nil {
		sandboxNorm = sn.String()
	}
	seen := map[string]struct{}{}
	var out []string
	for _, s := range raw {
		_, n, err := net.ParseCIDR(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		norm := n.String()
		if norm == sandboxNorm {
			continue
		}
		if _, ok := seen[norm]; !ok {
			seen[norm] = struct{}{}
			out = append(out, norm)
		}
	}
	sort.Strings(out)
	return out
}
