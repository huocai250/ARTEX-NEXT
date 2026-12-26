package main

import (
	"slices"
	"testing"
)

func TestNormalizeBlockedCIDRsExcludesSandboxAndDeduplicates(t *testing.T) {
	got := normalizeBlockedCIDRs(
		[]string{"172.30.0.0/16", "172.19.0.4/16", "172.19.0.0/16", "invalid", "10.20.0.1/24"},
		"172.30.0.0/16",
	)
	want := []string{"10.20.0.0/24", "172.19.0.0/16"}
	if !slices.Equal(got, want) {
		t.Fatalf("normalizeBlockedCIDRs = %v, want %v", got, want)
	}

	parsed := parseBlockedCIDRList("172.19.0.0/16, 172.30.0.0/16 ; 172.20.0.0/16", "172.30.0.0/16")
	wantParsed := []string{"172.19.0.0/16", "172.20.0.0/16"}
	if !slices.Equal(parsed, wantParsed) {
		t.Fatalf("parseBlockedCIDRList = %v, want %v", parsed, wantParsed)
	}
}

// 审计第三批 39/40：gateway 布尔方言与端口校验。
func TestGatewayEnvParsing(t *testing.T) {
	t.Setenv("ARTEX_GATEWAY_APPLY_IPTABLES", "on")
	if !envBool("ARTEX_GATEWAY_APPLY_IPTABLES", false) {
		t.Fatal("=on 应为 true（此前静默不应用 iptables）")
	}
	t.Setenv("ARTEX_GATEWAY_APPLY_IPTABLES", "off")
	if envBool("ARTEX_GATEWAY_APPLY_IPTABLES", true) {
		t.Fatal("=off 应为 false")
	}
	t.Setenv("ARTEX_GATEWAY_TCP_PORT", "99999")
	if envPort("ARTEX_GATEWAY_TCP_PORT", 15001) != 15001 {
		t.Fatal("超范围端口应回默认")
	}
	t.Setenv("ARTEX_GATEWAY_TCP_PORT", "abc")
	if envPort("ARTEX_GATEWAY_TCP_PORT", 15001) != 15001 {
		t.Fatal("非数字端口应回默认")
	}
	t.Setenv("ARTEX_GATEWAY_TCP_PORT", "15009")
	if envPort("ARTEX_GATEWAY_TCP_PORT", 15001) != 15009 {
		t.Fatal("合法端口应生效")
	}
}
