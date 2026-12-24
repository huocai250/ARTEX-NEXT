package server

import "testing"

func TestDeriveTargetsFromText(t *testing.T) {
	s := &Server{}
	hosts, cidrs, targets := s.deriveTargetsFromText(
		"对 https://Example.com:8443/login 和 10.0.0.5:8080、192.168.1.0/24、api.test.cn 做授权测试，重复 example.com")
	if len(hosts) != 3 || hosts[0] != "example.com" || hosts[1] != "10.0.0.5" || hosts[2] != "api.test.cn" {
		t.Fatalf("hosts=%v", hosts)
	}
	if len(cidrs) != 1 || cidrs[0] != "192.168.1.0/24" {
		t.Fatalf("cidrs=%v", cidrs)
	}
	if len(targets) != 4 {
		t.Fatalf("targets=%v", targets)
	}
	if h, c, tg := s.deriveTargetsFromText("没有任何目标"); len(h)+len(c)+len(tg) != 0 {
		t.Fatalf("empty expected, got %v %v %v", h, c, tg)
	}
}
