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

func TestDeriveTargetsFromTextRejectsListNoise(t *testing.T) {
	s := &Server{}
	hosts, cidrs, targets := s.deriveTargetsFromText(
		"1. 明确忽略：4.CSRF漏洞、12.CORS、15.pdfxss、16.URL\n2. 授权目标：https://www.a.edu.cn https://www.b.edu.cn")
	if len(hosts) != 2 || hosts[0] != "www.a.edu.cn" || hosts[1] != "www.b.edu.cn" {
		t.Fatalf("hosts=%v", hosts)
	}
	if len(cidrs) != 0 || len(targets) != 2 {
		t.Fatalf("cidrs=%v targets=%v", cidrs, targets)
	}
	if h, c, tg := s.deriveTargetsFromText("明确忽略 4.CSRF漏洞 12.CORS 15.pdfxss 16.URL"); len(h)+len(c)+len(tg) != 0 {
		t.Fatalf("list noise must not become targets, got %v %v %v", h, c, tg)
	}
}
