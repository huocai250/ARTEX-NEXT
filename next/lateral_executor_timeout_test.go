package next

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"
)

func TestLateralValidationDoesNotWaitForeverForSilentBanner(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		// 已连接但暂不发送横幅：模拟等待客户端先发 HTTP 请求等协议。
		_, _ = conn.Read(make([]byte, 1))
	}()

	target := ln.Addr().String()
	scope := Scope{Hosts: []string{"127.0.0.1"}}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	type result struct {
		res *LateralValidationResult
		err error
	}
	done := make(chan result, 1)
	go func() {
		res, err := DefaultLateralExecutor(ctx, LateralValidationPlan{Target: target, Scope: scope})
		done <- result{res, err}
	}()
	select {
	case out := <-done:
		if out.err != nil {
			t.Fatal(out.err)
		}
		if out.res.Status != "validated" || !strings.Contains(strings.Join(out.res.EvidenceRefs, " "), "tcp "+target+" 可达") {
			t.Fatalf("silent service should be reachable without a banner: %+v", out.res)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("TCP reachability validation is still waiting for a service banner")
	}
}
