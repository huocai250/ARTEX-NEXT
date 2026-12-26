package main

import (
	"context"
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestShutdownContextPreservesNamedCause(t *testing.T) {
	signalCtx, signalCancel := context.WithCancel(context.Background())
	ctx, shutdown := shutdownContext(signalCtx)
	defer shutdown(nil)
	signalCancel()
	<-ctx.Done()
	if code, _, _, ok := agent.AbortReason(ctx); !ok || code != "shutdown" {
		t.Fatalf("code=%q ok=%v, want shutdown", code, ok)
	}
}

// 审计第三批 42：ARTEX_PORT 校验。
func TestValidPort(t *testing.T) {
	for _, ok := range []string{"1", "8787", "65535"} {
		if !validPort(ok) {
			t.Fatalf("%q 应有效", ok)
		}
	}
	for _, bad := range []string{"", "0", "65536", "abc", "-1", "87a7", " 8787", "999999"} {
		if validPort(bad) {
			t.Fatalf("%q 应无效", bad)
		}
	}
}
