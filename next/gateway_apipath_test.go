package next

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestGatewayAPIPathOnlyOverrideIsAppliedByBuildLLMStack(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}],"usage":{"prompt_tokens":10,"completion_tokens":5}}`))
	}))
	defer upstream.Close()
	cfg := LLMConfig{
		Providers: []ProviderEntry{{Name: "p1", Kind: "openai", BaseURL: upstream.URL, Gateway: "gw1", Enabled: true}},
		// Only APIPath is overridden: BaseURL and AuthEnv intentionally stay empty.
		Gateways: []GatewayEntry{{Name: "gw1", Kind: "relay", APIPath: "/custom/relay/chat", Enabled: true}},
		Models: []ModelEntry{{ID: "m1", Provider: "p1", UpstreamModel: "m1", Gateway: "gw1",
			Capabilities: []string{"chat"}, Enabled: true}},
		DefaultModel: "m1",
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("test config should be valid: %v", err)
	}
	stack, err := BuildLLMStack(cfg, NewUsageTracker(), nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := stack.AgentClient(AgentAdvisor).Complete(context.Background(), Request{
		Messages: []Message{{Role: RoleUser, Content: "hi"}},
	})
	if err != nil || resp.Text != "ok" {
		t.Fatalf("request through APIPath-only gateway failed: %v %+v", err, resp)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(paths) != 1 || paths[0] != "/custom/relay/chat" {
		t.Fatalf("gateway APIPath override was ignored, request paths=%v", paths)
	}
	if stack.Gateways["gw1"].Requests != 1 {
		t.Fatalf("gateway runtime did not observe the request: %+v", stack.Gateways["gw1"])
	}
}
