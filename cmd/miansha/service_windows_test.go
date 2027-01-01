//go:build windows

package main

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

func TestMianshaWindowsServiceStopsPollingGracefully(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/miansha/agent/poll" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"commands":[]}`)
	}))
	defer server.Close()

	statePath := filepath.Join(t.TempDir(), "agent.json")
	if err := saveAgentState(statePath, agentState{
		Server:     server.URL,
		AgentID:    "agent-service-test",
		AgentToken: "token",
	}); err != nil {
		t.Fatal(err)
	}
	handler := &mianshaWindowsService{
		cfg: agentConfig{
			Server:    server.URL,
			Name:      "service-test",
			StatePath: statePath,
			Interval:  500 * time.Millisecond,
		},
		logger: log.New(io.Discard, "", 0),
	}
	changes := make(chan svc.Status, 4)
	requests := make(chan svc.ChangeRequest, 1)
	type exit struct {
		serviceSpecific bool
		code            uint32
	}
	exited := make(chan exit, 1)
	go func() {
		serviceSpecific, code := handler.Execute(nil, requests, changes)
		exited <- exit{serviceSpecific, code}
	}()

	waitForState := func(want svc.State) {
		t.Helper()
		timeout := time.After(3 * time.Second)
		for {
			select {
			case status := <-changes:
				if status.State == want {
					return
				}
			case <-timeout:
				t.Fatalf("service did not report state %v", want)
			}
		}
	}
	waitForState(svc.Running)
	requests <- svc.ChangeRequest{Cmd: svc.Stop}
	waitForState(svc.StopPending)
	select {
	case result := <-exited:
		if result.serviceSpecific || result.code != 0 {
			t.Fatalf("graceful stop returned serviceSpecific=%v code=%d", result.serviceSpecific, result.code)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("service handler did not return after stop")
	}
}
