package main

import (
	"context"
	"encoding/base64"
	"io"
	"log"
	"net"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/next"
)

func TestMianshaTCPExchangeEchoThroughEndpoint(t *testing.T) {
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
		request, _ := io.ReadAll(conn)
		_, _ = conn.Write([]byte("ECHO:" + string(request)))
	}()
	request := []byte("hello over endpoint")
	res := executeMianshaCommand(context.Background(), next.MianshaCommand{
		ID: "tcp-echo", Action: "tcp_exchange", Target: ln.Addr().String(),
		DataBase64: base64.StdEncoding.EncodeToString(request), MaxBytes: 1024, TimeoutSec: 2,
	})
	if !res.OK || res.Error != "" {
		t.Fatalf("tcp exchange failed: %+v", res)
	}
	response, err := base64.StdEncoding.DecodeString(res.DataBase64)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "ECHO:hello over endpoint" {
		t.Fatalf("unexpected echoed response %q", response)
	}
	if !strings.Contains(res.Output, "sent=19 received=24 end=eof") {
		t.Fatalf("unexpected exchange summary %q", res.Output)
	}
}

func TestMianshaTCPExchangeCapsResponse(t *testing.T) {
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
		_, _ = conn.Write([]byte(strings.Repeat("A", 4096)))
	}()
	res := executeMianshaCommand(context.Background(), next.MianshaCommand{
		ID: "tcp-cap", Action: "tcp_exchange", Target: ln.Addr().String(), MaxBytes: 24, TimeoutSec: 2,
	})
	if !res.OK || res.Error != "" {
		t.Fatalf("capped tcp exchange failed: %+v", res)
	}
	response, _ := base64.StdEncoding.DecodeString(res.DataBase64)
	if len(response) != 24 || string(response) != strings.Repeat("A", 24) {
		t.Fatalf("response was not capped at 24 bytes: len=%d", len(response))
	}
	if !strings.Contains(res.Output, "sent=0 received=24 end=max_bytes") {
		t.Fatalf("cap was not reported: %q", res.Output)
	}
}

func TestMianshaTCPExchangeKeepsPartialBytesAtDeadline(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	release := make(chan struct{})
	defer close(release)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("+PONG\r\n"))
		<-release
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancel()
	response, summary, err := exchangeMianshaTCP(ctx, ln.Addr().String(), []byte("*1\r\n$4\r\nPING\r\n"), 1024)
	if err != nil {
		t.Fatalf("partial response at deadline should be retained: %v", err)
	}
	if string(response) != "+PONG\r\n" || !strings.Contains(summary, "received=7 end=deadline") {
		t.Fatalf("unexpected partial exchange: response=%q summary=%q", response, summary)
	}
}

func TestMianshaTCPExchangeRejectsOversizedRequest(t *testing.T) {
	res := executeMianshaCommand(context.Background(), next.MianshaCommand{
		ID: "tcp-too-large", Action: "tcp_exchange", Target: "127.0.0.1:1",
		DataBase64: base64.StdEncoding.EncodeToString(make([]byte, (32<<10)+1)), TimeoutSec: 1,
	})
	if res.OK || !strings.Contains(res.Error, "exceeds") {
		t.Fatalf("oversized request was not rejected: %+v", res)
	}
}

func TestMianshaAgentPollsExecutesAndReportsTCPExchange(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				request, _ := io.ReadAll(conn)
				_, _ = conn.Write([]byte("ECHO:" + string(request)))
			}()
		}
	}()
	hub := next.NewMianshaHub()
	api := &next.MianshaAPI{Hub: hub, EnrollToken: "tcp-enroll-token"}
	srv := httptest.NewServer(api.AgentHandler())
	defer srv.Close()
	cfg := agentConfig{
		Server: srv.URL, EnrollToken: "tcp-enroll-token", Name: "tcp-agent",
		StatePath: filepath.Join(t.TempDir(), "agent.json"), Once: true,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := runMianshaAgent(ctx, cfg, log.New(io.Discard, "", 0)); err != nil {
		t.Fatalf("enroll agent: %v", err)
	}
	agents := hub.ListAgents()
	if len(agents) != 1 {
		t.Fatalf("agent did not enroll: %+v", agents)
	}
	request := []byte("pivot-over-real-agent-poll")
	enqueued, err := hub.Enqueue(agents[0].ID, next.MianshaCommand{
		Action: "tcp_exchange", TaskID: "pivot-task", Target: echo.Addr().String(),
		DataBase64: base64.StdEncoding.EncodeToString(request), MaxBytes: 1024, TimeoutSec: 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := runMianshaAgent(ctx, cfg, log.New(io.Discard, "", 0)); err != nil {
		t.Fatalf("agent poll failed: %v", err)
	}
	results, err := hub.Results(agents[0].ID)
	if err != nil || len(results) != 1 {
		t.Fatalf("results=%+v err=%v", results, err)
	}
	result := results[0]
	if result.CommandID != enqueued.ID || !result.OK || result.Error != "" {
		t.Fatalf("unexpected endpoint receipt: %+v", result)
	}
	response, err := base64.StdEncoding.DecodeString(result.DataBase64)
	if err != nil {
		t.Fatal(err)
	}
	if string(response) != "ECHO:pivot-over-real-agent-poll" {
		t.Fatalf("unexpected endpoint response %q", response)
	}
}
