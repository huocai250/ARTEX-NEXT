package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/next"
)

func decodeScanReport(t *testing.T, raw string) mianshaScanReport {
	t.Helper()
	var report mianshaScanReport
	if err := json.Unmarshal([]byte(raw), &report); err != nil {
		t.Fatalf("invalid scan JSON %q: %v", raw, err)
	}
	return report
}

func TestMianshaTCPScanFindsReachablePortAndClosesWithoutSending(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	openPort := listener.Addr().(*net.TCPAddr).Port
	readDone := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			readDone <- err
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		var buf [1]byte
		n, err := conn.Read(buf[:])
		if n != 0 || err == nil || (!errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed)) {
			readDone <- fmt.Errorf("scan wrote application data or left socket open: n=%d err=%v", n, err)
			return
		}
		readDone <- nil
	}()

	closedListener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := closedListener.Addr().(*net.TCPAddr).Port
	if err := closedListener.Close(); err != nil {
		t.Fatal(err)
	}
	raw, err := scanMianshaTCP(context.Background(), "127.0.0.1", fmt.Sprintf("%d,%d,%d", closedPort, openPort, closedPort), time.Second)
	if err != nil {
		t.Fatalf("local scan failed: %v report=%s", err, raw)
	}
	report := decodeScanReport(t, raw)
	if !report.Complete || report.Probed != 2 || report.Requested != 2 || report.Target != "127.0.0.1" {
		t.Fatalf("unexpected scan completion: %+v", report)
	}
	if len(report.Open) != 1 || report.Open[0] != openPort || len(report.Closed) != 1 || report.Closed[0] != closedPort {
		t.Fatalf("unexpected port classification: %+v", report)
	}
	if len(report.Filtered) != 0 || len(report.Errors) != 0 || report.DialTimeoutMS != 1000 {
		t.Fatalf("unexpected scan metadata: %+v", report)
	}
	select {
	case err := <-readDone:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("scan did not close its reachability connection")
	}
}

func TestMianshaTCPScanClassifiesTimeoutAndNetworkError(t *testing.T) {
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(address)
		switch port {
		case "81":
			// Wait for the per-probe timeout, then report its context deadline.
			<-ctx.Done()
			return nil, ctx.Err()
		case "82":
			return nil, errors.New("fixture network unreachable")
		default:
			return nil, errors.New("fixture unexpected probe")
		}
	}
	raw, err := scanMianshaTCPWithDial(context.Background(), "fileserver.corp.local", "82,81", 35*time.Millisecond, dial)
	if err != nil {
		t.Fatalf("per-port outcomes should still complete the scan: %v report=%s", err, raw)
	}
	report := decodeScanReport(t, raw)
	if !report.Complete || report.Probed != 2 || len(report.Filtered) != 1 || report.Filtered[0] != 81 {
		t.Fatalf("per-port timeout was not reported as filtered: %+v", report)
	}
	if len(report.Errors) != 1 || report.Errors[0].Port != 82 || !strings.Contains(report.Errors[0].Error, "network unreachable") {
		t.Fatalf("unexpected per-port network error: %+v", report)
	}
	if len(report.Open) != 0 || len(report.Closed) != 0 {
		t.Fatalf("failed dials must not be reported reachable or closed: %+v", report)
	}
}

func TestMianshaTCPScanTimeoutReturnsOnlyCompletedFindings(t *testing.T) {
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(address)
		if port == "80" {
			client, peer := net.Pipe()
			defer peer.Close()
			return client, nil
		}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Millisecond)
	defer cancel()
	raw, err := scanMianshaTCPWithDial(ctx, "10.20.30.40", "80,81,82,83", time.Second, dial)
	if err == nil || !strings.Contains(err.Error(), "tcp scan incomplete") {
		t.Fatalf("overall timeout should be an incomplete scan error, got %v", err)
	}
	report := decodeScanReport(t, raw)
	if report.Complete || len(report.Open) != 1 || report.Open[0] != 80 || report.Probed != 1 || report.Requested != 4 {
		t.Fatalf("overall timeout must preserve only open findings: %+v", report)
	}
	if len(report.Closed) != 0 || len(report.Filtered) != 0 || len(report.Errors) != 0 {
		t.Fatalf("ports interrupted by overall timeout were misclassified: %+v", report)
	}
}

func TestMianshaExecuteTCPScanReturnsBoundedReport(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	res := executeMianshaCommand(context.Background(), next.MianshaCommand{
		ID: "scan-fixture", Action: "tcp_scan", Target: " [::ffff:127.0.0.1] ", Ports: strconv.Itoa(port), TimeoutSec: 3,
	})
	if !res.OK || res.Error != "" || res.DataBase64 != "" {
		t.Fatalf("scan command did not complete as data-only receipt: %+v", res)
	}
	report := decodeScanReport(t, res.Output)
	if !report.Complete || report.Target != "127.0.0.1" || len(report.Open) != 1 || report.Open[0] != port {
		t.Fatalf("executor returned wrong scan result: %+v", report)
	}
}
