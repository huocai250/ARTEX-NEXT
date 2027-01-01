package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/next"
)

const (
	mianshaScanWorkers        = 32
	mianshaScanDialTimeout    = 2 * time.Second
	mianshaScanMaxErrorDetail = 160
)

type mianshaScanDialFunc func(ctx context.Context, network, address string) (net.Conn, error)

type mianshaScanError struct {
	Port  int    `json:"port"`
	Error string `json:"error"`
}

type mianshaScanReport struct {
	Target        string             `json:"target"`
	Requested     int                `json:"requested"`
	Probed        int                `json:"probed"`
	Complete      bool               `json:"complete"`
	DialTimeoutMS int64              `json:"dial_timeout_ms"`
	Open          []int              `json:"open"`
	Closed        []int              `json:"closed"`
	Filtered      []int              `json:"filtered"`
	Errors        []mianshaScanError `json:"errors"`
}

// probeMianshaTCPPort opens a TCP connection only long enough for the connect
// result and closes it immediately. No application bytes are sent. An empty
// state means the overall command was interrupted, not that the port is closed.
func probeMianshaTCPPort(parent context.Context, host string, port int, wait time.Duration, dial mianshaScanDialFunc) (state, detail string) {
	ctx, cancel := context.WithTimeout(parent, wait)
	defer cancel()
	conn, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err == nil {
		_ = conn.Close()
		return "open", ""
	}
	if parent.Err() != nil {
		return "", ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "filtered", ""
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "filtered", ""
	}
	if errors.Is(err, syscall.ECONNREFUSED) || mianshaIsConnRefusedPlatform(err) {
		return "closed", ""
	}
	detail = err.Error()
	if len(detail) > mianshaScanMaxErrorDetail {
		detail = detail[:mianshaScanMaxErrorDetail]
	}
	return "error", detail
}

// scanMianshaTCP performs bounded concurrent reachability checks from the
// endpoint. The overall context is the command deadline. Per-port dial waits
// are shorter and never extend that deadline.
func scanMianshaTCP(parent context.Context, rawHost, portSpec string, perPort time.Duration) (string, error) {
	return scanMianshaTCPWithDial(parent, rawHost, portSpec, perPort, nil)
}

func scanMianshaTCPWithDial(parent context.Context, rawHost, portSpec string, perPort time.Duration, dial mianshaScanDialFunc) (string, error) {
	host, err := next.NormalizeMianshaScanHost(rawHost)
	if err != nil {
		return "", err
	}
	ports, err := next.ParseMianshaPortSpec(portSpec)
	if err != nil {
		return "", err
	}
	if perPort <= 0 {
		perPort = mianshaScanDialTimeout
	}
	if dial == nil {
		dial = func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, address)
		}
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	states := make([]string, len(ports))
	details := make([]string, len(ports))
	workers := mianshaScanWorkers
	if len(ports) < workers {
		workers = len(ports)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	for worker := 0; worker < workers; worker++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				if ctx.Err() != nil {
					return
				}
				states[index], details[index] = probeMianshaTCPPort(ctx, host, ports[index], perPort, dial)
			}
		}()
	}
feed:
	for index := range ports {
		select {
		case jobs <- index:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	report := mianshaScanReport{
		Target: host, Requested: len(ports), DialTimeoutMS: perPort.Milliseconds(),
		Open: []int{}, Closed: []int{}, Filtered: []int{}, Errors: []mianshaScanError{},
	}
	for index, port := range ports {
		switch states[index] {
		case "open":
			report.Open = append(report.Open, port)
			report.Probed++
		case "closed":
			report.Closed = append(report.Closed, port)
			report.Probed++
		case "filtered":
			report.Filtered = append(report.Filtered, port)
			report.Probed++
		case "error":
			report.Errors = append(report.Errors, mianshaScanError{Port: port, Error: details[index]})
			report.Probed++
		}
	}
	report.Complete = report.Probed == report.Requested
	raw, marshalErr := json.Marshal(report)
	if marshalErr != nil {
		return "", fmt.Errorf("encode tcp scan report: %w", marshalErr)
	}
	if !report.Complete {
		if parent.Err() != nil {
			return string(raw), fmt.Errorf("tcp scan incomplete: probed %d/%d ports before command ended: %w", report.Probed, report.Requested, parent.Err())
		}
		return string(raw), fmt.Errorf("tcp scan incomplete: probed %d/%d ports", report.Probed, report.Requested)
	}
	return string(raw), nil
}
