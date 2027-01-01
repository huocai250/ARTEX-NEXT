package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Autumn-27/artex/next"
)

func TestAutoPipelineShutdownCancelsAndReapsRuns(t *testing.T) {
	s := &Server{ctx: context.Background(), nextSys: &nextSystem{}}
	ctx, run, ok := s.beginAutoPipeline(context.Background(), 101)
	if !ok || run == nil {
		t.Fatal("pipeline should register before shutdown")
	}
	owned := make(chan struct{})
	go func() {
		<-ctx.Done()
		s.finishAutoPipeline(101, run, autoPipelineStatus{Status: "cancelled", StopReason: "test"})
		close(owned)
	}()

	finished := make(chan struct{})
	go func() {
		s.stopAutoPipelines(2 * time.Second)
		close(finished)
	}()
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("shutdown did not await the owner goroutine")
	}
	select {
	case <-owned:
	case <-time.After(time.Second):
		t.Fatal("owner goroutine was not released")
	}
	// A late terminal update must be harmless after shutdown already reaped it.
	s.finishAutoPipeline(101, run, autoPipelineStatus{Status: "done"})
	statuses := s.autoStatuses()
	if len(statuses) != 1 || statuses[0].Status != "cancelled" {
		t.Fatalf("unexpected status after shutdown: %+v", statuses)
	}
	lateCtx, lateRun, admitted := s.beginAutoPipeline(context.Background(), 102)
	if admitted || lateRun != nil || lateCtx.Err() == nil {
		t.Fatal("shutdown must refuse new work with a cancelled context")
	}
}

func TestRunLegacyPipelineHonorsCancelBeforeTaskLookup(t *testing.T) {
	// A cancelled server context is enough to stop dispatch without touching a
	// database whose task may already have been deleted during teardown.
	s := &Server{nextSys: &nextSystem{unified: &next.UnifiedTasks{}, coord: &next.Coordinator{}}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := s.runLegacyPipeline(ctx, 999); !errors.Is(err, context.Canceled) {
		t.Fatalf("want context.Canceled, got %v", err)
	}
}
