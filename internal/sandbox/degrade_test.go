package sandbox

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestDegradeToLocalNoDocker(t *testing.T) {
	mgr, err := New(Config{Mode: ModeDocker, DockerHost: "unix:///nonexistent/docker.sock"})
	if err != nil {
		t.Fatal(err)
	}
	if !mgr.Enabled() {
		t.Fatal("docker mode should start enabled")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if err := mgr.PingDocker(ctx); err == nil {
		t.Fatal("ping to missing socket should fail")
	} else if !IsDockerUnavailableError(err) {
		t.Fatalf("ping error should classify docker-unavailable: %v", err)
	}
	if !mgr.DegradeToLocal() {
		t.Fatal("degrade should switch")
	}
	if mgr.Enabled() || mgr.Config().Mode != ModeLocal {
		t.Fatal("after degrade must be local/disabled")
	}
	if mgr.DegradeToLocal() {
		t.Fatal("second degrade is no-op")
	}
	if err := mgr.PingDocker(ctx); err != nil {
		t.Fatalf("local ping should be nil: %v", err)
	}
}

func TestIsDockerUnavailableError(t *testing.T) {
	yes := errors.New(`inspect sandbox container artex-sbx-x: Get "http://docker/v1.44/containers/x/json": dial unix /var/run/docker.sock: connect: A socket operation encountered a dead network.`)
	if !IsDockerUnavailableError(yes) {
		t.Fatal("screenshot error must classify")
	}
	if IsDockerUnavailableError(errors.New("image pull denied")) || IsDockerUnavailableError(nil) {
		t.Fatal("unrelated/nil must not classify")
	}
}
