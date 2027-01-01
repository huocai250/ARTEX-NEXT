package notify

import (
	"strings"
	"testing"
)

// The escape-hatch variable is restart-applied in the environment settings
// center (and .env edits need a restart too), so the rejection hint must say
// so — otherwise operators set it and immediately retry into the same wall.
func TestLocalTargetRejectionHintMentionsRestart(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	err := validateHTTPURL("http://127.0.0.1:9000/hook")
	if err == nil {
		t.Fatal("expected local target rejection")
	}
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) || !strings.Contains(err.Error(), "重启") {
		t.Fatalf("hint must name the env var and the restart requirement: %v", err)
	}
	err = blockInternalDial("tcp", "127.0.0.1:9000", nil)
	if err == nil {
		t.Fatal("expected dial rejection")
	}
	if !strings.Contains(err.Error(), "重启") {
		t.Fatalf("dial hint must mention restart: %v", err)
	}
}
