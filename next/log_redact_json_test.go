package next

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"
)

func TestRedactQuotedAndJSONCredentialFields(t *testing.T) {
	in := `{"password":"hunter2","access_token": "tok_live_abc123","nested":{"api_key":"key_secret_987"},"note":"ok"} ` +
		`{'secret': 'single-quoted-value'} client_secret=form-value`
	out := Redact(in)
	for _, leaked := range []string{"hunter2", "tok_live_abc123", "key_secret_987", "single-quoted-value", "form-value"} {
		if strings.Contains(out, leaked) {
			t.Fatalf("quoted credential %q leaked: %s", leaked, out)
		}
	}
	for _, preserved := range []string{`"password":"***"`, `"access_token": "***"`, `"api_key":"***"`, `'secret': '***'`, `client_secret=***`, `"note":"ok"`} {
		if !strings.Contains(out, preserved) {
			t.Fatalf("redaction changed the field structure, want %q in: %s", preserved, out)
		}
	}
}

func TestLoggerRedactsCredentialsInQuotedAttributesAndMessages(t *testing.T) {
	var buf bytes.Buffer
	l := &Logger{inner: slog.New(slog.NewJSONHandler(&buf, nil))}
	l.Error(context.Background(), `upstream rejected {"password":"hunter2"}`, "response", `{"access_token":"tok_live_abc123"}`)
	logged := buf.String()
	for _, leaked := range []string{"hunter2", "tok_live_abc123"} {
		if strings.Contains(logged, leaked) {
			t.Fatalf("credential %q leaked into structured log: %s", leaked, logged)
		}
	}
	if !strings.Contains(logged, "***") {
		t.Fatalf("expected redaction marker in log: %s", logged)
	}
}
