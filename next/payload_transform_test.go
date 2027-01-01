package next

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"unicode/utf16"
)

func transformResult(t *testing.T, args map[string]any) map[string]any {
	t.Helper()
	raw, _, err := payloadTransformAdapter(context.Background(), args)
	if err != nil {
		t.Fatalf("payload_transform(%v): %v", args["technique"], err)
	}
	out, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("unexpected result type %T", raw)
	}
	return out
}

func TestPayloadTransformEncodingsRoundTrip(t *testing.T) {
	payload := "Write-Output '授权测试 ✓'"
	b64 := transformResult(t, map[string]any{"technique": "base64", "payload": payload})
	if b64["encoded_payload"] != base64.StdEncoding.EncodeToString([]byte(payload)) {
		t.Fatalf("base64 mismatch: %#v", b64)
	}
	asHex := transformResult(t, map[string]any{"technique": "hex", "payload": payload})
	if asHex["encoded_payload"] != hex.EncodeToString([]byte(payload)) {
		t.Fatalf("hex mismatch: %#v", asHex)
	}
	gz := transformResult(t, map[string]any{"technique": "gzip_base64", "payload": payload})
	compressed, err := base64.StdEncoding.DecodeString(gz["encoded_payload"].(string))
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if err := zr.Close(); err != nil {
		t.Fatal(err)
	}
	if string(plain) != payload {
		t.Fatalf("gzip round trip mismatch: %q", plain)
	}
	for _, tc := range []struct{ technique, key string }{{"xor_base64", "k3y!"}, {"powershell_xor", "k'ey"}, {"python_xor", "k3y!"}} {
		out := transformResult(t, map[string]any{"technique": tc.technique, "payload": payload, "key": tc.key})
		cipher, err := base64.StdEncoding.DecodeString(out["encoded_payload"].(string))
		if err != nil {
			t.Fatal(err)
		}
		if got := string(xorBytes(cipher, []byte(tc.key))); got != payload {
			t.Fatalf("%s round trip mismatch: %q", tc.technique, got)
		}
	}
}

func TestPayloadTransformPowerShellEncoded(t *testing.T) {
	payload := "Write-Output 'ok ✓'"
	out := transformResult(t, map[string]any{"technique": "powershell_encoded", "payload": payload})
	raw, err := base64.StdEncoding.DecodeString(out["encoded_payload"].(string))
	if err != nil {
		t.Fatal(err)
	}
	units := make([]uint16, len(raw)/2)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(raw[i*2:])
	}
	if got := string(utf16.Decode(units)); got != payload {
		t.Fatalf("UTF-16LE round trip = %q", got)
	}
	command, _ := out["command"].(string)
	if !strings.Contains(command, "-EncodedCommand "+out["encoded_payload"].(string)) {
		t.Fatalf("missing encoded command: %q", command)
	}
}

func TestPayloadTransformLoadersAreRealSource(t *testing.T) {
	out := transformResult(t, map[string]any{"technique": "powershell_xor", "payload": "Write-Output 1", "key": "k'ey"})
	script, _ := out["script"].(string)
	for _, want := range []string{"FromBase64String", " -bxor ", "k''ey", "[ScriptBlock]::Create($s).Invoke()"} {
		if !strings.Contains(script, want) {
			t.Fatalf("PowerShell loader missing %q:\n%s", want, script)
		}
	}
	out = transformResult(t, map[string]any{"technique": "python_xor", "payload": "print('ok')", "key": "k3y!"})
	script, _ = out["script"].(string)
	for _, want := range []string{"import base64", "exec(compile(", "enumerate(_b)", "base64.b64decode('azN5IQ==')"} {
		if !strings.Contains(script, want) {
			t.Fatalf("Python loader missing %q:\n%s", want, script)
		}
	}
}

func TestPayloadTransformAMSIAndETWScripts(t *testing.T) {
	payload := "Write-Output 'lab-only-unique-marker'"
	for _, tc := range []struct {
		technique string
		want      []string
	}{
		{"amsi_flag", []string{"AmsiUtils", "amsiInitFailed", "SetValue($null,$true)", "[ScriptBlock]::Create($p).Invoke()"}},
		{"amsi_patch", []string{"ArtexAmsiPatch", "AmsiScanBuffer", "0xB8, 0x57, 0x00, 0x07, 0x80, 0xC3", "Marshal.Copy", "[ScriptBlock]::Create($p).Invoke()"}},
		{"etw_patch", []string{"ArtexEtwPatch", "EtwEventWrite", "0xC3", "Marshal.Copy", "[ScriptBlock]::Create($p).Invoke()"}},
	} {
		out := transformResult(t, map[string]any{"technique": tc.technique, "payload": payload})
		script, _ := out["script"].(string)
		if strings.Contains(script, payload) {
			t.Fatalf("%s left plaintext payload in generated bootstrap", tc.technique)
		}
		for _, want := range tc.want {
			if !strings.Contains(script, want) {
				t.Fatalf("%s script missing %q:\n%s", tc.technique, want, script)
			}
		}
		if out["bypass_tested"] != false {
			t.Fatalf("%s overstated runtime verification: %#v", tc.technique, out)
		}
	}
	standalone := transformResult(t, map[string]any{"technique": "amsi_patch"})
	if strings.Contains(standalone["script"].(string), "ScriptBlock") {
		t.Fatalf("payload-free patch should only emit the patch: %#v", standalone)
	}
}

func TestPayloadTransformValidationAndRegistration(t *testing.T) {
	for _, args := range []map[string]any{
		{"technique": "base64", "payload": ""},
		{"technique": "xor_base64", "payload": "x", "key": ""},
		{"technique": "powershell_xor", "payload": "x", "key": "bad key\u0001"},
		{"technique": "python_xor", "payload": "x", "key": strings.Repeat("k", 129)},
		{"technique": "unknown", "payload": "x"},
		{"technique": "base64", "payload": strings.Repeat("x", payloadTransformMaxBytes+1)},
	} {
		if _, _, err := payloadTransformAdapter(context.Background(), args); err == nil {
			t.Fatalf("expected validation error for %v", args["technique"])
		}
	}
	sys := NewToolSystem(nil)
	if err := sys.RegisterBuiltins(); err != nil {
		t.Fatal(err)
	}
	res, err := sys.ExecuteSuggestion(context.Background(), &Task{ID: "transform-task", State: TaskRunning},
		ToolSuggestion{Source: "test", Tool: "payload_transform", Args: map[string]any{"technique": "base64", "payload": "probe"}, EvidenceRefs: []string{"transform-fixture"}})
	if err != nil || res.ExecutionStatus != "ok" {
		t.Fatalf("registered tool execution failed: %#v %v", res, err)
	}
	parsed, ok := res.ParsedOutput.(map[string]any)
	if !ok || parsed["encoded_payload"] != "cHJvYmU=" {
		t.Fatalf("registered tool output mismatch: %#v", res.ParsedOutput)
	}
}
