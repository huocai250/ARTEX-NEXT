package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteFileAtomicallyReplacesWithoutLeavingTemp(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "remote.txt")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomically(target, []byte("new-content")); err != nil {
		t.Fatalf("atomic replace: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "new-content" {
		t.Fatalf("content=%q err=%v", got, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".miansha-write-") {
			t.Fatalf("temporary file left behind: %s", entry.Name())
		}
	}
}

func TestWriteFileAtomicallyRefusesDirectoryTarget(t *testing.T) {
	dir := t.TempDir()
	if err := writeFileAtomically(dir, []byte("x")); err == nil {
		t.Fatal("expected refusal for directory target")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed write left files behind: %v", entries)
	}
}
