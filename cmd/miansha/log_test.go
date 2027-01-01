package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestOpenMianshaServiceLogRotatesOversizedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json.log")
	if err := os.WriteFile(path, []byte("previous-generation"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, mianshaMaxServiceLogBytes+1); err != nil {
		t.Fatal(err)
	}
	logFile, err := openMianshaServiceLog(path)
	if err != nil {
		t.Fatalf("open rotated log: %v", err)
	}
	if _, err := logFile.Write([]byte("current-generation\n")); err != nil {
		logFile.Close()
		t.Fatal(err)
	}
	if err := logFile.Close(); err != nil {
		t.Fatal(err)
	}
	backup, err := os.Stat(path + ".1")
	if err != nil || backup.Size() != mianshaMaxServiceLogBytes+1 {
		t.Fatalf("rotated backup size=%v err=%v", backup, err)
	}
	current, err := os.ReadFile(path)
	if err != nil || string(current) != "current-generation\n" {
		t.Fatalf("current log=%q err=%v", current, err)
	}
}

func TestMianshaLogWriterRotatesWhileRunning(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, mianshaMaxServiceLogBytes-5); err != nil {
		t.Fatal(err)
	}
	w, err := openMianshaServiceLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("12345")); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("next-generation\n")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	backup, err := os.Stat(path + ".1")
	if err != nil || backup.Size() != mianshaMaxServiceLogBytes {
		t.Fatalf("live rotation backup=%v err=%v", backup, err)
	}
	current, err := os.ReadFile(path)
	if err != nil || string(current) != "next-generation\n" {
		t.Fatalf("new generation=%q err=%v", current, err)
	}
}

func TestMianshaLogWriterKeepsAppendingWhenRotationIsBlocked(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "agent.json.log")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(path, mianshaMaxServiceLogBytes-1); err != nil {
		t.Fatal(err)
	}
	// A non-empty directory at the backup path makes removal/rename fail.
	backupPath := path + ".1"
	if err := os.Mkdir(backupPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupPath, "occupied"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := openMianshaServiceLog(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("AB")); err != nil {
		t.Fatalf("write after blocked rotation: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != mianshaMaxServiceLogBytes+1 {
		t.Fatalf("blocked rotation did not continue appending: info=%v err=%v", info, err)
	}
	// Once the obstruction is gone, a later oversized write can rotate again.
	if err := os.RemoveAll(backupPath); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("C")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	backup, err := os.Stat(backupPath)
	if err != nil || !backup.Mode().IsRegular() || backup.Size() != mianshaMaxServiceLogBytes+1 {
		t.Fatalf("recovered rotation backup=%v err=%v", backup, err)
	}
	current, err := os.ReadFile(path)
	if err != nil || string(current) != "C" {
		t.Fatalf("new generation after recovery=%q err=%v", current, err)
	}
}
