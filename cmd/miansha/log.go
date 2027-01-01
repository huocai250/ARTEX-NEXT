package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
)

// mianshaLogWriter is a small size-based rotating writer for the Windows
// service log. It keeps one previous generation and checks the limit on every
// Write, so a long-running service does not need a restart to rotate.
type mianshaLogWriter struct {
	mu   sync.Mutex
	path string
	file *os.File
	size int64
}

func openMianshaServiceLog(path string) (*mianshaLogWriter, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return nil, err
	}
	if info, err := os.Stat(path); err == nil && info.Size() >= mianshaMaxServiceLogBytes {
		backup := path + ".1"
		if removeErr := os.Remove(backup); removeErr == nil || errors.Is(removeErr, os.ErrNotExist) {
			_ = os.Rename(path, backup)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &mianshaLogWriter{path: path, file: f, size: info.Size()}, nil
}

func (w *mianshaLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return 0, os.ErrClosed
	}
	if w.size > 0 && w.size+int64(len(p)) > mianshaMaxServiceLogBytes {
		// Rotation is best-effort. If Windows denies it because another
		// process holds the file, keep logging to the current generation.
		_ = w.rotate()
	}
	if w.file == nil {
		return 0, errors.New("miansha service log is unavailable")
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *mianshaLogWriter) rotate() error {
	if err := w.file.Close(); err != nil {
		return err
	}
	backup := w.path + ".1"
	reopen := func() error {
		f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			w.file = nil
			return err
		}
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			w.file = nil
			return err
		}
		w.file, w.size = f, info.Size()
		return nil
	}
	if err := os.Remove(backup); err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = reopen()
		return err
	}
	if err := os.Rename(w.path, backup); err != nil {
		_ = reopen()
		return err
	}
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		w.file = nil
		return err
	}
	w.file, w.size = f, 0
	return nil
}

func (w *mianshaLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	if err != nil {
		return fmt.Errorf("close miansha service log: %w", err)
	}
	return nil
}

var _ io.WriteCloser = (*mianshaLogWriter)(nil)
