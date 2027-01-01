//go:build !windows

package main

import (
	"errors"
	"log"
)

var errWindowsServiceUnsupported = errors.New("Windows service mode is only available on Windows")

func runWindowsService(string, agentConfig, *log.Logger) error {
	return errWindowsServiceUnsupported
}

func installWindowsService(string, agentConfig, *log.Logger) error {
	return errWindowsServiceUnsupported
}

func uninstallWindowsService(string, *log.Logger) error {
	return errWindowsServiceUnsupported
}

func hardenMianshaServiceStorage(string) error {
	return nil
}
