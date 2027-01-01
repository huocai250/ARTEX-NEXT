//go:build windows

package main

import (
	"errors"

	"golang.org/x/sys/windows"
)

// Windows DialContext reports WSAECONNREFUSED rather than syscall.ECONNREFUSED.
func mianshaIsConnRefusedPlatform(err error) bool {
	return errors.Is(err, windows.WSAECONNREFUSED)
}
