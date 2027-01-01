//go:build !windows

package main

func mianshaIsConnRefusedPlatform(error) bool {
	return false
}
