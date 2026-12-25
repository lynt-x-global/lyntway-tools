//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
)

// lockCEData on Windows creates the lock file exclusively and removes it on
// exit. Unlike flock it survives a crash, so a stale file has to be removed
// by hand. The error says so, which is better than two processes forking
// one chain.
func lockCEData(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, fmt.Errorf("%s exists: another lyntway process may be using it; if none is running, delete the file", path)
	}
	if err != nil {
		return nil, err
	}
	return func() { f.Close(); os.Remove(path) }, nil
}
