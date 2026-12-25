//go:build !windows

package main

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// lockCEData takes an advisory lock on the data directory for as long as
// the process lives.
//
// Two processes appending to one chain would each continue it from the
// head they last read, and the file would then hold two receipts claiming
// one position — which a verifier reports as a fork, and a fork reads as
// tampering when nothing was tampered with. flock rather than a pid file:
// the kernel releases it when the process dies, so a container restarted
// on the same volume (pid 1 again, every time) is never locked out by its
// own previous life.
func lockCEData(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, fmt.Errorf("another lyntway process holds %s; two processes appending to one receipt chain would fork it", path)
		}
		return nil, err
	}
	return func() { f.Close() }, nil
}
