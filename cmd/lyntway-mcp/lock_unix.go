//go:build !windows

package main

import (
	"os"
	"syscall"
)

// lockFile takes an exclusive lock on f, waiting for any other process
// holding it. flock is released by the kernel when the process exits, so
// a shim that crashes holding it strands nobody.
func lockFile(f *os.File) error {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			return err
		}
	}
}

func unlockFile(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
