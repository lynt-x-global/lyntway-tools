//go:build windows

package main

import (
	"os"
	"syscall"
	"unsafe"
)

// LockFileEx and UnlockFileEx from kernel32, through the standard
// library's syscall package: the root module takes no dependency, and
// golang.org/x/sys is one. Like flock, the lock goes with the handle when
// the process exits.
var (
	kernel32         = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32.NewProc("LockFileEx")
	procUnlockFileEx = kernel32.NewProc("UnlockFileEx")
)

const lockfileExclusiveLock = 0x2

func lockFile(f *os.File) error {
	var ol syscall.Overlapped
	r, _, err := procLockFileEx.Call(f.Fd(), lockfileExclusiveLock, 0, 1, 0,
		uintptr(unsafe.Pointer(&ol)), // #nosec G103 -- the address of a local OVERLAPPED the call fills in; converted inside the call's own argument list, which is the form the unsafe package permits and (*LazyProc).Call keeps alive, as transparency/filelock_windows.go does
	)
	if r == 0 {
		return err
	}
	return nil
}

func unlockFile(f *os.File) {
	var ol syscall.Overlapped
	procUnlockFileEx.Call(f.Fd(), 0, 1, 0,
		uintptr(unsafe.Pointer(&ol)), // #nosec G103 -- the address of a local OVERLAPPED the call fills in; converted inside the call's own argument list, which is the form the unsafe package permits and (*LazyProc).Call keeps alive, as transparency/filelock_windows.go does
	)
}
