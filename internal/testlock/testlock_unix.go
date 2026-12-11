//go:build !windows

package testlock

import (
	"os"
	"syscall"
)

// lockFile takes an exclusive advisory lock on f, blocking until it is held.
func lockFile(f *os.File) error {
	return syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
}

// unlockFile releases the lock taken by lockFile.
func unlockFile(f *os.File) {
	syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
