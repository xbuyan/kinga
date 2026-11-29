// Package testlock serialises live regtest tests across packages.
// go test runs each package as a separate process, so an in-process
// mutex is not enough; an flock on a shared temp file is.
package testlock

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// Lock blocks until the regtest lock is held and releases it when t finishes.
func Lock(t *testing.T) {
	t.Helper()
	path := filepath.Join(os.TempDir(), "kinga-regtest.lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("testlock: open %s: %v", path, err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		t.Fatalf("testlock: flock: %v", err)
	}
	t.Cleanup(func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	})
}
