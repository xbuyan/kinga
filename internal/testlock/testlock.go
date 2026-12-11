// Package testlock serialises live regtest tests across packages.
// go test runs each package as a separate process, so an in-process
// mutex is not enough; an flock on a shared temp file is.
package testlock

import (
	"os"
	"path/filepath"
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
	if err := lockFile(f); err != nil {
		f.Close()
		t.Fatalf("testlock: lock: %v", err)
	}
	t.Cleanup(func() {
		unlockFile(f)
		f.Close()
	})
}
