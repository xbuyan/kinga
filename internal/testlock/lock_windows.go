//go:build windows

package testlock

// No regtest stack is expected on Windows; the lock is a no-op there.
func acquire(path string) (func(), error) {
	return func() {}, nil
}
