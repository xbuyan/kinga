package bip39

import (
	"crypto/rand"
	"fmt"
)

func Generate() ([]byte, error) {
	entropy := make([]byte, entropyBytes)

	n, err := rand.Read(entropy)
	if err != nil {
		return nil, fmt.Errorf("bip39: failed to read secure random entropy: %w", err)
	}
	if n != entropyBytes {
		return nil, fmt.Errorf("bip39: short read from random source: got %d bytes, want %d", n, entropyBytes)
	}

	return entropy, nil
}
