package bip39

import (
	"crypto/rand"
	"fmt"
)

// EntropyBytesForWords returns the entropy length for a mnemonic of the
// given word count: 12, 15, 18, 21 or 24 words.
func EntropyBytesForWords(words int) (int, error) {
	switch words {
	case 12, 15, 18, 21, 24:
		return words * 4 / 3, nil
	}
	return 0, fmt.Errorf("bip39: word count must be 12, 15, 18, 21 or 24, got %d", words)
}

// GenerateWords returns fresh random entropy for a mnemonic of the
// given word count. Generate remains the 12-word shortcut.
func GenerateWords(words int) ([]byte, error) {
	n, err := EntropyBytesForWords(words)
	if err != nil {
		return nil, err
	}
	entropy := make([]byte, n)
	if _, err := rand.Read(entropy); err != nil {
		return nil, fmt.Errorf("bip39: failed to read random entropy: %w", err)
	}
	return entropy, nil
}
