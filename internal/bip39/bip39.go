package bip39

import (
	"fmt"

	"github.com/tyler-smith/go-bip39"
)

// entropyBytes is the length Generate produces (a 12-word mnemonic).
const entropyBytes = 16

// validEntropyLength reports whether n is an entropy length BIP39
// defines: 16, 20, 24, 28 or 32 bytes (12, 15, 18, 21 or 24 words).
func validEntropyLength(n int) bool {
	return n >= 16 && n <= 32 && n%4 == 0
}

func ToMnemonic(entropy []byte) (string, error) {
	if !validEntropyLength(len(entropy)) {
		return "", fmt.Errorf("bip39: entropy must be 16, 20, 24, 28 or 32 bytes, got %d", len(entropy))
	}

	mnemonic, err := bip39.NewMnemonic(entropy)
	if err != nil {
		return "", fmt.Errorf("bip39: failed to encode mnemonic: %w", err)
	}

	return mnemonic, nil
}

func FromMnemonic(mnemonic string) ([]byte, error) {
	if !bip39.IsMnemonicValid(mnemonic) {
		return nil, fmt.Errorf("bip39: mnemonic failed checksum validation")
	}

	entropy, err := bip39.EntropyFromMnemonic(mnemonic)
	if err != nil {
		return nil, fmt.Errorf("bip39: failed to recover entropy: %w", err)
	}
	if !validEntropyLength(len(entropy)) {
		return nil, fmt.Errorf("bip39: recovered entropy has unexpected length %d", len(entropy))
	}

	return entropy, nil
}
