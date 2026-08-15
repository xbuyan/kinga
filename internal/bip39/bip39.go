package bip39

import (
	"fmt"

	"github.com/tyler-smith/go-bip39"
)

const entropyBytes = 16

func ToMnemonic(entropy []byte) (string, error) {
	if len(entropy) != entropyBytes {
		return "", fmt.Errorf("bip39: entropy must be exactly %d bytes, got %d", entropyBytes, len(entropy))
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
	if len(entropy) != entropyBytes {
		return nil, fmt.Errorf("bip39: recovered entropy has unexpected length %d, want %d", len(entropy), entropyBytes)
	}

	return entropy, nil
}
