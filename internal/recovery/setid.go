package recovery

import (
	"bytes"
	"crypto/sha256"
	"fmt"

	"github.com/xbuyan/kinga/internal/bip39"
	"github.com/xbuyan/kinga/internal/shamir"
)

// SetIDLen is the number of bytes of the entropy's SHA-256 digest that
// every share carries as its set ID.
const SetIDLen = 8

// SetID returns the set ID for the given entropy: the first SetIDLen
// bytes of the same digest that Fingerprint hex-encodes in full.
func SetID(entropy []byte) []byte {
	sum := sha256.Sum256(entropy)
	out := make([]byte, SetIDLen)
	copy(out, sum[:SetIDLen])
	return out
}

// RecoverWithSetID is like Recover, but verifies the reconstructed
// entropy against the set ID carried inside every share, so the user
// never has to type a fingerprint. It is RecoverWithSetIDK for the
// default 2-of-3 shape.
func RecoverWithSetID(shares []shamir.Share, setID []byte) (Result, error) {
	return RecoverWithSetIDK(shares, setID, shamir.DefaultThreshold)
}

// RecoverWithSetIDK recombines exactly k shares of a k-of-n set and
// verifies the result against the set ID.
func RecoverWithSetIDK(shares []shamir.Share, setID []byte, k int) (Result, error) {
	if len(shares) != k {
		return Result{}, fmt.Errorf("%w: got %d shares, want %d", ErrWrongShareCount, len(shares), k)
	}
	if len(setID) != SetIDLen {
		return Result{}, fmt.Errorf("%w: set ID must be %d bytes, got %d", ErrFingerprintMismatch, SetIDLen, len(setID))
	}

	entropy, err := shamir.CombineK(shares, k)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrShareCombination, err)
	}

	if !bytes.Equal(SetID(entropy), setID) {
		return Result{}, fmt.Errorf("%w", ErrFingerprintMismatch)
	}

	mnemonic, err := bip39.ToMnemonic(entropy)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrChecksumFailed, err)
	}

	return Result{Mnemonic: mnemonic, Entropy: entropy}, nil
}
