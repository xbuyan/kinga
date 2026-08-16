package recovery

import (
	"fmt"

	"github.com/xbuyan/kinga/internal/bip39"
	"github.com/xbuyan/kinga/internal/shamir"
)

type Result struct {
	Mnemonic string
	Entropy  []byte
}

// Recover combines exactly two Shamir shares, verifies the result
// against expectedFingerprint (see Fingerprint), and only then converts
// to a mnemonic. The fingerprint check — not the BIP39 checksum — is
// what proves the recovered entropy is the entropy that was actually
// split; BIP39's checksum alone cannot detect this class of corruption,
// since it is recomputed from whatever entropy it's handed.
func Recover(shares []shamir.Share, expectedFingerprint string) (Result, error) {
	const requiredShares = 2

	if len(shares) != requiredShares {
		return Result{}, fmt.Errorf("%w: got %d shares, want %d", ErrWrongShareCount, len(shares), requiredShares)
	}

	entropy, err := shamir.Combine(shares)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrShareCombination, err)
	}

	if Fingerprint(entropy) != expectedFingerprint {
		return Result{}, fmt.Errorf("%w", ErrFingerprintMismatch)
	}

	mnemonic, err := bip39.ToMnemonic(entropy)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrChecksumFailed, err)
	}

	return Result{Mnemonic: mnemonic, Entropy: entropy}, nil
}
