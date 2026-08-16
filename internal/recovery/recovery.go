package recovery

import (
	"fmt"

	"github.com/xbuyan/kinga/internal/bip39"
	"github.com/xbuyan/kinga/internal/shamir"
)

// Result carries the successfully recovered mnemonic, plus the raw
// entropy for any caller that needs it (e.g. deriving the Lightning
// wallet downstream). Kept as a named struct rather than bare return
// values so future fields (timestamp, guardian metadata) don't force
// a breaking signature change.
type Result struct {
	Mnemonic string
	Entropy  []byte
}

// Recover performs the full recovery ceremony: combine exactly two
// Shamir shares into the original entropy, then convert that entropy
// into a validated BIP39 mnemonic. It never makes a network call —
// this package must not import net, net/http, or any gRPC client.
//
// Errors are distinguished by cause, not collapsed into one generic
// failure, so callers (and their tests) can assert on *why* recovery
// failed:
//   - ErrWrongShareCount:  caller supplied != 2 shares
//   - ErrShareCombination: shamir.Combine itself rejected the input
//     (duplicate x-coordinates, mismatched lengths, zero x-coordinate)
//   - ErrChecksumFailed:   combination succeeded but the recovered
//     entropy failed BIP39 checksum validation — the actual signal
//     that the two shares were corrupted, mismatched, or didn't
//     belong to the same original secret (see design notes: Shamir
//     alone cannot detect this, BIP39's checksum is what catches it)
func Recover(shares []shamir.Share) (Result, error) {
	const requiredShares = 2

	if len(shares) != requiredShares {
		return Result{}, fmt.Errorf("%w: got %d shares, want %d", ErrWrongShareCount, len(shares), requiredShares)
	}

	entropy, err := shamir.Combine(shares)
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrShareCombination, err)
	}

	mnemonic, err := bip39.ToMnemonic(entropy)
	if err != nil {
		// ToMnemonic only fails on wrong-length entropy — shamir.Combine
		// already guarantees correct length from valid shares, so this
		// path is defensive, not expected in practice.
		return Result{}, fmt.Errorf("%w: %v", ErrChecksumFailed, err)
	}

	// Round-trip validation: confirms the mnemonic we just built
	// actually passes BIP39 checksum verification. This is the step
	// that catches corrupted/mismatched shares — shamir.Combine had
	// no way to know, this is where it surfaces.
	if _, err := bip39.FromMnemonic(mnemonic); err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrChecksumFailed, err)
	}

	return Result{Mnemonic: mnemonic, Entropy: entropy}, nil
}