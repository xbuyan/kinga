package recovery

import (
	"crypto/sha256"
	"encoding/hex"
)

// Fingerprint returns a public, non-secret verification digest of the
// given entropy: SHA-256, hex-encoded. With 128 bits of entropy, the
// preimage space is far too large to brute-force even with this hash
// as a target, so publishing it alongside (never inside) a share
// distribution does not weaken confidentiality. Its sole purpose: let
// Recovery verify the reconstructed entropy is the exact entropy that
// was originally split — not merely that it round-trips through BIP39
// encoding, which any 16-byte value does trivially, corrupted or not.
func Fingerprint(entropy []byte) string {
	sum := sha256.Sum256(entropy)
	return hex.EncodeToString(sum[:])
}
