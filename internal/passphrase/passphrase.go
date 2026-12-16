// Package passphrase packs a BIP39 passphrase into a fixed-granularity
// secret that can be Shamir-split like the wallet seed.
//
// Layout: length byte | passphrase | zero padding | 8-byte integrity tag,
// padded to a multiple of 32 bytes so a share does not reveal the exact
// passphrase length. The tag sits INSIDE the secret and is only visible
// once two shares are combined: a hash printed on the shares (like the
// wallet's set ID) would let a single guardian test passphrase guesses
// offline. The set ID of a passphrase set is random for the same reason.
package passphrase

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
)

const (
	// MaxLen is the longest passphrase, in bytes, that can be packed.
	MaxLen    = 255
	blockUnit = 32
	tagLen    = 8
)

var (
	ErrEmpty   = errors.New("passphrase: passphrase is empty")
	ErrTooLong = errors.New("passphrase: passphrase is longer than 255 bytes")
	ErrCorrupt = errors.New("passphrase: recovered data is corrupt (a share is wrong or from a different set)")
)

// Pack encodes pass into a secret whose length is a multiple of 32 bytes.
func Pack(pass string) ([]byte, error) {
	b := []byte(pass)
	if len(b) == 0 {
		return nil, ErrEmpty
	}
	if len(b) > MaxLen {
		return nil, ErrTooLong
	}

	size := ((1 + len(b) + tagLen + blockUnit - 1) / blockUnit) * blockUnit
	out := make([]byte, size)
	out[0] = byte(len(b))
	copy(out[1:], b)
	sum := sha256.Sum256(out[:size-tagLen])
	copy(out[size-tagLen:], sum[:tagLen])
	return out, nil
}

// Unpack verifies the integrity tag and returns the passphrase.
func Unpack(secret []byte) (string, error) {
	if len(secret) < blockUnit || len(secret)%blockUnit != 0 {
		return "", ErrCorrupt
	}
	body, tag := secret[:len(secret)-tagLen], secret[len(secret)-tagLen:]
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:tagLen], tag) {
		return "", ErrCorrupt
	}
	n := int(body[0])
	if 1+n > len(body) {
		return "", ErrCorrupt
	}
	return string(body[1 : 1+n]), nil
}

// NewSetID returns a random set ID for a passphrase share set.
func NewSetID() ([]byte, error) {
	id := make([]byte, recovery.SetIDLen)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("passphrase: failed to generate set ID: %w", err)
	}
	return id, nil
}

// Recover combines two passphrase shares and returns the passphrase. It
// is RecoverK for the default 2-of-3 shape.
func Recover(shares []shamir.Share) (string, error) {
	return RecoverK(shares, shamir.DefaultThreshold)
}

// RecoverK combines exactly k passphrase shares and returns the
// passphrase.
func RecoverK(shares []shamir.Share, k int) (string, error) {
	secret, err := shamir.CombineK(shares, k)
	if err != nil {
		return "", fmt.Errorf("passphrase: could not combine shares: %w", err)
	}
	return Unpack(secret)
}
