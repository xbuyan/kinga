// Package release holds the checks and the signing step for a manual
// release: a guardian who has verified the owner out of band sends the
// share they hold back to the owner. It reuses the signed delivery
// envelope with the roles swapped: the guardian signs, and the envelope
// is addressed to a fresh key the owner made for this return.
package release

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"

	"github.com/xbuyan/kinga/internal/delivery"
)

const maxVerifiedByLen = 200

var (
	ErrNoVerifiedBy   = errors.New("release: --verified-by is required: say how you confirmed this is really the owner (for example: voice call plus a question only the owner can answer)")
	ErrBadVerifiedBy  = errors.New("release: --verified-by must be one line of at most 200 characters")
	ErrBadOwnerKey    = errors.New("release: the owner's key must be 66 hex characters (a public key from 'kinga guardian-key')")
	ErrOwnerKeyIsSelf = errors.New("release: the owner's key is your own guardian key; refusing to send the share to yourself")
)

// SigningKey returns the guardian's x-only public key (32 bytes), the
// key the owner pins with 'kinga receive --owner-pubkey' to accept the
// returned share.
func SigningKey(guardian *btcec.PrivateKey) []byte {
	return schnorr.SerializePubKey(guardian.PubKey())
}

// Check validates the release arguments and returns the owner's
// recipient key (33 bytes) and the note to write in the log.
func Check(guardian *btcec.PrivateKey, ownerKeyHex, verifiedBy string) (recipient []byte, note string, err error) {
	vb := strings.TrimSpace(verifiedBy)
	if vb == "" {
		return nil, "", ErrNoVerifiedBy
	}
	if len(vb) > maxVerifiedByLen || strings.ContainsAny(vb, "\r\n") {
		return nil, "", ErrBadVerifiedBy
	}
	cleaned := strings.ToLower(strings.Join(strings.Fields(ownerKeyHex), ""))
	b, derr := hex.DecodeString(cleaned)
	if derr != nil || len(b) != delivery.GuardianKeyLen {
		return nil, "", ErrBadOwnerKey
	}
	if _, perr := btcec.ParsePubKey(b); perr != nil {
		return nil, "", ErrBadOwnerKey
	}
	if bytes.Equal(b, guardian.PubKey().SerializeCompressed()) {
		return nil, "", ErrOwnerKeyIsSelf
	}
	return b, Note(vb, b), nil
}

// Note is the text recorded with a release event. It names how the owner
// was verified and which key received the share. It never contains the
// share.
func Note(verifiedBy string, recipient []byte) string {
	return fmt.Sprintf("verified-by: %s; sent to %x", strings.TrimSpace(verifiedBy), recipient)
}

// Seal signs the share with the guardian's key and addresses it to the
// owner's recipient key.
func Seal(guardian *btcec.PrivateKey, recipient []byte, share string, at time.Time) ([]byte, error) {
	return delivery.Seal(guardian, recipient, share, uint64(at.Unix()))
}
