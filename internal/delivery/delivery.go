// Package delivery defines the signed envelope that wraps a share before
// it is encrypted to a guardian. The owner signs the share together with
// the guardian it is meant for, so a guardian can tell who sent it and a
// decrypted envelope cannot be forwarded to a different guardian.
package delivery

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const (
	magic          = "KDL1"
	domainTag      = "kinga-delivery-v1"
	OwnerKeyLen    = 32
	GuardianKeyLen = 33
	IDLen          = 16
	sigLen         = 64
	maxShareLen    = 512
	headerLen      = len(magic) + OwnerKeyLen + GuardianKeyLen + IDLen + 8 + 2
)

var (
	ErrNotEnvelope   = errors.New("delivery: not a signed delivery envelope")
	ErrMalformed     = errors.New("delivery: malformed envelope")
	ErrBadSignature  = errors.New("delivery: signature does not verify")
	ErrWrongOwner    = errors.New("delivery: signed by a different owner than the pinned key")
	ErrWrongGuardian = errors.New("delivery: addressed to a different guardian")
)

// Envelope is a verified delivery.
type Envelope struct {
	OwnerPubKey    []byte
	GuardianPubKey []byte
	DeliveryID     [IDLen]byte
	IssuedAt       uint64
	Share          string
}

func digest(body []byte) []byte {
	h := sha256.New()
	h.Write([]byte(domainTag))
	h.Write(body)
	return h.Sum(nil)
}

// Seal builds a signed envelope for one share addressed to one guardian.
// issuedAt is informational (unix seconds) and is not enforced by Open.
func Seal(owner *btcec.PrivateKey, guardianPub []byte, share string, issuedAt uint64) ([]byte, error) {
	if len(guardianPub) != GuardianKeyLen {
		return nil, fmt.Errorf("delivery: guardian public key must be %d bytes, got %d", GuardianKeyLen, len(guardianPub))
	}
	if _, err := btcec.ParsePubKey(guardianPub); err != nil {
		return nil, fmt.Errorf("delivery: invalid guardian public key: %w", err)
	}
	if share == "" || len(share) > maxShareLen {
		return nil, fmt.Errorf("delivery: share must be 1 to %d bytes", maxShareLen)
	}
	var id [IDLen]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, fmt.Errorf("delivery: could not generate delivery ID: %w", err)
	}
	body := make([]byte, 0, headerLen+len(share)+sigLen)
	body = append(body, magic...)
	body = append(body, schnorr.SerializePubKey(owner.PubKey())...)
	body = append(body, guardianPub...)
	body = append(body, id[:]...)
	body = binary.BigEndian.AppendUint64(body, issuedAt)
	body = binary.BigEndian.AppendUint16(body, uint16(len(share)))
	body = append(body, share...)
	sig, err := schnorr.Sign(owner, digest(body))
	if err != nil {
		return nil, fmt.Errorf("delivery: could not sign: %w", err)
	}
	return append(body, sig.Serialize()...), nil
}

// Open parses and verifies an envelope. wantOwner is the pinned 32-byte
// owner key and wantGuardian is the guardian's own 33-byte key. Data that
// does not start with the envelope marker returns ErrNotEnvelope, so a
// caller can tell an old unsigned share from a damaged envelope.
func Open(data, wantOwner, wantGuardian []byte) (*Envelope, error) {
	if len(data) < len(magic) || string(data[:len(magic)]) != magic {
		return nil, ErrNotEnvelope
	}
	if len(data) < headerLen+sigLen {
		return nil, fmt.Errorf("%w: too short", ErrMalformed)
	}
	p := len(magic)
	env := &Envelope{}
	env.OwnerPubKey = append([]byte(nil), data[p:p+OwnerKeyLen]...)
	p += OwnerKeyLen
	env.GuardianPubKey = append([]byte(nil), data[p:p+GuardianKeyLen]...)
	p += GuardianKeyLen
	copy(env.DeliveryID[:], data[p:p+IDLen])
	p += IDLen
	env.IssuedAt = binary.BigEndian.Uint64(data[p:])
	p += 8
	n := int(binary.BigEndian.Uint16(data[p:]))
	p += 2
	if n == 0 || n > maxShareLen || len(data) != p+n+sigLen {
		return nil, fmt.Errorf("%w: bad share length", ErrMalformed)
	}
	env.Share = string(data[p : p+n])
	p += n
	sig, err := schnorr.ParseSignature(data[p:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	pub, err := schnorr.ParsePubKey(env.OwnerPubKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if !sig.Verify(digest(data[:p]), pub) {
		return nil, ErrBadSignature
	}
	if !bytes.Equal(env.OwnerPubKey, wantOwner) {
		return nil, ErrWrongOwner
	}
	if !bytes.Equal(env.GuardianPubKey, wantGuardian) {
		return nil, ErrWrongGuardian
	}
	return env, nil
}
