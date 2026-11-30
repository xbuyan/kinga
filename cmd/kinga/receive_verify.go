package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/xbuyan/kinga/internal/delivery"
	"github.com/xbuyan/kinga/internal/keysend"
)

// unwrapDelivery returns the share text and, for a signed delivery, the
// verified envelope. With ownerPub pinned, only that owner's signature
// is accepted and unsigned shares are refused.
func unwrapDelivery(plaintext, ownerPub, guardianPub []byte) (string, *delivery.Envelope, error) {
	if len(plaintext) < 36 || !bytes.HasPrefix(plaintext, []byte("KDL1")) {
		if ownerPub != nil {
			return "", nil, fmt.Errorf("it is not signed, but you pinned an owner key with --owner-pubkey")
		}
		return string(plaintext), nil, nil
	}
	want := ownerPub
	if want == nil {
		want = plaintext[4:36]
	}
	env, err := delivery.Open(plaintext, want, guardianPub)
	if err != nil {
		return "", nil, fmt.Errorf("signed delivery rejected: %w", err)
	}
	return env.Share, env, nil
}

func parseOwnerPubKey(s string) ([]byte, error) {
	b, err := hex.DecodeString(strings.ToLower(strings.Join(strings.Fields(s), "")))
	if err != nil {
		return nil, fmt.Errorf("--owner-pubkey must be hexadecimal: %w", err)
	}
	if len(b) != 32 {
		return nil, fmt.Errorf("--owner-pubkey must be 32 bytes (64 hex characters), got %d bytes", len(b))
	}
	return b, nil
}

// newShareAcceptor is the check with no owner key pinned.
func newShareAcceptor(priv *btcec.PrivateKey, wantSetID []byte, out *receivedShare) func(*keysend.EncryptedShare) error {
	return newVerifiedAcceptor(priv, wantSetID, nil, out)
}

// newVerifiedAcceptor is the per-payment check for 'kinga receive':
// decrypt, verify the owner signature if present (required when
// ownerPub is pinned), skip repeated delivery IDs, then parse the share
// and check its set ID. Only an accepted share is written to out.
func newVerifiedAcceptor(priv *btcec.PrivateKey, wantSetID, ownerPub []byte, out *receivedShare) func(*keysend.EncryptedShare) error {
	guardianPub := priv.PubKey().SerializeCompressed()
	seen := map[[delivery.IDLen]byte]bool{}
	return func(enc *keysend.EncryptedShare) error {
		plaintext, err := keysend.DecryptShare(priv, enc)
		if err != nil {
			return fmt.Errorf("not encrypted to your key, or damaged in transit")
		}
		text, env, err := unwrapDelivery(plaintext, ownerPub, guardianPub)
		if err != nil {
			return err
		}
		if env != nil && seen[env.DeliveryID] {
			return fmt.Errorf("duplicate of a delivery already seen")
		}
		rs, err := parseReceivedShare(text)
		if err != nil {
			return fmt.Errorf("decrypted, but it is not a valid Kinga share: %w", err)
		}
		if wantSetID != nil && !bytes.Equal(rs.SetID, wantSetID) {
			return fmt.Errorf("it carries set ID %x, not the expected %x", rs.SetID, wantSetID)
		}
		if env != nil {
			seen[env.DeliveryID] = true
			rs.OwnerPub = env.OwnerPubKey
		}
		*out = rs
		return nil
	}
}
