package main

import (
	"bytes"
	"encoding/hex"
	"testing"
	"time"

	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/release"
)

// The full owner-side path for a released share: the guardian seals and
// encrypts it, and 'kinga receive' (newVerifiedAcceptor) with the
// guardian's signing key pinned accepts it.
func TestRelease_OwnerReceivePinnedToGuardianKeyAccepts(t *testing.T) {
	guardian, owner := recvTestKey(t), recvTestKey(t)
	setID := bytes.Repeat([]byte{0xEF}, recovery.SetIDLen)
	text := recvTestWalletShare(t, setID)

	recipient, _, err := release.Check(guardian, pubHexOf(owner.PubKey().SerializeCompressed()), "voice call plus a secret question")
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	sealed, err := release.Seal(guardian, recipient, text, time.Now())
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	enc := recvTestEncrypt(t, owner.PubKey(), string(sealed))

	var out receivedShare
	if err := newVerifiedAcceptor(owner, nil, release.SigningKey(guardian), &out)(enc); err != nil {
		t.Fatalf("owner should accept the released share: %v", err)
	}
	if out.Canonical != text || !bytes.Equal(out.OwnerPub, release.SigningKey(guardian)) {
		t.Fatalf("unexpected result: %+v", out)
	}
}

func TestRelease_OwnerReceiveRejectsAnUnpinnedSigner(t *testing.T) {
	guardian, owner, stranger := recvTestKey(t), recvTestKey(t), recvTestKey(t)
	text := recvTestWalletShare(t, bytes.Repeat([]byte{0xEF}, recovery.SetIDLen))
	recipient, _, _ := release.Check(guardian, pubHexOf(owner.PubKey().SerializeCompressed()), "x")
	sealed, _ := release.Seal(guardian, recipient, text, time.Now())
	enc := recvTestEncrypt(t, owner.PubKey(), string(sealed))

	var out receivedShare
	if err := newVerifiedAcceptor(owner, nil, release.SigningKey(stranger), &out)(enc); err == nil {
		t.Fatalf("a release signed by a key the owner did not pin must be ignored")
	}
}

func pubHexOf(b []byte) string { return hex.EncodeToString(b) }
