package main

import (
	"bytes"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/xbuyan/kinga/internal/delivery"
	"github.com/xbuyan/kinga/internal/keysend"
	"github.com/xbuyan/kinga/internal/recovery"
)

func recvTestSigned(t *testing.T, owner, addressedTo *btcec.PrivateKey) []byte {
	t.Helper()
	setID := bytes.Repeat([]byte{0x07}, recovery.SetIDLen)
	share := recvTestWalletShare(t, setID)
	sealed, err := delivery.Seal(owner, addressedTo.PubKey().SerializeCompressed(), share, 1700000000)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	return sealed
}

func recvTestPush(t *testing.T, g *btcec.PrivateKey, accept func(*keysend.EncryptedShare) error, payload []byte) error {
	t.Helper()
	return accept(recvTestEncrypt(t, g.PubKey(), string(payload)))
}

func TestVerifiedAcceptsSignedWhenUnpinned(t *testing.T) {
	g, o := recvTestKey(t), recvTestKey(t)
	var out receivedShare
	accept := newVerifiedAcceptor(g, nil, nil, &out)
	if err := recvTestPush(t, g, accept, recvTestSigned(t, o, g)); err != nil {
		t.Fatalf("signed delivery rejected: %v", err)
	}
	if !bytes.Equal(out.OwnerPub, schnorr.SerializePubKey(o.PubKey())) {
		t.Fatalf("owner key not recorded: %x", out.OwnerPub)
	}
}

func TestVerifiedAcceptsSignedWhenPinnedToThatOwner(t *testing.T) {
	g, o := recvTestKey(t), recvTestKey(t)
	var out receivedShare
	pin := schnorr.SerializePubKey(o.PubKey())
	accept := newVerifiedAcceptor(g, nil, pin, &out)
	if err := recvTestPush(t, g, accept, recvTestSigned(t, o, g)); err != nil {
		t.Fatalf("pinned owner rejected: %v", err)
	}
}

func TestVerifiedRejectsOtherOwnerWhenPinned(t *testing.T) {
	g, o, other := recvTestKey(t), recvTestKey(t), recvTestKey(t)
	var out receivedShare
	pin := schnorr.SerializePubKey(other.PubKey())
	accept := newVerifiedAcceptor(g, nil, pin, &out)
	if err := recvTestPush(t, g, accept, recvTestSigned(t, o, g)); err == nil {
		t.Fatal("a delivery signed by a different owner was accepted")
	}
}

func TestVerifiedRejectsUnsignedWhenPinned(t *testing.T) {
	g, o := recvTestKey(t), recvTestKey(t)
	var out receivedShare
	pin := schnorr.SerializePubKey(o.PubKey())
	accept := newVerifiedAcceptor(g, nil, pin, &out)
	unsigned := []byte(recvTestWalletShare(t, bytes.Repeat([]byte{0x07}, recovery.SetIDLen)))
	if err := recvTestPush(t, g, accept, unsigned); err == nil {
		t.Fatal("an unsigned share was accepted although an owner key is pinned")
	}
}

func TestVerifiedRejectsDuplicateDelivery(t *testing.T) {
	g, o := recvTestKey(t), recvTestKey(t)
	var out receivedShare
	accept := newVerifiedAcceptor(g, nil, nil, &out)
	payload := recvTestSigned(t, o, g)
	if err := recvTestPush(t, g, accept, payload); err != nil {
		t.Fatalf("first delivery rejected: %v", err)
	}
	if err := recvTestPush(t, g, accept, payload); err == nil {
		t.Fatal("the same delivery ID was accepted twice")
	}
}

func TestVerifiedRejectsDeliveryAddressedToAnotherGuardian(t *testing.T) {
	g, o, elsewhere := recvTestKey(t), recvTestKey(t), recvTestKey(t)
	var out receivedShare
	accept := newVerifiedAcceptor(g, nil, nil, &out)
	if err := recvTestPush(t, g, accept, recvTestSigned(t, o, elsewhere)); err == nil {
		t.Fatal("a delivery addressed to another guardian was accepted")
	}
}
