package main

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/xbuyan/kinga/internal/keysend"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

func recvTestKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return priv
}

func recvTestEncrypt(t *testing.T, pub *btcec.PublicKey, plaintext string) *keysend.EncryptedShare {
	t.Helper()
	enc, err := keysend.EncryptShare(hex.EncodeToString(pub.SerializeCompressed()), []byte(plaintext))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	return enc
}

func recvTestWalletShare(t *testing.T, setID []byte) string {
	t.Helper()
	s, err := shareformat.Encode(shamir.Share{X: 2, YVal: bytes.Repeat([]byte{0x11}, 16)}, setID)
	if err != nil {
		t.Fatalf("encode wallet share: %v", err)
	}
	return s
}

func recvTestPassphraseShare(t *testing.T, setID []byte) string {
	t.Helper()
	s, err := shareformat.EncodePassphrase(shamir.Share{X: 3, YVal: bytes.Repeat([]byte{0x22}, 32)}, setID)
	if err != nil {
		t.Fatalf("encode passphrase share: %v", err)
	}
	return s
}

func TestShareAcceptor_AcceptsAWalletShare(t *testing.T) {
	priv := recvTestKey(t)
	setID := bytes.Repeat([]byte{0xAB}, recovery.SetIDLen)
	text := recvTestWalletShare(t, setID)

	var out receivedShare
	if err := newShareAcceptor(priv, nil, &out)(recvTestEncrypt(t, priv.PubKey(), text)); err != nil {
		t.Fatalf("expected the share to be accepted: %v", err)
	}
	if out.Canonical != text || out.Share.X != 2 || out.IsPassphrase || !bytes.Equal(out.SetID, setID) {
		t.Fatalf("unexpected result: %+v", out)
	}
}

func TestShareAcceptor_AcceptsAPassphraseShare(t *testing.T) {
	priv := recvTestKey(t)
	setID := bytes.Repeat([]byte{0xCD}, recovery.SetIDLen)
	text := recvTestPassphraseShare(t, setID)

	var out receivedShare
	if err := newShareAcceptor(priv, nil, &out)(recvTestEncrypt(t, priv.PubKey(), text)); err != nil {
		t.Fatalf("expected the share to be accepted: %v", err)
	}
	if out.Canonical != text || out.Share.X != 3 || !out.IsPassphrase {
		t.Fatalf("unexpected result: %+v", out)
	}
}

func TestShareAcceptor_RejectsAPaymentForAnotherKey(t *testing.T) {
	priv, other := recvTestKey(t), recvTestKey(t)
	text := recvTestWalletShare(t, bytes.Repeat([]byte{0xAB}, recovery.SetIDLen))

	var out receivedShare
	if err := newShareAcceptor(priv, nil, &out)(recvTestEncrypt(t, other.PubKey(), text)); err == nil {
		t.Fatal("a payment encrypted to another key must be rejected")
	}
	if out.Canonical != "" {
		t.Fatalf("a rejected payment must leave the result empty: %+v", out)
	}
}

func TestShareAcceptor_RejectsDataThatIsNotAShare(t *testing.T) {
	priv := recvTestKey(t)
	var out receivedShare
	if err := newShareAcceptor(priv, nil, &out)(recvTestEncrypt(t, priv.PubKey(), "hello")); err == nil {
		t.Fatal("plaintext that is not a Kinga share must be rejected")
	}
	if out.Canonical != "" {
		t.Fatalf("a rejected payment must leave the result empty: %+v", out)
	}
}

func TestShareAcceptor_RejectsAShareWithABadChecksum(t *testing.T) {
	priv := recvTestKey(t)
	good := recvTestWalletShare(t, bytes.Repeat([]byte{0xAB}, recovery.SetIDLen))
	repl := "0"
	if strings.HasSuffix(good, "0") {
		repl = "1"
	}
	bad := good[:len(good)-1] + repl

	var out receivedShare
	if err := newShareAcceptor(priv, nil, &out)(recvTestEncrypt(t, priv.PubKey(), bad)); err == nil {
		t.Fatal("a share with a bad checksum must be rejected")
	}
}

func TestShareAcceptor_ChecksTheExpectedSetID(t *testing.T) {
	priv := recvTestKey(t)
	setID := bytes.Repeat([]byte{0xAB}, recovery.SetIDLen)
	other := bytes.Repeat([]byte{0xEF}, recovery.SetIDLen)
	text := recvTestWalletShare(t, setID)

	var rejected receivedShare
	if err := newShareAcceptor(priv, other, &rejected)(recvTestEncrypt(t, priv.PubKey(), text)); err == nil {
		t.Fatal("a share from a different set must be rejected")
	}
	if rejected.Canonical != "" {
		t.Fatalf("a rejected share must leave the result empty: %+v", rejected)
	}

	var accepted receivedShare
	if err := newShareAcceptor(priv, setID, &accepted)(recvTestEncrypt(t, priv.PubKey(), text)); err != nil {
		t.Fatalf("a share from the expected set must be accepted: %v", err)
	}
}

func TestParseExpectedSetID(t *testing.T) {
	good := strings.Repeat("ab", recovery.SetIDLen)
	b, err := parseExpectedSetID("  " + strings.ToUpper(good) + " ")
	if err != nil || hex.EncodeToString(b) != good {
		t.Fatalf("got %x, %v", b, err)
	}
	if _, err := parseExpectedSetID("abcd"); err == nil {
		t.Fatal("a set ID of the wrong length must be rejected")
	}
	if _, err := parseExpectedSetID(strings.Repeat("zz", recovery.SetIDLen)); err == nil {
		t.Fatal("a set ID that is not hex must be rejected")
	}
}
