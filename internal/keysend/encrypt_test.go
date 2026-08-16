package keysend

import (
	"bytes"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
)

// TestEncryptDecrypt_RoundTrip proves the full ECIES flow: encrypt to
// a guardian's pubkey, decrypt with the matching private key, recover
// the exact original plaintext.
func TestEncryptDecrypt_RoundTrip(t *testing.T) {
	guardianPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate guardian keypair: %v", err)
	}
	guardianPub := guardianPriv.PubKey()
	guardianPubHex := hexEncode(guardianPub.SerializeCompressed())

	plaintext := []byte("this is a 16-byte shamir share YVal, or any secret payload")

	enc, err := EncryptShare(guardianPubHex, plaintext)
	if err != nil {
		t.Fatalf("EncryptShare() returned unexpected error: %v", err)
	}

	if bytes.Equal(enc.Ciphertext, plaintext) {
		t.Fatal("ciphertext equals plaintext — encryption did not occur")
	}

	decrypted, err := DecryptShare(guardianPriv, enc)
	if err != nil {
		t.Fatalf("DecryptShare() returned unexpected error: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("decrypted = %q, want %q", decrypted, plaintext)
	}
}

// TestDecryptShare_WrongPrivateKeyFails proves that only the intended
// guardian's private key can decrypt — a different, unrelated private
// key must fail cleanly, not return garbage.
func TestDecryptShare_WrongPrivateKeyFails(t *testing.T) {
	guardianPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate guardian keypair: %v", err)
	}
	wrongPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate unrelated keypair: %v", err)
	}

	plaintext := []byte("secret share data")
	enc, err := EncryptShare(hexEncode(guardianPriv.PubKey().SerializeCompressed()), plaintext)
	if err != nil {
		t.Fatalf("EncryptShare() returned unexpected error: %v", err)
	}

	_, err = DecryptShare(wrongPriv, enc)
	if err == nil {
		t.Fatal("DecryptShare() with the wrong private key succeeded, want error")
	}
}

// TestDecryptShare_TamperedCiphertextFails proves AES-GCM's built-in
// authentication catches ciphertext tampering — the AEAD property
// this whole scheme relies on for integrity, not just confidentiality.
func TestDecryptShare_TamperedCiphertextFails(t *testing.T) {
	guardianPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate guardian keypair: %v", err)
	}

	plaintext := []byte("secret share data")
	enc, err := EncryptShare(hexEncode(guardianPriv.PubKey().SerializeCompressed()), plaintext)
	if err != nil {
		t.Fatalf("EncryptShare() returned unexpected error: %v", err)
	}

	tampered := *enc
	tampered.Ciphertext = append([]byte(nil), enc.Ciphertext...)
	tampered.Ciphertext[0] ^= 0xFF

	_, err = DecryptShare(guardianPriv, &tampered)
	if err == nil {
		t.Fatal("DecryptShare() with tampered ciphertext succeeded, want error")
	}
}

// TestEncryptShare_RejectsInvalidPubKey checks input validation on the
// guardian pubkey itself.
func TestEncryptShare_RejectsInvalidPubKey(t *testing.T) {
	_, err := EncryptShare("not-valid-hex-or-a-pubkey", []byte("data"))
	if err == nil {
		t.Fatal("EncryptShare() with invalid pubkey succeeded, want error")
	}
}
