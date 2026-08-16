package keysend

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"

	"crypto/sha256"
	"encoding/hex"

	"github.com/btcsuite/btcd/btcec/v2"
	"golang.org/x/crypto/hkdf"
)

// EncryptedShare bundles everything a guardian's node needs to decrypt
// a share: the ephemeral public key (for the guardian to redo ECDH),
// the AEAD nonce, and the ciphertext itself. All fields are safe to
// transmit in the open — none of them alone reveal the share; only
// the guardian's private key, combined with the ephemeral pubkey, can
// derive the decryption key.
type EncryptedShare struct {
	EphemeralPubKey []byte // compressed secp256k1 pubkey, 33 bytes
	Nonce           []byte // AES-GCM nonce, 12 bytes
	Ciphertext      []byte
}

// EncryptShare encrypts a Shamir share to a guardian's Lightning node
// public key using ECIES: fresh ephemeral ECDH keypair, HKDF-SHA256 to
// derive a symmetric key from the raw ECDH shared point, then
// AES-256-GCM for authenticated encryption. The guardian's node,
// holding the matching private key, is the only party able to
// reconstruct the same shared secret and thus the same decryption key.
func EncryptShare(guardianPubKeyHex string, plaintext []byte) (*EncryptedShare, error) {
	guardianPubKey, err := parsePubKeyHex(guardianPubKeyHex)
	if err != nil {
		return nil, fmt.Errorf("keysend: invalid guardian pubkey: %w", err)
	}

	// Fresh ephemeral keypair — never reused across encryptions. Reusing
	// an ephemeral key would let anyone who breaks one encryption derive
	// the same shared secret for every other share encrypted with it.
	ephemeralPriv, err := btcec.NewPrivateKey()
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to generate ephemeral key: %w", err)
	}

	sharedSecret := deriveSharedSecret(ephemeralPriv, guardianPubKey)

	key, err := deriveSymmetricKey(sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to derive symmetric key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to init AES-GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("keysend: failed to generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)

	return &EncryptedShare{
		EphemeralPubKey: ephemeralPriv.PubKey().SerializeCompressed(),
		Nonce:           nonce,
		Ciphertext:      ciphertext,
	}, nil
}

// DecryptShare reverses EncryptShare, given the guardian's own private
// key. This runs on the guardian's node, not the distributor's — the
// distributor never holds guardian private keys.
func DecryptShare(guardianPrivKey *btcec.PrivateKey, enc *EncryptedShare) ([]byte, error) {
	ephemeralPubKey, err := btcec.ParsePubKey(enc.EphemeralPubKey)
	if err != nil {
		return nil, fmt.Errorf("keysend: invalid ephemeral pubkey in encrypted share: %w", err)
	}

	sharedSecret := deriveSharedSecret(guardianPrivKey, ephemeralPubKey)

	key, err := deriveSymmetricKey(sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to derive symmetric key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to init AES cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to init AES-GCM: %w", err)
	}

	plaintext, err := gcm.Open(nil, enc.Nonce, enc.Ciphertext, nil)
	if err != nil {
		// AES-GCM authentication failure — either the ciphertext was
		// tampered with, or the wrong private key was used. Never
		// return a partial or best-effort plaintext here.
		return nil, fmt.Errorf("keysend: decryption failed (tampered ciphertext or wrong key): %w", err)
	}

	return plaintext, nil
}

// deriveSharedSecret performs ECDH between priv and pub using btcec's
// audited GenerateSharedSecret (RFC 4753), which internally handles
// the scalar multiplication and returns the shared point's x-coordinate
// per RFC5903 §9 — the same function LND itself uses for onion routing
// ECDH. No custom elliptic-curve arithmetic needed.
func deriveSharedSecret(priv *btcec.PrivateKey, pub *btcec.PublicKey) []byte {
	return btcec.GenerateSharedSecret(priv, pub)
}

// deriveSymmetricKey runs the raw ECDH shared point through HKDF-SHA256
// to produce a 32-byte AES-256 key. The raw ECDH output must never be
// used directly as a key — it is not uniformly random the way a proper
// key needs to be, and HKDF is the standard fix.
func deriveSymmetricKey(sharedSecret []byte) ([]byte, error) {
	kdf := hkdf.New(sha256.New, sharedSecret, nil, []byte("kinga-keysend-v1"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(kdf, key); err != nil {
		return nil, fmt.Errorf("hkdf read failed: %w", err)
	}
	return key, nil
}

func parsePubKeyHex(hexStr string) (*btcec.PublicKey, error) {
	b, err := hexDecodeStr(hexStr)
	if err != nil {
		return nil, err
	}
	return btcec.ParsePubKey(b)
}
func hexDecodeStr(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("not valid hex: %w", err)
	}
	return b, nil
}
func hexEncode(b []byte) string {
	return hex.EncodeToString(b)
}
