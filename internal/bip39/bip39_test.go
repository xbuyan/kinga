package bip39

import (
	"bytes"
	"testing"
)

// TestGenerate_Length verifies Generate() always returns exactly 16 bytes.
func TestGenerate_Length(t *testing.T) {
	entropy, err := Generate()
	if err != nil {
		t.Fatalf("Generate() returned unexpected error: %v", err)
	}
	if len(entropy) != entropyBytes {
		t.Fatalf("Generate() returned %d bytes, want %d", len(entropy), entropyBytes)
	}
}

// TestGenerate_Uniqueness is a weak but meaningful sanity check that
// Generate() is actually drawing from a random source, not returning a
// fixed or zeroed buffer. Two calls producing identical output would
// indicate a catastrophic bug (e.g. rand.Read silently failing and
// leaving the zero-value buffer).
func TestGenerate_Uniqueness(t *testing.T) {
	a, err := Generate()
	if err != nil {
		t.Fatalf("Generate() returned unexpected error: %v", err)
	}
	b, err := Generate()
	if err != nil {
		t.Fatalf("Generate() returned unexpected error: %v", err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two consecutive Generate() calls returned identical entropy — randomness source is likely broken")
	}
}

// TestToMnemonic_RejectsWrongLength enforces the hard boundary: entropy
// that is not exactly 16 bytes must be rejected, never padded or truncated.
func TestToMnemonic_RejectsWrongLength(t *testing.T) {
	cases := []struct {
		name string
		in   []byte
	}{
		{"empty", []byte{}},
		{"too short", make([]byte, 15)},
		{"too long", make([]byte, 17)},
		{"nil", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ToMnemonic(c.in)
			if err == nil {
				t.Fatalf("ToMnemonic(%d bytes) succeeded, want error", len(c.in))
			}
		})
	}
}

// TestToMnemonic_KnownVector checks ToMnemonic against a fixed, published
// BIP39 test vector rather than round-tripping against our own FromMnemonic.
// This is the test that actually proves we're correctly wired to go-bip39's
// spec-correct implementation — a round-trip test alone would only prove
// ToMnemonic and FromMnemonic agree with each other, not that either is
// correct against the BIP39 standard.
func TestToMnemonic_KnownVector(t *testing.T) {
	// All-zero 16-byte entropy is a standard published BIP39 test vector.
	entropy := make([]byte, entropyBytes) // all zero bytes
	want := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

	got, err := ToMnemonic(entropy)
	if err != nil {
		t.Fatalf("ToMnemonic() returned unexpected error: %v", err)
	}
	if got != want {
		t.Fatalf("ToMnemonic() = %q, want %q", got, want)
	}
}

// TestFromMnemonic_KnownVector is the reverse of the above — same published
// vector, checked in the decode direction.
func TestFromMnemonic_KnownVector(t *testing.T) {
	mnemonic := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
	want := make([]byte, entropyBytes) // all zero

	got, err := FromMnemonic(mnemonic)
	if err != nil {
		t.Fatalf("FromMnemonic() returned unexpected error: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("FromMnemonic() = %x, want %x", got, want)
	}
}

// TestRoundTrip_GenerateToFrom proves the three functions integrate
// correctly end-to-end: Generate -> ToMnemonic -> FromMnemonic must
// recover the exact original entropy. This is integration coverage,
// not a substitute for the known-vector tests above.
func TestRoundTrip_GenerateToFrom(t *testing.T) {
	original, err := Generate()
	if err != nil {
		t.Fatalf("Generate() returned unexpected error: %v", err)
	}

	mnemonic, err := ToMnemonic(original)
	if err != nil {
		t.Fatalf("ToMnemonic() returned unexpected error: %v", err)
	}

	recovered, err := FromMnemonic(mnemonic)
	if err != nil {
		t.Fatalf("FromMnemonic() returned unexpected error: %v", err)
	}

	if !bytes.Equal(original, recovered) {
		t.Fatalf("round trip mismatch: got %x, want %x", recovered, original)
	}
}

// TestFromMnemonic_RejectsCorruptedChecksum is the test that matters most
// for the whole project: it proves a single mistyped word is caught as a
// hard error, never silently accepted as valid entropy. This is the exact
// failure mode discussed for Component 3 — a wrong reconstructed wallet
// must never look like a successful recovery.
func TestFromMnemonic_RejectsCorruptedChecksum(t *testing.T) {
	// Valid vector with the last word altered — changes the checksum bits
	// without changing word count, so it tests checksum validation
	// specifically, not "malformed input" in general.
	corrupted := "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon zoo"

	_, err := FromMnemonic(corrupted)
	if err == nil {
		t.Fatal("FromMnemonic() accepted a mnemonic with an invalid checksum, want error")
	}
}

// TestFromMnemonic_RejectsWrongWordCount checks the malformed-input path
// distinctly from the checksum-failure path above — these are the two
// failure categories IsMnemonicValid conflates if not checked separately
// from EntropyFromMnemonic.
func TestFromMnemonic_RejectsWrongWordCount(t *testing.T) {
	_, err := FromMnemonic("abandon abandon abandon")
	if err == nil {
		t.Fatal("FromMnemonic() accepted a mnemonic with wrong word count, want error")
	}
}
