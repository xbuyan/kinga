package recovery

import (
	"errors"
	"testing"

	"github.com/xbuyan/kinga/internal/bip39"
	"github.com/xbuyan/kinga/internal/shamir"
)

// TestRecover_ValidReconstruction proves the full composed flow works:
// generate -> split -> combine two shares -> recover the exact mnemonic.
func TestRecover_ValidReconstruction(t *testing.T) {
	entropy, err := bip39.Generate()
	if err != nil {
		t.Fatalf("Generate() returned unexpected error: %v", err)
	}
	wantMnemonic, err := bip39.ToMnemonic(entropy)
	if err != nil {
		t.Fatalf("ToMnemonic() returned unexpected error: %v", err)
	}

	shares, err := shamir.Split(entropy)
	if err != nil {
		t.Fatalf("Split() returned unexpected error: %v", err)
	}

	result, err := Recover([]shamir.Share{shares[0], shares[1]})
	if err != nil {
		t.Fatalf("Recover() returned unexpected error: %v", err)
	}
	if result.Mnemonic != wantMnemonic {
		t.Fatalf("Recover() mnemonic = %q, want %q", result.Mnemonic, wantMnemonic)
	}
}

// TestRecover_WrongShareCount checks both under- and over-supplied shares.
func TestRecover_WrongShareCount(t *testing.T) {
	entropy, err := bip39.Generate()
	if err != nil {
		t.Fatalf("Generate() returned unexpected error: %v", err)
	}
	shares, err := shamir.Split(entropy)
	if err != nil {
		t.Fatalf("Split() returned unexpected error: %v", err)
	}

	t.Run("one share", func(t *testing.T) {
		_, err := Recover(shares[:1])
		if !errors.Is(err, ErrWrongShareCount) {
			t.Fatalf("Recover(1 share) error = %v, want ErrWrongShareCount", err)
		}
	})
	t.Run("three shares", func(t *testing.T) {
		_, err := Recover(shares)
		if !errors.Is(err, ErrWrongShareCount) {
			t.Fatalf("Recover(3 shares) error = %v, want ErrWrongShareCount", err)
		}
	})
	t.Run("zero shares", func(t *testing.T) {
		_, err := Recover(nil)
		if !errors.Is(err, ErrWrongShareCount) {
			t.Fatalf("Recover(0 shares) error = %v, want ErrWrongShareCount", err)
		}
	})
}

// TestRecover_MismatchedShares proves combining two shares from
// different, unrelated secrets is caught — not silently "succeeding"
// with garbage output.
func TestRecover_MismatchedShares(t *testing.T) {
	entropyA, err := bip39.Generate()
	if err != nil {
		t.Fatalf("Generate() returned unexpected error: %v", err)
	}
	entropyB, err := bip39.Generate()
	if err != nil {
		t.Fatalf("Generate() returned unexpected error: %v", err)
	}

	sharesA, err := shamir.Split(entropyA)
	if err != nil {
		t.Fatalf("Split() returned unexpected error: %v", err)
	}
	sharesB, err := shamir.Split(entropyB)
	if err != nil {
		t.Fatalf("Split() returned unexpected error: %v", err)
	}

	// One share from secret A, one from secret B — same x-coordinate
	// convention, but not from the same polynomial.
	_, err = Recover([]shamir.Share{sharesA[0], sharesB[1]})
	if err == nil {
		t.Fatal("Recover() with mismatched shares from different secrets succeeded, want error")
	}
	if !errors.Is(err, ErrChecksumFailed) && !errors.Is(err, ErrShareCombination) {
		t.Fatalf("Recover() with mismatched shares returned unexpected error type: %v", err)
	}
}

// TestRecover_CorruptedShare proves a single bit-flipped share is
// caught by checksum validation, not silently accepted.
func TestRecover_CorruptedShare(t *testing.T) {
	entropy, err := bip39.Generate()
	if err != nil {
		t.Fatalf("Generate() returned unexpected error: %v", err)
	}
	shares, err := shamir.Split(entropy)
	if err != nil {
		t.Fatalf("Split() returned unexpected error: %v", err)
	}

	corrupted := shares[0]
	corrupted.YVal = append([]byte(nil), corrupted.YVal...)
	corrupted.YVal[0] ^= 0xFF

	_, err = Recover([]shamir.Share{corrupted, shares[1]})
	if err == nil {
		t.Fatal("Recover() with a corrupted share succeeded, want error")
	}
	if !errors.Is(err, ErrChecksumFailed) {
		t.Fatalf("Recover() with corrupted share error = %v, want ErrChecksumFailed", err)
	}
}

// TestRecover_InvalidShareCombination proves shamir.Combine-level
// rejection (e.g. duplicate x-coordinates) surfaces as
// ErrShareCombination, distinct from a checksum failure.
func TestRecover_InvalidShareCombination(t *testing.T) {
	a := shamir.Share{X: 1, YVal: make([]byte, 16)}
	b := shamir.Share{X: 1, YVal: make([]byte, 16)} // duplicate x

	_, err := Recover([]shamir.Share{a, b})
	if !errors.Is(err, ErrShareCombination) {
		t.Fatalf("Recover() with duplicate x-coordinates error = %v, want ErrShareCombination", err)
	}
}
