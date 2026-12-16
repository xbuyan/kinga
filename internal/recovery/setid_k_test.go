package recovery_test

import (
	"errors"
	"testing"

	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
)

func TestRecoverWithSetIDK_ThreeOfFive(t *testing.T) {
	entropy := setIDTestEntropy()
	shares, err := shamir.SplitKN(entropy, 3, 5)
	if err != nil {
		t.Fatal(err)
	}
	id := recovery.SetID(entropy)

	res, err := recovery.RecoverWithSetIDK([]shamir.Share{shares[4], shares[0], shares[2]}, id, 3)
	if err != nil || string(res.Entropy) != string(entropy) {
		t.Fatalf("3 of 5: %v", err)
	}
	if _, err := recovery.RecoverWithSetIDK(shares[:2], id, 3); !errors.Is(err, recovery.ErrWrongShareCount) {
		t.Errorf("2 shares: err = %v", err)
	}
	if _, err := recovery.RecoverWithSetIDK(shares[:4], id, 3); !errors.Is(err, recovery.ErrWrongShareCount) {
		t.Errorf("4 shares: err = %v", err)
	}
	if _, err := recovery.RecoverWithSetIDK(shares[:1], id, 1); !errors.Is(err, recovery.ErrShareCombination) {
		t.Errorf("k=1: err = %v", err)
	}
	// Wrong k interpolates to the wrong secret, caught by the set ID.
	if _, err := recovery.RecoverWithSetIDK(shares[:2], id, 2); !errors.Is(err, recovery.ErrFingerprintMismatch) {
		t.Errorf("2 shares treated as k=2: err = %v", err)
	}
}
