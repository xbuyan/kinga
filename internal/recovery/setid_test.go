package recovery_test

import (
	"errors"
	"testing"

	"github.com/xbuyan/kinga/internal/bip39"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
)

func setIDTestEntropy() []byte {
	return []byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 11, 12, 13, 14, 15, 16}
}

func TestRecoverWithSetID_AnyTwoSharesRecover(t *testing.T) {
	entropy := setIDTestEntropy()
	want, err := bip39.ToMnemonic(entropy)
	if err != nil {
		t.Fatalf("ToMnemonic returned unexpected error: %v", err)
	}
	shares, err := shamir.Split(entropy)
	if err != nil {
		t.Fatalf("Split returned unexpected error: %v", err)
	}
	for _, p := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		res, err := recovery.RecoverWithSetID([]shamir.Share{shares[p[0]], shares[p[1]]}, recovery.SetID(entropy))
		if err != nil {
			t.Fatalf("pair %v returned unexpected error: %v", p, err)
		}
		if res.Mnemonic != want {
			t.Fatalf("pair %v recovered %q, want %q", p, res.Mnemonic, want)
		}
	}
}

func TestRecoverWithSetID_WrongSetID(t *testing.T) {
	entropy := setIDTestEntropy()
	shares, err := shamir.Split(entropy)
	if err != nil {
		t.Fatalf("Split returned unexpected error: %v", err)
	}
	wrong := recovery.SetID(entropy)
	wrong[0] ^= 0xFF
	_, err = recovery.RecoverWithSetID(shares[:2], wrong)
	if !errors.Is(err, recovery.ErrFingerprintMismatch) {
		t.Fatalf("got %v, want ErrFingerprintMismatch", err)
	}
}

func TestRecoverWithSetID_CorruptedShare(t *testing.T) {
	entropy := setIDTestEntropy()
	shares, err := shamir.Split(entropy)
	if err != nil {
		t.Fatalf("Split returned unexpected error: %v", err)
	}
	bad := shamir.Share{X: shares[1].X, YVal: append([]byte(nil), shares[1].YVal...)}
	bad.YVal[0] ^= 0x01
	_, err = recovery.RecoverWithSetID([]shamir.Share{shares[0], bad}, recovery.SetID(entropy))
	if !errors.Is(err, recovery.ErrFingerprintMismatch) {
		t.Fatalf("got %v, want ErrFingerprintMismatch", err)
	}
}

func TestRecoverWithSetID_WrongShareCountAndBadSetIDLength(t *testing.T) {
	entropy := setIDTestEntropy()
	shares, err := shamir.Split(entropy)
	if err != nil {
		t.Fatalf("Split returned unexpected error: %v", err)
	}
	if _, err := recovery.RecoverWithSetID(shares, recovery.SetID(entropy)); !errors.Is(err, recovery.ErrWrongShareCount) {
		t.Errorf("3 shares: got %v, want ErrWrongShareCount", err)
	}
	if _, err := recovery.RecoverWithSetID(shares[:2], []byte{1, 2, 3}); !errors.Is(err, recovery.ErrFingerprintMismatch) {
		t.Errorf("short set ID: got %v, want ErrFingerprintMismatch", err)
	}
}
