package flow

import (
	"errors"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/passphrase"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

func pick(all []string, idx ...int) []string {
	out := make([]string, len(idx))
	for i, j := range idx {
		out[i] = all[j]
	}
	return out
}

func subsetsOf(n, k int, fn func(idx []int)) {
	var rec func(start int, cur []int)
	rec = func(start int, cur []int) {
		if len(cur) == k {
			fn(append([]int(nil), cur...))
			return
		}
		for i := start; i < n; i++ {
			rec(i+1, append(cur, i))
		}
	}
	rec(0, nil)
}

func walletEntropy(t *testing.T, phrase string) []byte {
	t.Helper()
	e, err := EntropyFromMnemonic(phrase)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func TestSplitWalletKN_EveryKSubsetRecovers(t *testing.T) {
	entropy := walletEntropy(t, publicPhrase)
	for _, c := range []struct{ k, n int }{{2, 2}, {2, 3}, {3, 5}, {4, 7}} {
		setID, enc, err := SplitWalletKN(entropy, c.k, c.n)
		if err != nil || len(enc) != c.n {
			t.Fatalf("SplitWalletKN(%d,%d): %d shares, %v", c.k, c.n, len(enc), err)
		}
		if string(setID) != string(recovery.SetID(entropy)) {
			t.Fatal("set ID is not the entropy's set ID")
		}
		for _, e := range enc {
			if !strings.HasPrefix(e, shareformat.PrefixV2+"-") {
				t.Fatalf("share %q is not version 2", e)
			}
		}
		subsetsOf(c.n, c.k, func(idx []int) {
			got, err := RecoverWalletShares(pick(enc, idx...))
			if err != nil || got != publicPhrase {
				t.Fatalf("%d-of-%d subset %v: %q %v", c.k, c.n, idx, got, err)
			}
		})
	}
}

func TestRecoverWalletShares_WrongCountNamesTheSet(t *testing.T) {
	_, enc, _ := SplitWalletKN(walletEntropy(t, publicPhrase), 3, 5)
	for _, idx := range [][]int{{0}, {0, 1}, {0, 1, 2, 3}} {
		_, err := RecoverWalletShares(pick(enc, idx...))
		if !errors.Is(err, recovery.ErrWrongShareCount) || !strings.Contains(err.Error(), "3-of-5") {
			t.Errorf("%d shares: err = %v", len(idx), err)
		}
	}
	if _, err := RecoverWalletShares(nil); !errors.Is(err, recovery.ErrWrongShareCount) {
		t.Errorf("no shares: err = %v", err)
	}
}

func TestRecoverWalletShares_SetParamsAndDuplicateChecks(t *testing.T) {
	e1 := walletEntropy(t, publicPhrase)
	other := strings.Repeat("zoo ", 11) + "wrong"
	e2 := walletEntropy(t, other)
	_, a, _ := SplitWalletKN(e1, 3, 5)
	_, b, _ := SplitWalletKN(e2, 3, 5)

	var sm *SetMismatchError
	if _, err := RecoverWalletShares([]string{a[0], a[1], b[2]}); !errors.As(err, &sm) || !errors.Is(err, ErrSetMismatch) {
		t.Errorf("mixed sets: err = %v", err)
	}
	var same *SameShareError
	if _, err := RecoverWalletShares([]string{a[0], a[1], a[1]}); !errors.As(err, &same) || same.X != 2 {
		t.Errorf("duplicate share: err = %v", err)
	}

	// Same set ID, different declared shape: forged, since Split never does this.
	setID := recovery.SetID(e1)
	s1 := shamir.Share{X: 1, YVal: make([]byte, 16)}
	x, _ := shareformat.EncodeKN(s1, setID, shareformat.Params{K: 3, N: 5})
	y, _ := shareformat.EncodeKN(shamir.Share{X: 2, YVal: make([]byte, 16)}, setID, shareformat.Params{K: 2, N: 3})
	var pm *ParamsMismatchError
	if _, err := RecoverWalletShares([]string{x, y}); !errors.As(err, &pm) {
		t.Errorf("shape mismatch: err = %v", err)
	}
}

func TestRecoverWalletShares_AlteredShareFailsFingerprint(t *testing.T) {
	e := walletEntropy(t, publicPhrase)
	setID, enc, _ := SplitWalletKN(e, 3, 5)
	sh, id, p, err := shareformat.DecodeAny(enc[0])
	if err != nil {
		t.Fatal(err)
	}
	sh.YVal[0] ^= 0xFF // valid checksum after re-encoding, wrong value
	forged, _ := shareformat.EncodeKN(sh, id, p)
	if _, err := RecoverWalletShares([]string{forged, enc[1], enc[2]}); !errors.Is(err, recovery.ErrFingerprintMismatch) {
		t.Errorf("altered share: err = %v (set ID %x)", err, setID)
	}
}

func TestRecoverWalletShares_ReadsVersion1(t *testing.T) {
	e := walletEntropy(t, publicPhrase)
	_, enc, err := SplitWallet(e)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RecoverWalletShares(pick(enc, 0, 2))
	if err != nil || got != publicPhrase {
		t.Fatalf("v1 pair: %q %v", got, err)
	}
	if _, err := RecoverWalletShares(pick(enc, 1)); !errors.Is(err, recovery.ErrWrongShareCount) {
		t.Errorf("v1 single: err = %v", err)
	}
	if _, err := RecoverWalletShares(enc); !errors.Is(err, recovery.ErrWrongShareCount) {
		t.Errorf("v1 all three: err = %v", err)
	}
}

func TestRecoverWalletShares_DecodeErrorNamesTheShare(t *testing.T) {
	_, enc, _ := SplitWalletKN(walletEntropy(t, publicPhrase), 2, 3)
	bad := enc[1][:len(enc[1])-1] + "0"
	if enc[1] == bad {
		bad = enc[1][:len(enc[1])-1] + "1"
	}
	_, err := RecoverWalletShares([]string{enc[0], bad})
	if !errors.Is(err, shareformat.ErrChecksum) || !strings.Contains(err.Error(), "share 2") {
		t.Errorf("err = %v", err)
	}
}

func TestSplitKN_RejectsBadParams(t *testing.T) {
	e := walletEntropy(t, publicPhrase)
	for _, c := range []struct{ k, n int }{{1, 3}, {4, 3}, {2, 256}} {
		if _, _, err := SplitWalletKN(e, c.k, c.n); !errors.Is(err, shamir.ErrInvalidParams) {
			t.Errorf("wallet %d-of-%d: err = %v", c.k, c.n, err)
		}
		if _, _, err := SplitPassphraseKN("long random pass phrase", c.k, c.n); !errors.Is(err, shamir.ErrInvalidParams) {
			t.Errorf("passphrase %d-of-%d: err = %v", c.k, c.n, err)
		}
	}
}

func TestPassphraseKN_RoundTripAndFailures(t *testing.T) {
	const pass = "correct horse battery staple 7"
	setID, enc, err := SplitPassphraseKN(pass, 3, 5)
	if err != nil || len(enc) != 5 || len(setID) != recovery.SetIDLen {
		t.Fatalf("SplitPassphraseKN: %d shares, %v", len(enc), err)
	}
	subsetsOf(5, 3, func(idx []int) {
		got, err := RecoverPassphraseShares(pick(enc, idx...))
		if err != nil || got != pass {
			t.Fatalf("subset %v: %q %v", idx, got, err)
		}
	})
	if _, err := RecoverPassphraseShares(pick(enc, 0, 1)); !errors.Is(err, recovery.ErrWrongShareCount) {
		t.Errorf("two of 3-of-5: err = %v", err)
	}
	// A passphrase share is not a wallet share.
	if _, err := RecoverWalletShares(pick(enc, 0, 1, 2)); !errors.Is(err, shareformat.ErrWrongPrefix) {
		t.Errorf("passphrase shares as wallet: err = %v", err)
	}
	// Altered value with a valid checksum surfaces passphrase.ErrCorrupt.
	sh, id, p, _ := shareformat.DecodePassphraseAny(enc[0])
	sh.YVal[3] ^= 0x01
	forged, _ := shareformat.EncodePassphraseKN(sh, id, p)
	if _, err := RecoverPassphraseShares([]string{forged, enc[1], enc[2]}); !errors.Is(err, passphrase.ErrCorrupt) {
		t.Errorf("altered passphrase share: err = %v", err)
	}
}

func TestPassphraseV1StillRecovers(t *testing.T) {
	_, enc, err := SplitPassphrase("another long passphrase 42")
	if err != nil {
		t.Fatal(err)
	}
	got, err := RecoverPassphraseShares(pick(enc, 1, 2))
	if err != nil || got != "another long passphrase 42" {
		t.Fatalf("v1 passphrase: %q %v", got, err)
	}
}
