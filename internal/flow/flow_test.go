package flow

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/passphrase"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

// publicPhrase is the widely published BIP39 test vector, not a real wallet.
var publicPhrase = strings.Repeat("abandon ", 11) + "about"

func TestEntropyFromMnemonic_PublicVector(t *testing.T) {
	got, err := EntropyFromMnemonic("  " + publicPhrase + "\n")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !bytes.Equal(got, make([]byte, 16)) {
		t.Errorf("entropy = %x, want 16 zero bytes", got)
	}
}

func TestEntropyFromMnemonic_BadWordCount(t *testing.T) {
	_, err := EntropyFromMnemonic("abandon abandon abandon")
	if err == nil || !strings.Contains(err.Error(), "got 3") {
		t.Fatalf("error = %v, want a word-count error mentioning got 3", err)
	}
}

func TestWalletRoundTrip(t *testing.T) {
	entropy, err := EntropyFromMnemonic(publicPhrase)
	if err != nil {
		t.Fatal(err)
	}
	setID, enc, err := SplitWallet(entropy)
	if err != nil || len(enc) != 3 {
		t.Fatalf("SplitWallet: %d shares, err %v", len(enc), err)
	}
	a, aID, err := shareformat.Decode(enc[0])
	if err != nil {
		t.Fatal(err)
	}
	b, bID, err := shareformat.Decode(enc[2])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aID, setID) || !bytes.Equal(bID, setID) {
		t.Fatal("decoded set IDs differ from SplitWallet's set ID")
	}
	if err := CheckPair(a, aID, b, bID); err != nil {
		t.Fatalf("CheckPair: %v", err)
	}
	got, err := RecoverWallet([]shamir.Share{a, b}, setID)
	if err != nil || got != publicPhrase {
		t.Fatalf("RecoverWallet = %q, %v; want the public phrase", got, err)
	}
}

func TestPassphraseRoundTrip(t *testing.T) {
	const pass = " test phrase only"
	setID, enc, err := SplitPassphrase(pass)
	if err != nil || len(enc) != 3 {
		t.Fatalf("SplitPassphrase: %d shares, err %v", len(enc), err)
	}
	a, aID, err := shareformat.DecodePassphrase(enc[1])
	if err != nil {
		t.Fatal(err)
	}
	b, bID, err := shareformat.DecodePassphrase(enc[2])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(aID, setID) || !bytes.Equal(bID, setID) {
		t.Fatal("decoded set IDs differ from SplitPassphrase's set ID")
	}
	if err := CheckPair(a, aID, b, bID); err != nil {
		t.Fatalf("CheckPair: %v", err)
	}
	got, err := RecoverPassphrase([]shamir.Share{a, b})
	if err != nil || got != pass {
		t.Fatalf("RecoverPassphrase = %q, %v; want %q", got, err, pass)
	}
}

// decodedWallet splits a phrase and returns its decoded shares and set ID.
func decodedWallet(t *testing.T, phrase string) ([]shamir.Share, []byte) {
	t.Helper()
	entropy, err := EntropyFromMnemonic(phrase)
	if err != nil {
		t.Fatal(err)
	}
	setID, enc, err := SplitWallet(entropy)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]shamir.Share, len(enc))
	for i, e := range enc {
		out[i], _, err = shareformat.Decode(e)
		if err != nil {
			t.Fatal(err)
		}
	}
	return out, setID
}

func TestCheckPair_MismatchedSets(t *testing.T) {
	a, aID := decodedWallet(t, publicPhrase)
	b, bID := decodedWallet(t, strings.Repeat("zoo ", 11)+"wrong")
	err := CheckPair(a[0], aID, b[1], bID)
	if !errors.Is(err, ErrSetMismatch) {
		t.Fatalf("err = %v, want ErrSetMismatch", err)
	}
}

func TestCheckPair_SameShare(t *testing.T) {
	a, id := decodedWallet(t, publicPhrase)
	err := CheckPair(a[1], id, a[1], id)
	var same *SameShareError
	if !errors.Is(err, ErrSameShare) || !errors.As(err, &same) || same.X != int(a[1].X) {
		t.Fatalf("err = %v, want SameShareError for share %d", err, a[1].X)
	}
}

func TestDecode_CorruptedAndWrongPrefix(t *testing.T) {
	_, enc, err := SplitWallet(make([]byte, 16))
	if err != nil {
		t.Fatal(err)
	}
	bad := []byte(enc[0])
	last := len(bad) - 1
	if bad[last] == '0' {
		bad[last] = '1'
	} else {
		bad[last] = '0'
	}
	if _, _, err := shareformat.Decode(string(bad)); !errors.Is(err, shareformat.ErrChecksum) {
		t.Errorf("corrupted share: err = %v, want ErrChecksum", err)
	}
	_, penc, err := SplitPassphrase("x")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := shareformat.Decode(penc[0]); !errors.Is(err, shareformat.ErrWrongPrefix) {
		t.Errorf("wrong prefix: err = %v, want ErrWrongPrefix", err)
	}
}

func TestRecoverPassphrase_CorruptShare(t *testing.T) {
	_, enc, err := SplitPassphrase("test phrase only")
	if err != nil {
		t.Fatal(err)
	}
	a, _, err := shareformat.DecodePassphrase(enc[1])
	if err != nil {
		t.Fatal(err)
	}
	b, _, err := shareformat.DecodePassphrase(enc[2])
	if err != nil {
		t.Fatal(err)
	}
	b.YVal = append([]byte(nil), b.YVal...)
	b.YVal[0] ^= 0xFF
	_, err = RecoverPassphrase([]shamir.Share{a, b})
	if !errors.Is(err, passphrase.ErrCorrupt) {
		t.Fatalf("err = %v, want passphrase.ErrCorrupt", err)
	}
}
