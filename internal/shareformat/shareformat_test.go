package shareformat

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/bip39"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
)

// Public BIP39 test vector — never a real wallet.
const testMnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func fixedShare() (shamir.Share, []byte) {
	y := make([]byte, 16)
	for i := range y {
		y[i] = byte(i*7 + 3)
	}
	setID := make([]byte, recovery.SetIDLen)
	for i := range setID {
		setID[i] = byte(0xA0 + i)
	}
	return shamir.Share{X: 2, YVal: y}, setID
}

func TestRoundTrip(t *testing.T) {
	s, setID := fixedShare()
	enc, err := Encode(s, setID)
	if err != nil {
		t.Fatalf("Encode returned unexpected error: %v", err)
	}
	if !strings.HasPrefix(enc, Prefix+"-") {
		t.Fatalf("encoded share %q does not start with %q", enc, Prefix+"-")
	}
	got, gotID, err := Decode(enc)
	if err != nil {
		t.Fatalf("Decode returned unexpected error: %v", err)
	}
	if got.X != s.X || !bytes.Equal(got.YVal, s.YVal) || !bytes.Equal(gotID, setID) {
		t.Fatalf("round trip mismatch: got x=%d y=%x id=%x", got.X, got.YVal, gotID)
	}
}

func TestDecode_ToleratesFormatting(t *testing.T) {
	s, setID := fixedShare()
	enc, err := Encode(s, setID)
	if err != nil {
		t.Fatalf("Encode returned unexpected error: %v", err)
	}
	variants := map[string]string{
		"upper case":             strings.ToUpper(enc),
		"spaces for dashes":      strings.ReplaceAll(enc, "-", " "),
		"no separators":          strings.ReplaceAll(enc, "-", ""),
		"surrounding whitespace": "  " + enc + " \n",
	}
	for name, v := range variants {
		got, _, err := Decode(v)
		if err != nil {
			t.Errorf("%s: Decode returned unexpected error: %v", name, err)
			continue
		}
		if got.X != s.X || !bytes.Equal(got.YVal, s.YVal) {
			t.Errorf("%s: decoded share differs from the original", name)
		}
	}
}

func TestDecode_DetectsEverySingleCharacterTypo(t *testing.T) {
	s, setID := fixedShare()
	enc, err := Encode(s, setID)
	if err != nil {
		t.Fatalf("Encode returned unexpected error: %v", err)
	}
	for i := len(Prefix) + 1; i < len(enc); i++ {
		if enc[i] == '-' {
			continue
		}
		repl := byte('a')
		if enc[i] == 'a' {
			repl = 'b'
		}
		mutated := enc[:i] + string(repl) + enc[i+1:]
		if _, _, err := Decode(mutated); !errors.Is(err, ErrChecksum) {
			t.Fatalf("typo at position %d was not detected: got %v", i, err)
		}
	}
}

func TestDecode_RejectsMalformedInput(t *testing.T) {
	s, setID := fixedShare()
	enc, err := Encode(s, setID)
	if err != nil {
		t.Fatalf("Encode returned unexpected error: %v", err)
	}
	cases := []struct {
		name  string
		input string
		want  error
	}{
		{"wrong prefix", "bitcoin-" + strings.TrimPrefix(enc, Prefix+"-"), ErrWrongPrefix},
		{"empty input", "", ErrWrongPrefix},
		{"too short", Prefix + "-abcd-ef01", ErrTooShort},
		{"non-hex characters", Prefix + "-zzzz-zzzz", ErrBadEncoding},
		{"odd number of digits", enc[:len(enc)-1], ErrBadEncoding},
	}
	for _, c := range cases {
		if _, _, err := Decode(c.input); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, err, c.want)
		}
	}
}

func TestEncode_RejectsInvalidInput(t *testing.T) {
	s, setID := fixedShare()
	if _, err := Encode(shamir.Share{X: 0, YVal: s.YVal}, setID); !errors.Is(err, ErrInvalidShare) {
		t.Errorf("x=0: got %v, want ErrInvalidShare", err)
	}
	if _, err := Encode(s, setID[:4]); !errors.Is(err, ErrInvalidShare) {
		t.Errorf("short set ID: got %v, want ErrInvalidShare", err)
	}
	if _, err := Encode(shamir.Share{X: 1}, setID); !errors.Is(err, ErrInvalidShare) {
		t.Errorf("empty value: got %v, want ErrInvalidShare", err)
	}
}

// The whole offline flow an existing wallet takes: mnemonic -> split ->
// share strings -> parse -> recover, for every pair of shares.
func TestEndToEnd_ExistingWallet(t *testing.T) {
	entropy, err := bip39.FromMnemonic(testMnemonic)
	if err != nil {
		t.Fatalf("FromMnemonic returned unexpected error: %v", err)
	}
	shares, err := shamir.Split(entropy)
	if err != nil {
		t.Fatalf("Split returned unexpected error: %v", err)
	}
	setID := recovery.SetID(entropy)

	enc := make([]string, len(shares))
	for i, s := range shares {
		enc[i], err = Encode(s, setID)
		if err != nil {
			t.Fatalf("Encode(share %d) returned unexpected error: %v", i+1, err)
		}
	}

	for _, p := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		a, idA, err := Decode(enc[p[0]])
		if err != nil {
			t.Fatalf("Decode(share %d) returned unexpected error: %v", p[0]+1, err)
		}
		b, idB, err := Decode(enc[p[1]])
		if err != nil {
			t.Fatalf("Decode(share %d) returned unexpected error: %v", p[1]+1, err)
		}
		if !bytes.Equal(idA, idB) {
			t.Fatalf("shares %d and %d carry different set IDs", p[0]+1, p[1]+1)
		}
		res, err := recovery.RecoverWithSetID([]shamir.Share{a, b}, idA)
		if err != nil {
			t.Fatalf("RecoverWithSetID(shares %d,%d) returned unexpected error: %v", p[0]+1, p[1]+1, err)
		}
		if res.Mnemonic != testMnemonic {
			t.Fatalf("recovered %q, want %q", res.Mnemonic, testMnemonic)
		}
	}
}

func TestRecoverWithSetID_RejectsSharesFromDifferentWallets(t *testing.T) {
	e1 := bytes.Repeat([]byte{1}, 16)
	e2 := bytes.Repeat([]byte{2}, 16)
	s1, err := shamir.Split(e1)
	if err != nil {
		t.Fatalf("Split(e1) returned unexpected error: %v", err)
	}
	s2, err := shamir.Split(e2)
	if err != nil {
		t.Fatalf("Split(e2) returned unexpected error: %v", err)
	}
	_, err = recovery.RecoverWithSetID([]shamir.Share{s1[0], s2[1]}, recovery.SetID(e1))
	if !errors.Is(err, recovery.ErrFingerprintMismatch) {
		t.Fatalf("got %v, want ErrFingerprintMismatch", err)
	}
}
