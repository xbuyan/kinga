package shareformat

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
)

func TestPassphraseKind_RoundTripAndSeparation(t *testing.T) {
	s, setID := fixedShare()

	enc, err := EncodePassphrase(s, setID)
	if err != nil {
		t.Fatalf("EncodePassphrase returned unexpected error: %v", err)
	}
	if !strings.HasPrefix(enc, PassphrasePrefix+"-") {
		t.Fatalf("encoded passphrase share %q does not start with %q", enc, PassphrasePrefix+"-")
	}
	got, gotID, err := DecodePassphrase(enc)
	if err != nil {
		t.Fatalf("DecodePassphrase returned unexpected error: %v", err)
	}
	if got.X != s.X || !bytes.Equal(got.YVal, s.YVal) || !bytes.Equal(gotID, setID) {
		t.Fatal("passphrase share round trip mismatch")
	}

	if _, _, err := Decode(enc); !errors.Is(err, ErrWrongPrefix) {
		t.Errorf("seed decoder on a passphrase share: got %v, want ErrWrongPrefix", err)
	}
	seedEnc, err := Encode(s, setID)
	if err != nil {
		t.Fatalf("Encode returned unexpected error: %v", err)
	}
	if _, _, err := DecodePassphrase(seedEnc); !errors.Is(err, ErrWrongPrefix) {
		t.Errorf("passphrase decoder on a seed share: got %v, want ErrWrongPrefix", err)
	}
}

// Shares printed by v0.1.1 for the public test phrase must keep
// recovering forever; this pins the wire format.
func TestGolden_V011SharesStillRecover(t *testing.T) {
	enc := []string{
		"kinga1-0137-4708-fff7-719d-d589-27d1-64e1-a77b-1c0c-3144-aa1e-beb7-8f87-9011-c5",
		"kinga1-0237-4708-fff7-719d-d509-4eb9-c8d9-55f6-3818-6288-4f3c-6775-052c-4aaa-7a",
	}
	var shares []shamir.Share
	var setID []byte
	for _, e := range enc {
		s, id, err := Decode(e)
		if err != nil {
			t.Fatalf("Decode(%q) returned unexpected error: %v", e, err)
		}
		shares = append(shares, s)
		setID = id
	}
	res, err := recovery.RecoverWithSetID(shares, setID)
	if err != nil {
		t.Fatalf("RecoverWithSetID returned unexpected error: %v", err)
	}
	if res.Mnemonic != testMnemonic {
		t.Fatalf("recovered %q, want %q", res.Mnemonic, testMnemonic)
	}
}
