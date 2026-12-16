package shareformat

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/shamir"
)

func TestV2_RoundTripWalletAndPassphrase(t *testing.T) {
	_, setID := fixedShare()
	for _, p := range []Params{{2, 2}, {2, 3}, {3, 5}, {4, 7}, {255, 255}} {
		for _, x := range []byte{1, byte(p.N)} {
			s := shamir.Share{X: x, YVal: bytes.Repeat([]byte{0x5A}, 16)}

			enc, err := EncodeKN(s, setID, p)
			if err != nil || !strings.HasPrefix(enc, PrefixV2+"-") {
				t.Fatalf("EncodeKN(%v): %q %v", p, enc, err)
			}
			got, id, gp, err := DecodeAny(enc)
			if err != nil || got.X != s.X || !bytes.Equal(got.YVal, s.YVal) || !bytes.Equal(id, setID) || gp != p {
				t.Fatalf("DecodeAny round trip %v x=%d: %+v %x %v %v", p, x, got, id, gp, err)
			}

			penc, err := EncodePassphraseKN(s, setID, p)
			if err != nil || !strings.HasPrefix(penc, PassphrasePrefixV2+"-") {
				t.Fatalf("EncodePassphraseKN(%v): %q %v", p, penc, err)
			}
			got, id, gp, err = DecodePassphraseAny(penc)
			if err != nil || got.X != s.X || !bytes.Equal(id, setID) || gp != p {
				t.Fatalf("DecodePassphraseAny round trip %v: %v", p, err)
			}
		}
	}
}

func TestDecodeAny_ReadsVersion1AsTwoOfThree(t *testing.T) {
	s, setID := fixedShare()
	enc, _ := Encode(s, setID)
	got, id, p, err := DecodeAny(enc)
	if err != nil || p != V1Params || got.X != s.X || !bytes.Equal(id, setID) {
		t.Fatalf("v1 via DecodeAny: %+v %v %v", p, got, err)
	}
	penc, _ := EncodePassphrase(s, setID)
	if _, _, p, err = DecodePassphraseAny(penc); err != nil || p != V1Params {
		t.Fatalf("v1 passphrase via DecodePassphraseAny: %+v %v", p, err)
	}
}

func TestV2_KindsAndVersionsAreSeparated(t *testing.T) {
	s, setID := fixedShare()
	w, _ := EncodeKN(s, setID, Params{3, 5})
	pw, _ := EncodePassphraseKN(s, setID, Params{3, 5})
	v1, _ := Encode(s, setID)

	if _, _, _, err := DecodePassphraseAny(w); !errors.Is(err, ErrWrongPrefix) {
		t.Errorf("wallet v2 read as passphrase: %v", err)
	}
	if _, _, _, err := DecodeAny(pw); !errors.Is(err, ErrWrongPrefix) {
		t.Errorf("passphrase v2 read as wallet: %v", err)
	}
	if _, _, err := Decode(w); !errors.Is(err, ErrWrongPrefix) {
		t.Errorf("v1 Decode accepted a v2 share: %v", err)
	}
	// Relabelling a share's version must break the domain-separated checksum.
	relabel := PrefixV2 + strings.TrimPrefix(v1, Prefix)
	if _, _, _, err := DecodeAny(relabel); err == nil {
		t.Error("a v1 body relabelled as v2 was accepted")
	}
}

func TestV2_DecodeToleratesFormatting(t *testing.T) {
	s, setID := fixedShare()
	enc, _ := EncodeKN(s, setID, Params{3, 5})
	messy := "  " + strings.ToUpper(strings.ReplaceAll(enc, "-", " ")) + "\r\n"
	if _, _, p, err := DecodeAny(messy); err != nil || p != (Params{3, 5}) {
		t.Fatalf("messy v2 share: %v %v", p, err)
	}
}

func TestV2_DetectsEverySingleCharacterTypo(t *testing.T) {
	s, setID := fixedShare()
	enc, _ := EncodeKN(s, setID, Params{3, 5})
	start := len(PrefixV2) + 1
	for i := start; i < len(enc); i++ {
		if enc[i] == '-' {
			continue
		}
		repl := byte('0')
		if enc[i] == '0' {
			repl = '1'
		}
		bad := enc[:i] + string(repl) + enc[i+1:]
		if _, _, _, err := DecodeAny(bad); err == nil {
			t.Fatalf("typo at %d went undetected", i)
		}
	}
}

func TestV2_EncodeRejectsInvalidInput(t *testing.T) {
	s, setID := fixedShare() // x = 2
	good := Params{3, 5}
	cases := map[string]struct {
		s   shamir.Share
		id  []byte
		p   Params
		msg string
	}{
		"k below 2":    {s, setID, Params{1, 3}, "k"},
		"k above n":    {s, setID, Params{4, 3}, "k"},
		"n above 255":  {s, setID, Params{2, 256}, "n"},
		"x zero":       {shamir.Share{X: 0, YVal: s.YVal}, setID, good, "x"},
		"x above n":    {shamir.Share{X: 6, YVal: s.YVal}, setID, good, "x"},
		"short set ID": {s, setID[:4], good, "id"},
		"empty share":  {shamir.Share{X: 2}, setID, good, "y"},
	}
	for name, c := range cases {
		if _, err := EncodeKN(c.s, c.id, c.p); !errors.Is(err, ErrInvalidShare) {
			t.Errorf("%s: err = %v, want ErrInvalidShare", name, err)
		}
	}
}

// A body with a valid checksum but impossible k, n or x must still be
// rejected: the checksum proves integrity, not sanity.
func TestV2_DecodeRejectsForgedButChecksummedParams(t *testing.T) {
	_, setID := fixedShare()
	forge := func(x, k, n byte) string {
		body := append([]byte{x, k, n}, setID...)
		body = append(body, bytes.Repeat([]byte{7}, 16)...)
		body = append(body, checksum(PrefixV2, body)...)
		return PrefixV2 + "-" + group(hexOf(body))
	}
	for name, text := range map[string]string{
		"k=1": forge(1, 1, 3),
		"k>n": forge(1, 4, 3),
		"n=0": forge(1, 2, 0),
		"x=0": forge(0, 2, 3),
		"x>n": forge(4, 2, 3),
	} {
		if _, _, _, err := DecodeAny(text); !errors.Is(err, ErrInvalidShare) {
			t.Errorf("%s: err = %v, want ErrInvalidShare", name, err)
		}
	}
	if _, _, _, err := DecodeAny(forge(1, 2, 3)); err != nil {
		t.Errorf("control forge(1,2,3) rejected: %v", err)
	}
}

func TestV2_DecodeRejectsTooShort(t *testing.T) {
	if _, _, _, err := DecodeAny(PrefixV2 + "-0102"); !errors.Is(err, ErrTooShort) {
		t.Errorf("err = %v, want ErrTooShort", err)
	}
	if _, _, _, err := DecodeAny(PrefixV2 + "-zz"); !errors.Is(err, ErrBadEncoding) {
		t.Errorf("err = %v, want ErrBadEncoding", err)
	}
}

func hexOf(b []byte) string { return hex.EncodeToString(b) }

func TestParseAny_AllFourKindsCanonicalise(t *testing.T) {
	s, setID := fixedShare()
	enc := map[string]struct {
		text string
		pass bool
		p    Params
	}{}
	add := func(name string, text string, err error, pass bool, p Params) {
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		enc[name] = struct {
			text string
			pass bool
			p    Params
		}{text, pass, p}
	}
	w1, e1 := Encode(s, setID)
	add("wallet v1", w1, e1, false, V1Params)
	p1, e2 := EncodePassphrase(s, setID)
	add("passphrase v1", p1, e2, true, V1Params)
	w2, e3 := EncodeKN(s, setID, Params{3, 5})
	add("wallet v2", w2, e3, false, Params{3, 5})
	p2, e4 := EncodePassphraseKN(s, setID, Params{3, 5})
	add("passphrase v2", p2, e4, true, Params{3, 5})

	for name, c := range enc {
		messy := "\t" + strings.ToUpper(strings.ReplaceAll(c.text, "-", " ")) + "\r\n"
		got, err := ParseAny(messy)
		if err != nil || got.Canonical != c.text || got.Passphrase != c.pass || got.Params != c.p ||
			got.Share.X != s.X || !bytes.Equal(got.SetID, setID) {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestParseAny_RejectsGarbageTyposAndReportsKind(t *testing.T) {
	s, setID := fixedShare()
	w2, _ := EncodeKN(s, setID, Params{3, 5})
	p2, _ := EncodePassphraseKN(s, setID, Params{3, 5})
	bad := func(enc string) string {
		i := len(enc) - 3
		r := "0"
		if enc[i] == '0' {
			r = "1"
		}
		return enc[:i] + r + enc[i+1:]
	}
	for name, in := range map[string]string{"empty": "", "garbage": "hello world", "wallet typo": bad(w2), "truncated": p2[:len(p2)-6]} {
		if _, err := ParseAny(in); err == nil {
			t.Errorf("%s: ParseAny accepted %q", name, in)
		}
	}
	if got, err := ParseAny(bad(p2)); err == nil || !got.Passphrase {
		t.Errorf("passphrase typo: %+v %v", got, err)
	}
	if _, err := ParseAny("hello"); !errors.Is(err, ErrWrongPrefix) {
		t.Errorf("stray text: %v", err)
	}
}
