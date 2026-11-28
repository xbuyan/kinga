package passphrase

import (
	"errors"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/shamir"
)

func TestPackUnpack_RoundTrip(t *testing.T) {
	cases := []string{
		"a", "correct horse", strings.Repeat("x", 23), strings.Repeat("y", 24),
		strings.Repeat("z", 55), strings.Repeat("w", 56), strings.Repeat("q", MaxLen),
		"pässwörd 🔑", "  leading and trailing spaces  ",
	}
	for _, pass := range cases {
		packed, err := Pack(pass)
		if err != nil {
			t.Fatalf("Pack(%q) returned unexpected error: %v", pass, err)
		}
		if len(packed)%blockUnit != 0 {
			t.Fatalf("Pack(%q) length %d is not a multiple of %d", pass, len(packed), blockUnit)
		}
		got, err := Unpack(packed)
		if err != nil {
			t.Fatalf("Unpack returned unexpected error for %q: %v", pass, err)
		}
		if got != pass {
			t.Fatalf("round trip: got %q, want %q", got, pass)
		}
	}
}

func TestPack_HidesLengthWithinABlock(t *testing.T) {
	short, err := Pack("a")
	if err != nil {
		t.Fatalf("Pack returned unexpected error: %v", err)
	}
	edge, err := Pack(strings.Repeat("b", 23))
	if err != nil {
		t.Fatalf("Pack returned unexpected error: %v", err)
	}
	longer, err := Pack(strings.Repeat("c", 24))
	if err != nil {
		t.Fatalf("Pack returned unexpected error: %v", err)
	}
	if len(short) != len(edge) {
		t.Fatalf("1 and 23 byte passphrases pack to %d and %d bytes, want equal", len(short), len(edge))
	}
	if len(longer) <= len(short) {
		t.Fatalf("24 byte passphrase packs to %d bytes, want more than %d", len(longer), len(short))
	}
}

func TestPack_RejectsEmptyAndTooLong(t *testing.T) {
	if _, err := Pack(""); !errors.Is(err, ErrEmpty) {
		t.Errorf("empty: got %v, want ErrEmpty", err)
	}
	if _, err := Pack(strings.Repeat("x", MaxLen+1)); !errors.Is(err, ErrTooLong) {
		t.Errorf("too long: got %v, want ErrTooLong", err)
	}
}

func TestUnpack_DetectsCorruption(t *testing.T) {
	packed, err := Pack("correct horse battery staple")
	if err != nil {
		t.Fatalf("Pack returned unexpected error: %v", err)
	}
	for i := range packed {
		bad := append([]byte(nil), packed...)
		bad[i] ^= 0x01
		if _, err := Unpack(bad); !errors.Is(err, ErrCorrupt) {
			t.Fatalf("bit flip at byte %d not detected: got %v", i, err)
		}
	}
	if _, err := Unpack(packed[:len(packed)-1]); !errors.Is(err, ErrCorrupt) {
		t.Errorf("truncated input: got %v, want ErrCorrupt", err)
	}
}

func TestSplitRecover_AnyTwoShares(t *testing.T) {
	const pass = "my secret phrase"
	packed, err := Pack(pass)
	if err != nil {
		t.Fatalf("Pack returned unexpected error: %v", err)
	}
	shares, err := shamir.Split(packed)
	if err != nil {
		t.Fatalf("Split returned unexpected error: %v", err)
	}
	for _, p := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		got, err := Recover([]shamir.Share{shares[p[0]], shares[p[1]]})
		if err != nil {
			t.Fatalf("pair %v returned unexpected error: %v", p, err)
		}
		if got != pass {
			t.Fatalf("pair %v recovered %q, want %q", p, got, pass)
		}
	}
}

func TestRecover_RejectsSharesFromDifferentPassphrases(t *testing.T) {
	a, err := Pack("first passphrase")
	if err != nil {
		t.Fatalf("Pack returned unexpected error: %v", err)
	}
	b, err := Pack("second passphrase")
	if err != nil {
		t.Fatalf("Pack returned unexpected error: %v", err)
	}
	sa, err := shamir.Split(a)
	if err != nil {
		t.Fatalf("Split returned unexpected error: %v", err)
	}
	sb, err := shamir.Split(b)
	if err != nil {
		t.Fatalf("Split returned unexpected error: %v", err)
	}
	if _, err := Recover([]shamir.Share{sa[0], sb[1]}); !errors.Is(err, ErrCorrupt) {
		t.Fatalf("got %v, want ErrCorrupt", err)
	}
}

func TestNewSetID_IsRandomAndRightLength(t *testing.T) {
	a, err := NewSetID()
	if err != nil {
		t.Fatalf("NewSetID returned unexpected error: %v", err)
	}
	b, err := NewSetID()
	if err != nil {
		t.Fatalf("NewSetID returned unexpected error: %v", err)
	}
	if len(a) != 8 || len(b) != 8 {
		t.Fatalf("set ID lengths %d and %d, want 8", len(a), len(b))
	}
	if string(a) == string(b) {
		t.Fatal("two set IDs were identical")
	}
}
