package passphrase

import (
	"errors"
	"testing"

	"github.com/xbuyan/kinga/internal/shamir"
)

func TestRecoverK_ThreeOfFive(t *testing.T) {
	packed, err := Pack("a long memorable passphrase")
	if err != nil {
		t.Fatal(err)
	}
	shares, err := shamir.SplitKN(packed, 3, 5)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RecoverK([]shamir.Share{shares[1], shares[3], shares[4]}, 3)
	if err != nil || got != "a long memorable passphrase" {
		t.Fatalf("RecoverK: %q %v", got, err)
	}
	if _, err := RecoverK(shares[:2], 3); err == nil {
		t.Error("RecoverK accepted 2 shares for k=3")
	}
	// Two shares read as k=2 interpolate to garbage, caught by the tag.
	if _, err := RecoverK(shares[:2], 2); !errors.Is(err, ErrCorrupt) {
		t.Errorf("wrong k: err = %v", err)
	}
}
