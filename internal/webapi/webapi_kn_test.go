package webapi

import (
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/flow"
)

func TestSplitWalletKN_RoundTripFromPastedLines(t *testing.T) {
	r := SplitWalletKN(phrase, 3, 5)
	if r.Error != "" || len(r.Shares) != 5 || len(r.Labels) != 5 || len(r.Summary) == 0 {
		t.Fatalf("split: %+v", r)
	}
	for _, s := range r.Shares {
		if !strings.HasPrefix(s, "kinga2-") {
			t.Fatalf("share %q is not version 2", s)
		}
	}
	text := "\n" + r.Shares[4] + "\r\n\r\n  " + r.Shares[0] + "  \n" + r.Shares[2] + "\n"
	got := RecoverWalletShares(ParseShareLines(text))
	if got.Error != "" || got.Value != phrase {
		t.Fatalf("recover: %+v", got)
	}
}

func TestDefaultSplitIsVersionTwoTwoOfThree(t *testing.T) {
	s := walletShares(t)
	if !strings.HasPrefix(s[0], "kinga2-") || len(s) != 3 {
		t.Fatalf("default split: %q", s)
	}
	if got := RecoverWalletShares([]string{s[2], s[0]}); got.Value != phrase {
		t.Fatalf("recover: %+v", got)
	}
}

func TestVersionOneSharesStillRecover(t *testing.T) {
	entropy, _ := flow.EntropyFromMnemonic(phrase)
	_, v1, _ := flow.SplitWallet(entropy)
	if got := RecoverWallet(v1[0], v1[2]); got.Error != "" || got.Value != phrase {
		t.Fatalf("v1 recover: %+v", got)
	}
	_, p1, _ := flow.SplitPassphrase("old passphrase one")
	if got := RecoverPassphrase(p1[1], p1[2]); got.Value != "old passphrase one" {
		t.Fatalf("v1 passphrase recover: %+v", got)
	}
}

func TestRecoverErrorsAreSpecific(t *testing.T) {
	s := SplitWalletKN(phrase, 3, 5).Shares

	if r := RecoverWalletShares(s[:2]); r.Value != "" || !strings.Contains(r.Error, "3-of-5") || !strings.Contains(r.Error, "needs exactly 3") {
		t.Errorf("too few: %+v", r)
	}
	if r := RecoverWalletShares(s[:4]); !strings.Contains(r.Error, "got 4") {
		t.Errorf("too many: %+v", r)
	}
	if r := RecoverWalletShares(nil); !strings.HasPrefix(r.Error, "Paste the shares") {
		t.Errorf("none: %+v", r)
	}
	if r := RecoverWalletShares([]string{s[0], "kinga2-zz", s[2]}); !strings.HasPrefix(r.Error, "Share 2:") {
		t.Errorf("garbled middle share: %+v", r)
	}
	other := SplitWalletKN(strings.Repeat("zoo ", 11)+"wrong", 3, 5).Shares
	if r := RecoverWalletShares([]string{s[0], s[1], other[2]}); !strings.HasPrefix(r.Error, "These shares come from different sets") {
		t.Errorf("mixed sets: %+v", r)
	}
	if r := RecoverWalletShares([]string{s[0], s[1], s[1]}); !strings.Contains(r.Error, "more than once") {
		t.Errorf("duplicate: %+v", r)
	}
}

func TestSplitKN_InvalidShapes(t *testing.T) {
	for _, c := range [][2]int{{1, 3}, {4, 3}, {2, 256}} {
		if r := SplitWalletKN(phrase, c[0], c[1]); !strings.Contains(r.Error, "not valid") || r.Shares != nil {
			t.Errorf("%v: %+v", c, r)
		}
		if r := SplitPassphraseKN("some passphrase", c[0], c[1]); !strings.Contains(r.Error, "not valid") || r.Shares != nil {
			t.Errorf("passphrase %v: %+v", c, r)
		}
	}
}

func TestPassphraseKN_LabelsContinueAfterWalletGuardians(t *testing.T) {
	r := SplitPassphraseKN("a long memorable passphrase", 3, 5)
	if r.Error != "" || len(r.Shares) != 5 {
		t.Fatalf("split: %+v", r)
	}
	if !strings.HasSuffix(r.Labels[1], "Guardian E:") || !strings.HasSuffix(r.Labels[4], "Guardian H:") {
		t.Errorf("labels: %q", r.Labels)
	}
	if !strings.Contains(strings.Join(r.Summary, " "), "Guardians A to D") {
		t.Errorf("summary: %q", r.Summary)
	}
	got := RecoverPassphraseShares([]string{r.Shares[3], r.Shares[0], r.Shares[1]})
	if got.Error != "" || got.Value != "a long memorable passphrase" {
		t.Fatalf("recover: %+v", got)
	}
}

func TestParseShareLines(t *testing.T) {
	got := ParseShareLines("  a \r\n\n b\n   \nc")
	if len(got) != 3 || got[0] != "a" || got[1] != "b" || got[2] != "c" {
		t.Errorf("lines: %q", got)
	}
	if got := ParseShareLines(" \n "); len(got) != 0 {
		t.Errorf("blank text gave %q", got)
	}
}
