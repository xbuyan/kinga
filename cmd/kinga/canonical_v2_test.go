package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/shareformat"
)

func TestCanonicalShare_VersionTwoShares(t *testing.T) {
	s, id := testShare()
	p := shareformat.Params{K: 3, N: 5}
	wallet, err := shareformat.EncodeKN(s, id, p)
	if err != nil {
		t.Fatal(err)
	}
	pass, err := shareformat.EncodePassphraseKN(s, id, p)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		enc    string
		isPass bool
	}{"wallet": {wallet, false}, "passphrase": {pass, true}} {
		messy := "  " + strings.ToUpper(strings.ReplaceAll(c.enc, "-", " ")) + "\n"
		canonical, got, isPass, err := canonicalShare(messy)
		if err != nil || canonical != c.enc || isPass != c.isPass || got.X != s.X {
			t.Errorf("%s: canonical %q isPass %v err %v", name, canonical, isPass, err)
		}
	}
}

func TestParseReceivedShare_VersionTwoShares(t *testing.T) {
	s, id := testShare()
	p := shareformat.Params{K: 4, N: 7}
	wallet, _ := shareformat.EncodeKN(s, id, p)
	pass, _ := shareformat.EncodePassphraseKN(s, id, p)

	got, err := parseReceivedShare(wallet)
	if err != nil || got.IsPassphrase || got.Canonical != wallet || !bytes.Equal(got.SetID, id) {
		t.Errorf("wallet: %+v %v", got, err)
	}
	got, err = parseReceivedShare(pass)
	if err != nil || !got.IsPassphrase || got.Canonical != pass || !bytes.Equal(got.SetID, id) {
		t.Errorf("passphrase: %+v %v", got, err)
	}
	if _, err := parseReceivedShare("hello world"); err == nil {
		t.Error("stray text accepted")
	}
}
