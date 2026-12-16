package main

import (
	"bufio"
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/flow"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

const knPhrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

func knShares(t *testing.T, k, n int) []string {
	t.Helper()
	entropy, err := flow.EntropyFromMnemonic(knPhrase)
	if err != nil {
		t.Fatal(err)
	}
	_, enc, err := flow.SplitWalletKN(entropy, k, n)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func collectWallet(t *testing.T, input string) (shareSet, string, string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	set, err := collectShareSet(bufio.NewReader(strings.NewReader(input)), &out, &errOut, "share", "kinga1 or kinga2", shareformat.DecodeAny)
	return set, out.String(), errOut.String(), err
}

func lines(s ...string) string { return strings.Join(s, "\n") + "\n" }

func TestCollectShareSet_ReadsKFromTheFirstShare(t *testing.T) {
	enc := knShares(t, 3, 5)
	set, out, _, err := collectWallet(t, lines(enc[4], enc[0], enc[2], "unused-extra-line"))
	if err != nil || len(set.shares) != 3 || set.params != (shareformat.Params{K: 3, N: 5}) {
		t.Fatalf("collect: %+v %v", set, err)
	}
	for _, want := range []string{"Enter share 1: ", "This is a 3-of-5 set: you need 3 shares in total.", "Enter share 2 of 3: ", "Enter share 3 of 3: "} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "share 4") {
		t.Error("asked for more shares than k")
	}
	got, err := flow.RecoverWalletK(set.shares, set.setID, set.params.K)
	if err != nil || got != knPhrase {
		t.Fatalf("recover: %q %v", got, err)
	}
}

func TestCollectShareSet_VersionOneNeedsTwo(t *testing.T) {
	entropy, _ := flow.EntropyFromMnemonic(knPhrase)
	_, enc, _ := flow.SplitWallet(entropy)
	set, out, _, err := collectWallet(t, lines(enc[2], enc[1]))
	if err != nil || len(set.shares) != 2 || !strings.Contains(out, "This is a 2-of-3 set") {
		t.Fatalf("v1: %+v %v\n%s", set, err, out)
	}
}

func TestCollectShareSet_RetriesATypoThenSucceeds(t *testing.T) {
	enc := knShares(t, 2, 3)
	bad := enc[0][:len(enc[0])-1] + "0"
	if bad == enc[0] {
		bad = enc[0][:len(enc[0])-1] + "1"
	}
	set, _, errOut, err := collectWallet(t, lines(bad, enc[0], enc[1]))
	if err != nil || len(set.shares) != 2 {
		t.Fatalf("collect: %+v %v", set, err)
	}
	if !strings.Contains(errOut, "checksum") || !strings.Contains(errOut, "Please try again.") {
		t.Errorf("no typo feedback: %q", errOut)
	}
}

func TestCollectShareSet_GivesUpAfterThreeBadAttempts(t *testing.T) {
	_, _, _, err := collectWallet(t, lines("nope", "nope", "nope"))
	if err == nil || !strings.Contains(err.Error(), "after 3 attempts") {
		t.Fatalf("err = %v", err)
	}
}

func TestCollectShareSet_NoInput(t *testing.T) {
	_, _, _, err := collectWallet(t, "")
	if err == nil || !strings.Contains(err.Error(), "no input received for share 1") {
		t.Fatalf("err = %v", err)
	}
}

func TestCollectShareSet_WrongKindNamesBothVersions(t *testing.T) {
	_, pEnc, _ := flow.SplitPassphraseKN("a long passphrase here", 2, 3)
	_, _, errOut, _ := collectWallet(t, lines(pEnc[0], pEnc[0], pEnc[0]))
	if !strings.Contains(errOut, "kinga1 or kinga2") || !strings.Contains(errOut, "kingap1 or kingap2") {
		t.Errorf("message does not name the prefixes: %q", errOut)
	}
}

func TestCollectShareSet_StopsOnMixedSetsDuplicatesAndShapes(t *testing.T) {
	a := knShares(t, 3, 5)
	other, _ := flow.EntropyFromMnemonic(strings.Repeat("zoo ", 11) + "wrong")
	_, b, _ := flow.SplitWalletKN(other, 3, 5)

	if _, _, _, err := collectWallet(t, lines(a[0], b[1])); !errors.Is(err, flow.ErrSetMismatch) {
		t.Errorf("mixed sets: %v", err)
	}
	var same *flow.SameShareError
	if _, _, _, err := collectWallet(t, lines(a[0], a[0])); !errors.As(err, &same) || same.X != 1 {
		t.Errorf("duplicate: %v", err)
	}

	entropy, _ := flow.EntropyFromMnemonic(knPhrase)
	id := recovery.SetID(entropy)
	x, _ := shareformat.EncodeKN(shamir.Share{X: 1, YVal: make([]byte, 16)}, id, shareformat.Params{K: 3, N: 5})
	y, _ := shareformat.EncodeKN(shamir.Share{X: 2, YVal: make([]byte, 16)}, id, shareformat.Params{K: 2, N: 3})
	var pm *flow.ParamsMismatchError
	if _, _, _, err := collectWallet(t, lines(x, y)); !errors.As(err, &pm) {
		t.Errorf("shape mismatch: %v", err)
	}
}

func TestCollectShareSet_PassphraseSet(t *testing.T) {
	_, enc, _ := flow.SplitPassphraseKN("a long passphrase here", 3, 4)
	var out, errOut bytes.Buffer
	set, err := collectShareSet(bufio.NewReader(strings.NewReader(lines(enc[3], enc[1], enc[0]))), &out, &errOut,
		"passphrase share", "kingap1 or kingap2", shareformat.DecodePassphraseAny)
	if err != nil || len(set.shares) != 3 {
		t.Fatalf("collect: %v", err)
	}
	got, err := flow.RecoverPassphraseK(set.shares, set.params.K)
	if err != nil || got != "a long passphrase here" {
		t.Fatalf("recover: %q %v", got, err)
	}
}
