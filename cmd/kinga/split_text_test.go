package main

import (
	"strings"
	"testing"
)

func TestGuardianNames(t *testing.T) {
	for idx, want := range map[int]string{0: "A", 1: "B", 25: "Z", 26: "27", 99: "100"} {
		if got := guardianName(idx); got != want {
			t.Errorf("guardianName(%d) = %q, want %q", idx, got, want)
		}
	}
	if got := guardianRange(0, 1); got != "Guardian A" {
		t.Errorf("range(0,1) = %q", got)
	}
	if got := guardianRange(0, 4); got != "Guardians A to D" {
		t.Errorf("range(0,4) = %q", got)
	}
}

func TestShareLabels_DefaultMatchesTheOldText(t *testing.T) {
	w := shareLabels("Share", 0, 3)
	want := []string{
		"Share 1 - KEEP THIS YOURSELF. Do not distribute it.",
		"Share 2 - give to Guardian A:",
		"Share 3 - give to Guardian B:",
	}
	for i := range want {
		if w[i] != want[i] {
			t.Errorf("label %d = %q, want %q", i, w[i], want[i])
		}
	}
	p := shareLabels("Passphrase share", 2, 3)
	if p[1] != "Passphrase share 2 - give to Guardian C:" || p[2] != "Passphrase share 3 - give to Guardian D:" {
		t.Errorf("passphrase labels = %q", p)
	}
}

func TestShareLabels_LargerSetContinuesTheAlphabet(t *testing.T) {
	w := shareLabels("Share", 0, 5)
	p := shareLabels("Passphrase share", 4, 5)
	if !strings.HasSuffix(w[4], "Guardian D:") || !strings.HasSuffix(p[1], "Guardian E:") || !strings.HasSuffix(p[4], "Guardian H:") {
		t.Errorf("labels: %q / %q", w, p)
	}
}

func TestTrustLines(t *testing.T) {
	got := joinLines(trustLines(2, 3))
	for _, want := range []string{
		"Any 2 of these 3 shares recover your wallet. Fewer than 2 reveal nothing.",
		"your 2 guardians, together, can rebuild the wallet without you",
		"no more than 1 of the 3 shares are lost",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("2-of-3 text lacks %q:\n%s", want, got)
		}
	}
	got = joinLines(trustLines(3, 5))
	if !strings.Contains(got, "any 3 of your 4 guardians") || !strings.Contains(got, "no more than 2 of the 5 shares") {
		t.Errorf("3-of-5 text:\n%s", got)
	}
	got = joinLines(trustLines(4, 4))
	if !strings.Contains(got, "WARNING") || !strings.Contains(got, "needs your share too") || strings.Contains(got, "can rebuild the wallet without you") {
		t.Errorf("n-of-n text:\n%s", got)
	}
}
