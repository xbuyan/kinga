package bip39

import (
	"bytes"
	"strings"
	"testing"
)

// Published BIP39 vector: 32 zero bytes -> 23 x "abandon" + "art".
func TestToMnemonic_KnownVector24Words(t *testing.T) {
	want := strings.TrimSpace(strings.Repeat("abandon ", 23)) + " art"

	got, err := ToMnemonic(make([]byte, 32))
	if err != nil {
		t.Fatalf("ToMnemonic() returned unexpected error: %v", err)
	}
	if got != want {
		t.Fatalf("ToMnemonic() = %q, want %q", got, want)
	}

	back, err := FromMnemonic(want)
	if err != nil {
		t.Fatalf("FromMnemonic() returned unexpected error: %v", err)
	}
	if !bytes.Equal(back, make([]byte, 32)) {
		t.Fatalf("FromMnemonic() = %x, want 32 zero bytes", back)
	}
}

func TestRoundTrip_AllSupportedWordCounts(t *testing.T) {
	for _, words := range []int{12, 15, 18, 21, 24} {
		entropy, err := GenerateWords(words)
		if err != nil {
			t.Fatalf("GenerateWords(%d) returned unexpected error: %v", words, err)
		}
		mnemonic, err := ToMnemonic(entropy)
		if err != nil {
			t.Fatalf("ToMnemonic(%d words) returned unexpected error: %v", words, err)
		}
		if got := len(strings.Fields(mnemonic)); got != words {
			t.Fatalf("mnemonic has %d words, want %d", got, words)
		}
		back, err := FromMnemonic(mnemonic)
		if err != nil {
			t.Fatalf("FromMnemonic(%d words) returned unexpected error: %v", words, err)
		}
		if !bytes.Equal(back, entropy) {
			t.Fatalf("round trip mismatch for %d words", words)
		}
	}
}

func TestToMnemonic_RejectsLengthsBIP39DoesNotDefine(t *testing.T) {
	for _, n := range []int{0, 1, 15, 17, 18, 19, 21, 33, 36, 64} {
		if _, err := ToMnemonic(make([]byte, n)); err == nil {
			t.Errorf("ToMnemonic(%d bytes) succeeded, want error", n)
		}
	}
}

func TestGenerateWords_RejectsUnsupportedCounts(t *testing.T) {
	for _, w := range []int{0, 11, 13, 25, 36} {
		if _, err := GenerateWords(w); err == nil {
			t.Errorf("GenerateWords(%d) succeeded, want error", w)
		}
	}
}
