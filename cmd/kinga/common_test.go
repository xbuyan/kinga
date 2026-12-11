package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

func testShare() (shamir.Share, []byte) {
	y := make([]byte, 16)
	for i := range y {
		y[i] = byte(i + 1)
	}
	setID := make([]byte, recovery.SetIDLen)
	for i := range setID {
		setID[i] = byte(0xB0 + i)
	}
	return shamir.Share{X: 2, YVal: y}, setID
}

func TestCanonicalShare_WalletShare(t *testing.T) {
	s, id := testShare()
	enc, err := shareformat.Encode(s, id)
	if err != nil {
		t.Fatalf("Encode returned unexpected error: %v", err)
	}
	messy := "  " + strings.ToUpper(strings.ReplaceAll(enc, "-", " ")) + "\n"

	canonical, got, isPass, err := canonicalShare(messy)
	if err != nil {
		t.Fatalf("canonicalShare returned unexpected error: %v", err)
	}
	if isPass {
		t.Error("wallet share reported as a passphrase share")
	}
	if canonical != enc {
		t.Errorf("canonical = %q, want %q", canonical, enc)
	}
	if got.X != s.X {
		t.Errorf("share number = %d, want %d", got.X, s.X)
	}
}

func TestCanonicalShare_PassphraseShare(t *testing.T) {
	s, id := testShare()
	enc, err := shareformat.EncodePassphrase(s, id)
	if err != nil {
		t.Fatalf("EncodePassphrase returned unexpected error: %v", err)
	}

	canonical, got, isPass, err := canonicalShare("\t" + strings.ToUpper(enc) + "\r\n")
	if err != nil {
		t.Fatalf("canonicalShare returned unexpected error: %v", err)
	}
	if !isPass {
		t.Error("passphrase share reported as a wallet share")
	}
	if canonical != enc {
		t.Errorf("canonical = %q, want %q", canonical, enc)
	}
	if got.X != s.X {
		t.Errorf("share number = %d, want %d", got.X, s.X)
	}
}

func TestCanonicalShare_RejectsGarbageAndTypos(t *testing.T) {
	s, id := testShare()
	wallet, err := shareformat.Encode(s, id)
	if err != nil {
		t.Fatalf("Encode returned unexpected error: %v", err)
	}
	pass, err := shareformat.EncodePassphrase(s, id)
	if err != nil {
		t.Fatalf("EncodePassphrase returned unexpected error: %v", err)
	}

	typo := func(enc, prefix string) string {
		i := len(prefix) + 3
		repl := "a"
		if enc[i] == 'a' {
			repl = "b"
		}
		return enc[:i] + repl + enc[i+1:]
	}

	for name, in := range map[string]string{
		"empty":             "",
		"garbage":           "hello world",
		"wallet typo":       typo(wallet, shareformat.Prefix),
		"passphrase typo":   typo(pass, shareformat.PassphrasePrefix),
		"truncated wallet":  wallet[:len(wallet)-5],
		"truncated passphr": pass[:len(pass)-5],
	} {
		if _, _, _, err := canonicalShare(in); err == nil {
			t.Errorf("%s: canonicalShare accepted %q, want an error", name, in)
		}
	}
}

func TestExpandHome(t *testing.T) {
	setFakeHome(t, "/home/tester")
	cases := map[string]string{
		"~/.lnd-guardian": filepath.FromSlash("/home/tester/.lnd-guardian"),
		"~":               filepath.FromSlash("/home/tester"),
		"/abs/path":       "/abs/path",
		"relative/dir":    "relative/dir",
		"~other/x":        "~other/x",
	}
	for in, want := range cases {
		if got := expandHome(in); got != want {
			t.Errorf("expandHome(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefaultLndDir(t *testing.T) {
	setFakeHome(t, "/home/tester")
	if got, want := defaultLndDir(), filepath.FromSlash("/home/tester/.lnd"); got != want {
		t.Errorf("defaultLndDir() = %q, want %q", got, want)
	}
}

func TestLndConfig_Paths(t *testing.T) {
	cfg := lndConfig("localhost:10010", "/data/lnd", "regtest")
	if cfg.Host != "localhost:10010" {
		t.Errorf("Host = %q", cfg.Host)
	}
	if want := filepath.Join("/data/lnd", "tls.cert"); cfg.TLSCertPath != want {
		t.Errorf("TLSCertPath = %q, want %q", cfg.TLSCertPath, want)
	}
	if want := filepath.Join("/data/lnd", "data", "chain", "bitcoin", "regtest", "admin.macaroon"); cfg.MacaroonPath != want {
		t.Errorf("MacaroonPath = %q, want %q", cfg.MacaroonPath, want)
	}
}

// setFakeHome points os.UserHomeDir at dir on every OS (HOME on Unix, USERPROFILE on Windows).
func setFakeHome(t *testing.T, dir string) {
	t.Helper()
	t.Setenv("HOME", dir)
	t.Setenv("USERPROFILE", dir)
}
