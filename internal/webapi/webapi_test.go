package webapi

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xbuyan/kinga/internal/log"
)

var phrase = strings.Repeat("abandon ", 11) + "about"

var pairs = [][2]int{{0, 1}, {0, 2}, {1, 2}}

func walletShares(t *testing.T) []string {
	t.Helper()
	r := SplitWallet(phrase)
	if r.Error != "" || len(r.Shares) != 3 {
		t.Fatalf("split failed: %q (%d shares)", r.Error, len(r.Shares))
	}
	return r.Shares
}

func passShares(t *testing.T, pass string) []string {
	t.Helper()
	r := SplitPassphrase(pass)
	if r.Error != "" || len(r.Shares) != 3 {
		t.Fatalf("split failed: %q (%d shares)", r.Error, len(r.Shares))
	}
	return r.Shares
}

func TestWalletRoundTrip(t *testing.T) {
	s := walletShares(t)
	for _, p := range pairs {
		r := RecoverWallet(s[p[0]], s[p[1]])
		if r.Error != "" || r.Value != phrase {
			t.Errorf("pair %v: got %q, error %q", p, r.Value, r.Error)
		}
	}
}

func TestPassphraseRoundTrip(t *testing.T) {
	const pass = "correct horse battery"
	s := passShares(t, pass)
	for _, p := range pairs {
		r := RecoverPassphrase(s[p[0]], s[p[1]])
		if r.Error != "" || r.Value != pass {
			t.Errorf("pair %v: got %q, error %q", p, r.Value, r.Error)
		}
	}
}

func TestPastedWhitespace(t *testing.T) {
	s := walletShares(t)
	r := RecoverWallet(s[0]+"\n", "  "+s[2]+"\r\n")
	if r.Error != "" || r.Value != phrase {
		t.Errorf("got %q, error %q", r.Value, r.Error)
	}
}

func TestWrongKindOfShare(t *testing.T) {
	w := walletShares(t)
	p := passShares(t, "alpha one")
	if r := RecoverPassphrase(w[0], w[1]); !strings.HasPrefix(r.Error, "Share 1:") || r.Value != "" {
		t.Errorf("wallet shares as passphrase: %+v", r)
	}
	if r := RecoverWallet(p[0], p[1]); !strings.HasPrefix(r.Error, "Share 1:") || r.Value != "" {
		t.Errorf("passphrase shares as wallet: %+v", r)
	}
}

func TestBadShares(t *testing.T) {
	s := walletShares(t)
	if r := RecoverWallet("kinga1-zzz", s[1]); !strings.HasPrefix(r.Error, "Share 1:") {
		t.Errorf("garbled share 1: %+v", r)
	}
	if r := RecoverWallet(s[0], "nonsense"); !strings.HasPrefix(r.Error, "Share 2:") {
		t.Errorf("garbled share 2: %+v", r)
	}
}

func TestSameShareTwice(t *testing.T) {
	s := walletShares(t)
	if r := RecoverWallet(s[0], s[0]); r.Error == "" || r.Value != "" {
		t.Errorf("same share: %+v", r)
	}
}

func TestMismatchedSets(t *testing.T) {
	a := passShares(t, "alpha one")
	b := passShares(t, "alpha one")
	if r := RecoverPassphrase(a[0], b[1]); r.Error == "" || r.Value != "" {
		t.Errorf("mismatched sets: %+v", r)
	}
}

func TestSplitErrors(t *testing.T) {
	if r := SplitWallet("abandon"); r.Error == "" || r.Shares != nil {
		t.Errorf("bad mnemonic: %+v", r)
	}
	if r := SplitPassphrase(""); r.Error == "" || r.Shares != nil {
		t.Errorf("empty passphrase: %+v", r)
	}
}

func TestVerifyLog(t *testing.T) {
	if r := VerifyLog("  \n"); !strings.HasPrefix(r.Error, "No records") {
		t.Errorf("empty log: %+v", r)
	}
	if r := VerifyLog("not json"); !strings.HasPrefix(r.Error, "Log verification failed") {
		t.Errorf("garbage log: %+v", r)
	}
	path := filepath.Join(t.TempDir(), "chain.jsonl")
	l, err := log.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range []string{"guardian-one", "guardian-two"} {
		if _, err := l.Append(g, []byte("share for "+g)); err != nil {
			t.Fatal(err)
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if r := VerifyLog(text); r.Error != "" || r.Value == "" {
		t.Errorf("valid log: %+v", r)
	}
	if !strings.Contains(text, "guardian-one") {
		t.Fatal("guardian ID not found in the log text; adjust the tamper step")
	}
	tampered := strings.Replace(text, "guardian-one", "guardian-xxx", 1)
	if r := VerifyLog(tampered); r.Error == "" {
		t.Errorf("tampered log verified: %+v", r)
	}
}

func checkSetID(t *testing.T, name string, r SplitResult) {
	t.Helper()
	if r.Error != "" || r.SetID == "" {
		t.Fatalf("%s: split failed: %q, set ID %q", name, r.Error, r.SetID)
	}
	if _, err := hex.DecodeString(r.SetID); err != nil {
		t.Errorf("%s: set ID %q is not hex: %v", name, r.SetID, err)
	}
	if r.SetID != strings.ToLower(r.SetID) {
		t.Errorf("%s: set ID %q is not lowercase", name, r.SetID)
	}
}

func TestSetID(t *testing.T) {
	const other = "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"
	a, b, c := SplitWallet(phrase), SplitWallet(phrase), SplitWallet(other)
	checkSetID(t, "wallet a", a)
	checkSetID(t, "wallet b", b)
	checkSetID(t, "wallet other", c)
	if len(a.SetID) != 16 {
		t.Errorf("wallet set ID %q: want 16 hex characters", a.SetID)
	}
	if a.SetID != b.SetID {
		t.Errorf("same phrase gave different set IDs: %q and %q", a.SetID, b.SetID)
	}
	if a.SetID == c.SetID {
		t.Errorf("different phrases share set ID %q", a.SetID)
	}
	p, q := SplitPassphrase("correct horse battery"), SplitPassphrase("correct horse battery")
	checkSetID(t, "passphrase p", p)
	checkSetID(t, "passphrase q", q)
	if p.SetID == q.SetID {
		t.Errorf("two passphrase splits share set ID %q", p.SetID)
	}
	if r := SplitWallet("not a real phrase"); r.Error == "" || r.SetID != "" {
		t.Errorf("failed split: error %q, set ID %q", r.Error, r.SetID)
	}
}
