package webapi

import (
	"errors"
	"fmt"
	"strings"

	"github.com/xbuyan/kinga/internal/explain"
	"github.com/xbuyan/kinga/internal/flow"
	"github.com/xbuyan/kinga/internal/shareformat"
)

// ParseShareLines splits pasted text into one share per non-empty line.
func ParseShareLines(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if t := strings.TrimSpace(line); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// RecoverWallet recombines two pasted wallet shares; it is
// RecoverWalletShares for the two-share case.
func RecoverWallet(a, b string) Result { return RecoverWalletShares([]string{a, b}) }

// RecoverPassphrase recombines two pasted passphrase shares; it is
// RecoverPassphraseShares for the two-share case.
func RecoverPassphrase(a, b string) Result { return RecoverPassphraseShares([]string{a, b}) }

// RecoverWalletShares recombines the pasted wallet shares into the
// mnemonic. k is read from the shares themselves.
func RecoverWalletShares(shares []string) Result {
	set, err := flow.DecodeWalletSet(shares)
	if err != nil {
		return Result{Error: describe(err, shareformat.Prefix)}
	}
	mnemonic, err := flow.RecoverWalletK(set.Shares, set.SetID, set.Params.K)
	if err != nil {
		return Result{Error: explain.RecoveryError(err)}
	}
	return Result{Value: mnemonic}
}

// RecoverPassphraseShares recombines the pasted passphrase shares.
func RecoverPassphraseShares(shares []string) Result {
	set, err := flow.DecodePassphraseSet(shares)
	if err != nil {
		return Result{Error: describe(err, shareformat.PassphrasePrefix)}
	}
	pass, err := flow.RecoverPassphraseK(set.Shares, set.Params.K)
	if err != nil {
		return Result{Error: explain.PassphraseError(err)}
	}
	return Result{Value: pass}
}

// describe turns an error from decoding a share set into plain words.
// Errors that already read as plain words are used as they are.
func describe(err error, expectedPrefix string) string {
	var de *flow.ShareDecodeError
	if errors.As(err, &de) {
		return fmt.Sprintf("Share %d: %s", de.Index, explain.ShareError(de.Err, expectedPrefix))
	}
	var ce *flow.ShareCountError
	if errors.As(err, &ce) && ce.Need == 0 {
		return "Paste the shares to recover from, one per line."
	}
	return capFirst(err.Error())
}

func capFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
