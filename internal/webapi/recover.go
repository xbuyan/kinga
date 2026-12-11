package webapi

import (
	"github.com/xbuyan/kinga/internal/explain"
	"github.com/xbuyan/kinga/internal/flow"
	"github.com/xbuyan/kinga/internal/shareformat"
)

// RecoverWallet recombines two pasted wallet shares into the mnemonic.
func RecoverWallet(a, b string) Result {
	shares, setID, msg := decodePair(a, b, shareformat.Prefix, shareformat.Decode)
	if msg != "" {
		return Result{Error: msg}
	}
	mnemonic, err := flow.RecoverWallet(shares, setID)
	if err != nil {
		return Result{Error: explain.RecoveryError(err)}
	}
	return Result{Value: mnemonic}
}

// RecoverPassphrase recombines two pasted passphrase shares.
func RecoverPassphrase(a, b string) Result {
	shares, _, msg := decodePair(a, b, shareformat.PassphrasePrefix, shareformat.DecodePassphrase)
	if msg != "" {
		return Result{Error: msg}
	}
	pass, err := flow.RecoverPassphrase(shares)
	if err != nil {
		return Result{Error: explain.PassphraseError(err)}
	}
	return Result{Value: pass}
}
