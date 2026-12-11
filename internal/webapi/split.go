package webapi

import "github.com/xbuyan/kinga/internal/flow"

// SplitResult is the three encoded shares or a plain-language error.
type SplitResult struct {
	Shares []string
	Error  string
}

// SplitWallet splits a BIP39 mnemonic into three 2-of-3 shares.
func SplitWallet(mnemonic string) SplitResult {
	entropy, err := flow.EntropyFromMnemonic(mnemonic)
	if err != nil {
		return SplitResult{Error: err.Error()}
	}
	_, shares, err := flow.SplitWallet(entropy)
	if err != nil {
		return SplitResult{Error: err.Error()}
	}
	return SplitResult{Shares: shares}
}

// SplitPassphrase splits a BIP39 passphrase into its own 2-of-3 set.
func SplitPassphrase(pass string) SplitResult {
	_, shares, err := flow.SplitPassphrase(pass)
	if err != nil {
		return SplitResult{Error: err.Error()}
	}
	return SplitResult{Shares: shares}
}
