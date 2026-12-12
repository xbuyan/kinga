package webapi

import (
	"encoding/hex"

	"github.com/xbuyan/kinga/internal/flow"
)

// SplitResult is the set ID (lowercase hex, as the CLI prints it), the three
// encoded shares, or a plain-language error.
type SplitResult struct {
	SetID  string
	Shares []string
	Error  string
}

// SplitWallet splits a BIP39 mnemonic into three 2-of-3 shares.
func SplitWallet(mnemonic string) SplitResult {
	entropy, err := flow.EntropyFromMnemonic(mnemonic)
	if err != nil {
		return SplitResult{Error: err.Error()}
	}
	setID, shares, err := flow.SplitWallet(entropy)
	if err != nil {
		return SplitResult{Error: err.Error()}
	}
	return SplitResult{SetID: hex.EncodeToString(setID), Shares: shares}
}

// SplitPassphrase splits a BIP39 passphrase into its own 2-of-3 set.
func SplitPassphrase(pass string) SplitResult {
	setID, shares, err := flow.SplitPassphrase(pass)
	if err != nil {
		return SplitResult{Error: err.Error()}
	}
	return SplitResult{SetID: hex.EncodeToString(setID), Shares: shares}
}
