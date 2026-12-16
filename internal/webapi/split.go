package webapi

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/xbuyan/kinga/internal/flow"
	"github.com/xbuyan/kinga/internal/shamir"
)

// SplitResult is the set ID (lowercase hex, as the CLI prints it), the
// encoded shares with a caption for each, the plain-words summary of
// what the shape protects against, or a plain-language error.
type SplitResult struct {
	SetID   string
	Shares  []string
	Labels  []string
	Summary []string
	Error   string
}

// SplitWallet splits a BIP39 mnemonic into the default 2-of-3 set.
func SplitWallet(mnemonic string) SplitResult {
	return SplitWalletKN(mnemonic, shamir.DefaultThreshold, shamir.DefaultShares)
}

// SplitWalletKN splits a BIP39 mnemonic into n shares, any k of which
// recover it.
func SplitWalletKN(mnemonic string, k, n int) SplitResult {
	entropy, err := flow.EntropyFromMnemonic(mnemonic)
	if err != nil {
		return SplitResult{Error: err.Error()}
	}
	setID, shares, err := flow.SplitWalletKN(entropy, k, n)
	if err != nil {
		return SplitResult{Error: splitError(err, k, n)}
	}
	return SplitResult{
		SetID:   hex.EncodeToString(setID),
		Shares:  shares,
		Labels:  flow.ShareLabels("Share", 0, n),
		Summary: flow.TrustLines(k, n),
	}
}

// SplitPassphrase splits a BIP39 passphrase into the default 2-of-3 set.
func SplitPassphrase(pass string) SplitResult {
	return SplitPassphraseKN(pass, shamir.DefaultThreshold, shamir.DefaultShares)
}

// SplitPassphraseKN splits a BIP39 passphrase into n shares, any k of
// which recover it. Its guardians are named after the wallet's, which
// assumes the wallet was split with the same n.
func SplitPassphraseKN(pass string, k, n int) SplitResult {
	setID, shares, err := flow.SplitPassphraseKN(pass, k, n)
	if err != nil {
		return SplitResult{Error: splitError(err, k, n)}
	}
	return SplitResult{
		SetID:  hex.EncodeToString(setID),
		Shares: shares,
		Labels: flow.ShareLabels("Passphrase share", n-1, n),
		Summary: []string{
			fmt.Sprintf("Give these to people who are NOT among the wallet guardians (%s).", flow.GuardianRange(0, n-1)),
			fmt.Sprintf("Recovering the wallet then needs %d shares of EACH set.", k),
		},
	}
}

func splitError(err error, k, n int) string {
	if errors.Is(err, shamir.ErrInvalidParams) {
		return fmt.Sprintf("A %d-of-%d split is not valid: need %d <= k <= n <= %d.", k, n, shamir.MinThreshold, shamir.MaxShares)
	}
	return err.Error()
}
