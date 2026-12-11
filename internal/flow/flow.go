// Package flow holds the pure split and recover steps shared by the
// kinga CLI and the WebAssembly demo. It never prints, never reads
// files and never exits; callers decide how to show an error.
package flow

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/xbuyan/kinga/internal/bip39"
	"github.com/xbuyan/kinga/internal/passphrase"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

// EntropyFromMnemonic converts a 12, 15, 18, 21 or 24 word mnemonic
// into its entropy bytes.
func EntropyFromMnemonic(raw string) ([]byte, error) {
	words := strings.Fields(raw)
	if _, err := bip39.EntropyBytesForWords(len(words)); err != nil {
		return nil, fmt.Errorf("a mnemonic must have 12, 15, 18, 21 or 24 words; got %d", len(words))
	}
	entropy, err := bip39.FromMnemonic(strings.Join(words, " "))
	if err != nil {
		return nil, fmt.Errorf("the mnemonic is invalid: %w\n(check for typos: every word must be spelled exactly as in the BIP39 wordlist, and the checksum must match)", err)
	}
	return entropy, nil
}

// ErrSetMismatch and ErrSameShare are reported by CheckPair.
var (
	ErrSetMismatch = errors.New("shares come from different sets")
	ErrSameShare   = errors.New("both entries are the same share number")
)

// SetMismatchError carries the two set IDs; Error() is the CLI text.
type SetMismatchError struct{ A, B []byte }

func (e *SetMismatchError) Error() string {
	return fmt.Sprintf("these two shares come from different sets (set IDs %x and %x); recovery needs two shares from the same split", e.A, e.B)
}

func (e *SetMismatchError) Is(target error) bool { return target == ErrSetMismatch }

// SameShareError carries the duplicated share number.
type SameShareError struct{ X int }

func (e *SameShareError) Error() string {
	return fmt.Sprintf("both entries are share number %d; recovery needs two different shares", e.X)
}

func (e *SameShareError) Is(target error) bool { return target == ErrSameShare }

// CheckPair checks that two decoded shares belong to the same set and
// are different shares. The set-ID check comes first, as in the CLI.
func CheckPair(a shamir.Share, aID []byte, b shamir.Share, bID []byte) error {
	if !bytes.Equal(aID, bID) {
		return &SetMismatchError{A: aID, B: bID}
	}
	if a.X == b.X {
		return &SameShareError{X: int(a.X)}
	}
	return nil
}

// SplitWallet splits wallet entropy into three 2-of-3 shares and
// returns the set ID and the encoded shares.
func SplitWallet(entropy []byte) ([]byte, []string, error) {
	shares, err := shamir.Split(entropy)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to split entropy: %v", err)
	}
	setID := recovery.SetID(entropy)
	encoded := make([]string, len(shares))
	for i, sh := range shares {
		encoded[i], err = shareformat.Encode(sh, setID)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to encode share %d: %v", i+1, err)
		}
	}
	return setID, encoded, nil
}

// SplitPassphrase splits a BIP39 passphrase into its own 2-of-3 share
// set and returns the set ID and the encoded shares.
func SplitPassphrase(pass string) ([]byte, []string, error) {
	packed, err := passphrase.Pack(pass)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot protect the passphrase: %v", err)
	}
	shares, err := shamir.Split(packed)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to split the passphrase: %v", err)
	}
	setID, err := passphrase.NewSetID()
	if err != nil {
		return nil, nil, err
	}
	encoded := make([]string, len(shares))
	for i, sh := range shares {
		encoded[i], err = shareformat.EncodePassphrase(sh, setID)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to encode passphrase share %d: %v", i+1, err)
		}
	}
	return setID, encoded, nil
}

// RecoverWallet recombines two wallet shares and returns the mnemonic.
// Errors are returned unchanged so callers can match them with
// errors.Is against the recovery package's sentinels.
func RecoverWallet(shares []shamir.Share, setID []byte) (string, error) {
	result, err := recovery.RecoverWithSetID(shares, setID)
	if err != nil {
		return "", err
	}
	return result.Mnemonic, nil
}

// RecoverPassphrase recombines two passphrase shares and returns the
// passphrase. Errors are returned unchanged (see passphrase.ErrCorrupt).
func RecoverPassphrase(shares []shamir.Share) (string, error) {
	return passphrase.Recover(shares)
}
