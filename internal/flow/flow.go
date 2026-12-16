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
	ErrSameShare   = errors.New("the same share number was entered twice")
)

// SetMismatchError carries the two set IDs; Error() is the CLI text.
type SetMismatchError struct{ A, B []byte }

func (e *SetMismatchError) Error() string {
	return fmt.Sprintf("these shares come from different sets (set IDs %x and %x); recovery needs shares from the same split", e.A, e.B)
}

func (e *SetMismatchError) Is(target error) bool { return target == ErrSetMismatch }

// SameShareError carries the duplicated share number.
type SameShareError struct{ X int }

func (e *SameShareError) Error() string {
	return fmt.Sprintf("share number %d was entered more than once; recovery needs different shares", e.X)
}

func (e *SameShareError) Is(target error) bool { return target == ErrSameShare }

// ParamsMismatchError is reported when shares with the same set ID
// disagree about the k-of-n shape of the set.
type ParamsMismatchError struct{ A, B shareformat.Params }

func (e *ParamsMismatchError) Error() string {
	return fmt.Sprintf("these shares disagree about the set: one says %d-of-%d, another says %d-of-%d; a share may have been altered",
		e.A.K, e.A.N, e.B.K, e.B.N)
}

// CheckParams checks that every share declares the same k-of-n shape as
// the first.
func CheckParams(params []shareformat.Params) error {
	for _, p := range params[1:] {
		if p != params[0] {
			return &ParamsMismatchError{A: params[0], B: p}
		}
	}
	return nil
}

// CheckSet checks that decoded shares all carry the same set ID and are
// different shares. The set-ID check comes first, as in the CLI.
func CheckSet(shares []shamir.Share, ids [][]byte) error {
	for i := 1; i < len(ids); i++ {
		if !bytes.Equal(ids[0], ids[i]) {
			return &SetMismatchError{A: ids[0], B: ids[i]}
		}
	}
	seen := make(map[byte]bool, len(shares))
	for _, s := range shares {
		if seen[s.X] {
			return &SameShareError{X: int(s.X)}
		}
		seen[s.X] = true
	}
	return nil
}

// CheckPair checks that two decoded shares belong to the same set and
// are different shares. The set-ID check comes first, as in the CLI.
func CheckPair(a shamir.Share, aID []byte, b shamir.Share, bID []byte) error {
	return CheckSet([]shamir.Share{a, b}, [][]byte{aID, bID})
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

// SplitWalletKN splits wallet entropy into n version 2 shares, any k of
// which recover it, and returns the set ID and the encoded shares.
func SplitWalletKN(entropy []byte, k, n int) ([]byte, []string, error) {
	shares, err := shamir.SplitKN(entropy, k, n)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to split entropy: %w", err)
	}
	setID := recovery.SetID(entropy)
	p := shareformat.Params{K: k, N: n}
	encoded := make([]string, len(shares))
	for i, sh := range shares {
		encoded[i], err = shareformat.EncodeKN(sh, setID, p)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to encode share %d: %w", i+1, err)
		}
	}
	return setID, encoded, nil
}

// SplitPassphraseKN splits a BIP39 passphrase into its own n version 2
// shares, any k of which recover it, and returns the set ID and the
// encoded shares.
func SplitPassphraseKN(pass string, k, n int) ([]byte, []string, error) {
	packed, err := passphrase.Pack(pass)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot protect the passphrase: %w", err)
	}
	shares, err := shamir.SplitKN(packed, k, n)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to split the passphrase: %w", err)
	}
	setID, err := passphrase.NewSetID()
	if err != nil {
		return nil, nil, err
	}
	p := shareformat.Params{K: k, N: n}
	encoded := make([]string, len(shares))
	for i, sh := range shares {
		encoded[i], err = shareformat.EncodePassphraseKN(sh, setID, p)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to encode passphrase share %d: %w", i+1, err)
		}
	}
	return setID, encoded, nil
}

// ShareDecodeError says which entered share (1-based) could not be read.
type ShareDecodeError struct {
	Index int
	Err   error
}

func (e *ShareDecodeError) Error() string { return fmt.Sprintf("share %d: %v", e.Index, e.Err) }
func (e *ShareDecodeError) Unwrap() error { return e.Err }

// ShareCountError is reported when the number of shares entered is not
// the k the set declares. Need is 0 when no shares were entered.
type ShareCountError struct {
	Have   int
	Need   int
	Params shareformat.Params
}

func (e *ShareCountError) Error() string {
	if e.Need == 0 {
		return "no shares were given"
	}
	return fmt.Sprintf("this set is %d-of-%d, so it needs exactly %d shares, got %d", e.Params.K, e.Params.N, e.Need, e.Have)
}

func (e *ShareCountError) Is(target error) bool { return target == recovery.ErrWrongShareCount }

// ShareSet is a set of decoded shares that have been checked to belong
// together, with the k-of-n shape they declare.
type ShareSet struct {
	Shares []shamir.Share
	SetID  []byte
	Params shareformat.Params
}

// DecodeWalletSet decodes wallet share strings (version 1 or 2).
func DecodeWalletSet(texts []string) (ShareSet, error) {
	return decodeSet(texts, shareformat.DecodeAny)
}

// DecodePassphraseSet decodes passphrase share strings (version 1 or 2).
func DecodePassphraseSet(texts []string) (ShareSet, error) {
	return decodeSet(texts, shareformat.DecodePassphraseAny)
}

// decodeSet decodes every share string, checks that they belong
// together and that exactly k of them were given, where k is read from
// the shares themselves. Checks run in this order: set ID, then k-of-n
// shape, then duplicate share numbers, then the count.
func decodeSet(texts []string, dec func(string) (shamir.Share, []byte, shareformat.Params, error)) (ShareSet, error) {
	if len(texts) == 0 {
		return ShareSet{}, &ShareCountError{}
	}
	var d ShareSet
	ids := make([][]byte, 0, len(texts))
	all := make([]shareformat.Params, 0, len(texts))
	for i, text := range texts {
		sh, id, p, err := dec(text)
		if err != nil {
			return ShareSet{}, &ShareDecodeError{Index: i + 1, Err: err}
		}
		d.Shares = append(d.Shares, sh)
		ids = append(ids, id)
		all = append(all, p)
	}
	d.SetID, d.Params = ids[0], all[0]

	for i := 1; i < len(ids); i++ {
		if !bytes.Equal(ids[0], ids[i]) {
			return ShareSet{}, &SetMismatchError{A: ids[0], B: ids[i]}
		}
	}
	if err := CheckParams(all); err != nil {
		return ShareSet{}, err
	}
	if err := CheckSet(d.Shares, ids); err != nil {
		return ShareSet{}, err
	}
	if len(d.Shares) != d.Params.K {
		return ShareSet{}, &ShareCountError{Have: len(d.Shares), Need: d.Params.K, Params: d.Params}
	}
	return d, nil
}

// RecoverWalletShares decodes wallet share strings (version 1 or 2),
// reads k from them and returns the mnemonic. Errors keep their types
// so callers can match them with errors.Is and errors.As.
func RecoverWalletShares(texts []string) (string, error) {
	d, err := DecodeWalletSet(texts)
	if err != nil {
		return "", err
	}
	return RecoverWalletK(d.Shares, d.SetID, d.Params.K)
}

// RecoverWalletK recombines exactly k wallet shares and returns the
// mnemonic.
func RecoverWalletK(shares []shamir.Share, setID []byte, k int) (string, error) {
	result, err := recovery.RecoverWithSetIDK(shares, setID, k)
	if err != nil {
		return "", err
	}
	return result.Mnemonic, nil
}

// RecoverPassphraseShares decodes passphrase share strings (version 1 or
// 2), reads k from them and returns the passphrase.
func RecoverPassphraseShares(texts []string) (string, error) {
	d, err := DecodePassphraseSet(texts)
	if err != nil {
		return "", err
	}
	return passphrase.RecoverK(d.Shares, d.Params.K)
}

// RecoverPassphraseK recombines exactly k passphrase shares and returns
// the passphrase.
func RecoverPassphraseK(shares []shamir.Share, k int) (string, error) {
	return passphrase.RecoverK(shares, k)
}
