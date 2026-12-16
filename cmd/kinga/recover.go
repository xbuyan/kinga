package main

import (
	"bufio"
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/xbuyan/kinga/internal/flow"
	"github.com/xbuyan/kinga/internal/passphrase"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

const maxShareAttempts = 3

type decodeFunc func(string) (shamir.Share, []byte, shareformat.Params, error)

// shareSet is the shares collected for one set, all checked to belong
// together, plus the k-of-n shape they declare.
type shareSet struct {
	shares []shamir.Share
	setID  []byte
	params shareformat.Params
}

func runRecover() {
	fs := flag.NewFlagSet("recover", flag.ExitOnError)
	withPassphrase := fs.Bool("passphrase", false, "also recover the BIP39 passphrase from the shares of its own set")
	fs.Parse(os.Args[2:])

	reader := bufio.NewReader(os.Stdin)

	set, err := collectShareSet(reader, os.Stdout, os.Stderr, "share", "kinga1 or kinga2", shareformat.DecodeAny)
	if err != nil {
		fatalf("%v", err)
	}
	mnemonic, err := flow.RecoverWalletK(set.shares, set.setID, set.params.K)
	if err != nil {
		printRecoveryError(err)
		os.Exit(1)
	}
	fmt.Println("\nRecovery successful. Mnemonic:")
	fmt.Println(mnemonic)

	if !*withPassphrase {
		return
	}

	fmt.Println("\nNow enter the shares of the passphrase set.")
	pset, err := collectShareSet(reader, os.Stdout, os.Stderr, "passphrase share", "kingap1 or kingap2", shareformat.DecodePassphraseAny)
	if err != nil {
		fatalf("%v", err)
	}
	pass, err := flow.RecoverPassphraseK(pset.shares, pset.params.K)
	if err != nil {
		if errors.Is(err, passphrase.ErrCorrupt) {
			fatalf("the passphrase shares do not fit together: one is mistyped, corrupted, or from a different set. Do not trust this result; try again with the original shares.")
		}
		fatalf("could not recover the passphrase: %v", err)
	}
	fmt.Println("\nPassphrase recovered:")
	fmt.Println(pass)
	fmt.Printf("(%d characters; any spaces at the start or end are part of it)\n", utf8.RuneCountInString(pass))
}

// collectShareSet prompts for the shares of one set. The first share
// declares k, so the user is never asked how many shares there are; the
// rest are prompted until k have been entered. A share from another set,
// one with a different shape, or a repeated share number stops the
// recovery with a specific error.
func collectShareSet(r *bufio.Reader, out, errOut io.Writer, noun, expectedPrefix string, decode decodeFunc) (shareSet, error) {
	var set shareSet
	for n := 1; ; n++ {
		label := fmt.Sprintf("%s %d", noun, n)
		if n > 1 {
			label = fmt.Sprintf("%s %d of %d", noun, n, set.params.K)
		}
		s, id, p, err := promptShare(r, out, errOut, label, expectedPrefix, decode)
		if err != nil {
			return shareSet{}, err
		}

		if n == 1 {
			set.setID, set.params = id, p
			fmt.Fprintf(out, "This is a %d-of-%d set: you need %d shares in total.\n", p.K, p.N, p.K)
		} else {
			if !bytes.Equal(id, set.setID) {
				return shareSet{}, &flow.SetMismatchError{A: set.setID, B: id}
			}
			if err := flow.CheckParams([]shareformat.Params{set.params, p}); err != nil {
				return shareSet{}, err
			}
			for _, prev := range set.shares {
				if prev.X == s.X {
					return shareSet{}, &flow.SameShareError{X: int(s.X)}
				}
			}
		}
		set.shares = append(set.shares, s)
		if len(set.shares) == set.params.K {
			return set, nil
		}
	}
}

func promptShare(r *bufio.Reader, out, errOut io.Writer, label, expectedPrefix string, decode decodeFunc) (shamir.Share, []byte, shareformat.Params, error) {
	for attempt := 1; attempt <= maxShareAttempts; attempt++ {
		fmt.Fprintf(out, "Enter %s: ", label)
		line, err := r.ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			return shamir.Share{}, nil, shareformat.Params{}, fmt.Errorf("no input received for %s", label)
		}
		s, id, p, derr := decode(line)
		if derr == nil {
			return s, id, p, nil
		}
		fmt.Fprintf(errOut, "  %s\n", describeShareError(derr, expectedPrefix))
		if attempt < maxShareAttempts {
			fmt.Fprintln(errOut, "  Please try again.")
		}
	}
	return shamir.Share{}, nil, shareformat.Params{}, fmt.Errorf("could not read %s after %d attempts", label, maxShareAttempts)
}

func describeShareError(err error, expectedPrefix string) string {
	switch {
	case errors.Is(err, shareformat.ErrWrongPrefix):
		return fmt.Sprintf("That is not the kind of share expected here; it should start with %s. (Wallet shares start with kinga1 or kinga2, passphrase shares with kingap1 or kingap2.)",
			expectedPrefix)
	case errors.Is(err, shareformat.ErrChecksum):
		return "The checksum does not match: at least one character is mistyped or missing. Compare with the original, character by character."
	case errors.Is(err, shareformat.ErrBadEncoding):
		return "The share contains invalid characters (apart from the dashes, shares use only 0-9 and a-f)."
	case errors.Is(err, shareformat.ErrTooShort):
		return "The share is too short; part of it is missing."
	default:
		return fmt.Sprintf("The share could not be read: %v", err)
	}
}

func printRecoveryError(err error) {
	switch {
	case errors.Is(err, recovery.ErrWrongShareCount):
		fmt.Fprintln(os.Stderr, "Error: the wrong number of shares was supplied for this set.")
	case errors.Is(err, recovery.ErrShareCombination):
		fmt.Fprintln(os.Stderr, "Error: the shares could not be combined. Check that all of them were entered correctly.")
	case errors.Is(err, recovery.ErrFingerprintMismatch):
		fmt.Fprintln(os.Stderr, "Error: the recovered result does not match the set ID inside the shares. One share is likely corrupted or from a different split. Do not trust this recovery; try again with the original shares.")
	case errors.Is(err, recovery.ErrChecksumFailed):
		fmt.Fprintln(os.Stderr, "Error: recovered entropy could not be encoded as a valid mnemonic. This indicates an internal error, not a share problem.")
	default:
		fmt.Fprintf(os.Stderr, "Error: unexpected failure during recovery: %v\n", err)
	}
}
