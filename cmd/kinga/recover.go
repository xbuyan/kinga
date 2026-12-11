package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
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

type decodeFunc func(string) (shamir.Share, []byte, error)

func runRecover() {
	fs := flag.NewFlagSet("recover", flag.ExitOnError)
	withPassphrase := fs.Bool("passphrase", false, "also recover the BIP39 passphrase from its own two shares")
	fs.Parse(os.Args[2:])

	reader := bufio.NewReader(os.Stdin)

	shares, setID := readShareSet(reader, "share", shareformat.Prefix, shareformat.Decode)
	mnemonic, err := flow.RecoverWallet(shares, setID)
	if err != nil {
		printRecoveryError(err)
		os.Exit(1)
	}
	fmt.Println("\nRecovery successful. Mnemonic:")
	fmt.Println(mnemonic)

	if !*withPassphrase {
		return
	}

	fmt.Println("\nNow enter two shares of the passphrase set.")
	pShares, _ := readShareSet(reader, "passphrase share", shareformat.PassphrasePrefix, shareformat.DecodePassphrase)
	pass, err := flow.RecoverPassphrase(pShares)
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

// readShareSet prompts for two shares of one kind and checks that they
// belong together.
func readShareSet(r *bufio.Reader, noun, expectedPrefix string, decode decodeFunc) ([]shamir.Share, []byte) {
	a, aID := promptShare(r, noun, 1, expectedPrefix, decode)
	b, bID := promptShare(r, noun, 2, expectedPrefix, decode)
	if err := flow.CheckPair(a, aID, b, bID); err != nil {
		fatalf("%v", err)
	}
	return []shamir.Share{a, b}, aID
}

func promptShare(r *bufio.Reader, noun string, n int, expectedPrefix string, decode decodeFunc) (shamir.Share, []byte) {
	for attempt := 1; attempt <= maxShareAttempts; attempt++ {
		fmt.Printf("Enter %s %d: ", noun, n)
		line, err := r.ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			fatalf("no input received for %s %d", noun, n)
		}
		s, id, derr := decode(line)
		if derr == nil {
			return s, id
		}
		fmt.Fprintf(os.Stderr, "  %s\n", describeShareError(derr, expectedPrefix))
		if attempt < maxShareAttempts {
			fmt.Fprintln(os.Stderr, "  Please try again.")
		}
	}
	fatalf("could not read %s %d after %d attempts", noun, n, maxShareAttempts)
	return shamir.Share{}, nil
}

func describeShareError(err error, expectedPrefix string) string {
	switch {
	case errors.Is(err, shareformat.ErrWrongPrefix):
		return fmt.Sprintf("That is not the kind of share expected here; it should start with %q. (Wallet shares start with %q, passphrase shares with %q.)",
			expectedPrefix, shareformat.Prefix, shareformat.PassphrasePrefix)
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
		fmt.Fprintln(os.Stderr, "Error: recovery requires exactly two shares.")
	case errors.Is(err, recovery.ErrShareCombination):
		fmt.Fprintln(os.Stderr, "Error: the two shares could not be combined. Check that both were entered correctly.")
	case errors.Is(err, recovery.ErrFingerprintMismatch):
		fmt.Fprintln(os.Stderr, "Error: the recovered result does not match the set ID inside the shares. One share is likely corrupted or from a different split. Do not trust this recovery; try again with the original shares.")
	case errors.Is(err, recovery.ErrChecksumFailed):
		fmt.Fprintln(os.Stderr, "Error: recovered entropy could not be encoded as a valid mnemonic. This indicates an internal error, not a share problem.")
	default:
		fmt.Fprintf(os.Stderr, "Error: unexpected failure during recovery: %v\n", err)
	}
}
