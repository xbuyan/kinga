package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

const maxShareAttempts = 3

func runRecover() {
	reader := bufio.NewReader(os.Stdin)
	shares := make([]shamir.Share, 0, 2)
	var setID []byte

	for i := 1; i <= 2; i++ {
		s, id := promptShare(reader, i)
		if i == 1 {
			setID = id
		} else if !bytes.Equal(id, setID) {
			fatalf("these two shares come from different wallets (set IDs %x and %x); recovery needs two shares from the same split", setID, id)
		}
		shares = append(shares, s)
	}

	if shares[0].X == shares[1].X {
		fatalf("both entries are share number %d; recovery needs two different shares", shares[0].X)
	}

	result, err := recovery.RecoverWithSetID(shares, setID)
	if err != nil {
		printRecoveryError(err)
		os.Exit(1)
	}

	fmt.Println("\nRecovery successful. Mnemonic:")
	fmt.Println(result.Mnemonic)
}

func promptShare(r *bufio.Reader, n int) (shamir.Share, []byte) {
	for attempt := 1; attempt <= maxShareAttempts; attempt++ {
		fmt.Printf("Enter share %d: ", n)
		line, err := r.ReadString('\n')
		if err != nil && strings.TrimSpace(line) == "" {
			fatalf("no input received for share %d", n)
		}
		s, id, derr := shareformat.Decode(line)
		if derr == nil {
			return s, id
		}
		fmt.Fprintf(os.Stderr, "  %s\n", describeShareError(derr))
		if attempt < maxShareAttempts {
			fmt.Fprintln(os.Stderr, "  Please try again.")
		}
	}
	fatalf("could not read share %d after %d attempts", n, maxShareAttempts)
	return shamir.Share{}, nil
}

func describeShareError(err error) string {
	switch {
	case errors.Is(err, shareformat.ErrWrongPrefix):
		return "That does not look like a Kinga share; it should start with \"kinga1\"."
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
