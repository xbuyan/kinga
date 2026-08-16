package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
)

func runRecover() {
	reader := bufio.NewReader(os.Stdin)
	shares := make([]shamir.Share, 0, 2)

	for i := 1; i <= 2; i++ {
		fmt.Printf("Enter share %d — x-coordinate: ", i)
		xInput, _ := reader.ReadString('\n')
		x, err := strconv.Atoi(strings.TrimSpace(xInput))
		if err != nil || x < 1 || x > 255 {
			fmt.Fprintf(os.Stderr, "invalid x-coordinate: %q (must be an integer 1-255)\n", xInput)
			os.Exit(1)
		}

		fmt.Printf("Enter share %d — hex-encoded value: ", i)
		yInput, _ := reader.ReadString('\n')
		yBytes, err := hexDecode(strings.TrimSpace(yInput))
		if err != nil {
			fmt.Fprintf(os.Stderr, "invalid share value: %v\n", err)
			os.Exit(1)
		}

		shares = append(shares, shamir.Share{X: byte(x), YVal: yBytes})
	}

	fmt.Print("Enter the expected fingerprint (published at split time): ")
	fpInput, _ := reader.ReadString('\n')
	expectedFingerprint := strings.TrimSpace(fpInput)
	if expectedFingerprint == "" {
		fmt.Fprintln(os.Stderr, "fingerprint must not be empty — recovery cannot verify correctness without it")
		os.Exit(1)
	}

	result, err := recovery.Recover(shares, expectedFingerprint)
	if err != nil {
		printRecoveryError(err)
		os.Exit(1)
	}

	fmt.Println("\nRecovery successful. Mnemonic:")
	fmt.Println(result.Mnemonic)
}

func printRecoveryError(err error) {
	switch {
	case errors.Is(err, recovery.ErrWrongShareCount):
		fmt.Fprintln(os.Stderr, "Error: recovery requires exactly two shares.")
	case errors.Is(err, recovery.ErrShareCombination):
		fmt.Fprintln(os.Stderr, "Error: the two shares could not be combined — check that both were entered correctly and belong to the same secret.")
	case errors.Is(err, recovery.ErrFingerprintMismatch):
		fmt.Fprintln(os.Stderr, "Error: recovery produced an unexpected result — one or both shares are likely corrupted, mistyped, or mismatched. Do not trust this recovery. Try again with the original shares.")
	case errors.Is(err, recovery.ErrChecksumFailed):
		fmt.Fprintln(os.Stderr, "Error: recovered entropy could not be encoded as a valid mnemonic — this indicates an internal error, not a share problem.")
	default:
		fmt.Fprintf(os.Stderr, "Error: unexpected failure during recovery: %v\n", err)
	}
}

func hexDecode(s string) ([]byte, error) {
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("not valid hex: %w", err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("share value is empty")
	}
	return b, nil
}
