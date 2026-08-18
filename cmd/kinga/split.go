package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/xbuyan/kinga/internal/bip39"
	"github.com/xbuyan/kinga/internal/shamir"
)

func runSplit() {
	fs := flag.NewFlagSet("split", flag.ExitOnError)
	entropyFile := fs.String("entropy-file", "./kinga-entropy.bin", "path to the entropy file written by 'kinga generate' (ignored if --from-mnemonic is set)")
	fromMnemonic := fs.String("from-mnemonic", "", "split an existing wallet's 12-word mnemonic instead of reading the entropy file — for wallets that already exist, not created via 'kinga generate'")
	fs.Parse(os.Args[2:])

	entropy, err := resolveEntropy(*fromMnemonic, *entropyFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	shares, err := shamir.Split(entropy)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to split entropy: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("=== Kinga: Secret Split (2-of-3) ===")
	fmt.Println()
	fmt.Println("Share 1 — KEEP THIS YOURSELF. Do not distribute it.")
	printShare(shares[0])
	fmt.Println()
	fmt.Println("Share 2 — give to Guardian A (use with 'kinga distribute'):")
	printShare(shares[1])
	fmt.Println()
	fmt.Println("Share 3 — give to Guardian B (use with 'kinga distribute'):")
	printShare(shares[2])
	fmt.Println()
	fmt.Println("Any 2 of these 3 shares can recover your wallet. 1 alone reveals nothing.")
}

// resolveEntropy determines the entropy to split, from exactly one of
// two sources: an existing mnemonic the user already has (the realistic
// path for most real users, who already have a funded wallet), or the
// entropy file written by 'kinga generate' (for a wallet created fresh
// via Kinga itself). Never silently falls back from one to the other —
// if --from-mnemonic is provided but invalid, that's a hard error, not
// a quiet retry against the entropy file.
func resolveEntropy(mnemonicFlag, entropyFilePath string) ([]byte, error) {
	if strings.TrimSpace(mnemonicFlag) != "" {
		entropy, err := bip39.FromMnemonic(strings.TrimSpace(mnemonicFlag))
		if err != nil {
			return nil, fmt.Errorf("the mnemonic provided to --from-mnemonic is invalid: %w\n(check for typos — every word must be spelled exactly as in the BIP39 wordlist, and the checksum must match)", err)
		}
		return entropy, nil
	}

	entropy, err := os.ReadFile(entropyFilePath)
	if err != nil {
		return nil, fmt.Errorf("failed to read entropy file %s: %w\n(run 'kinga generate' first, or use --from-mnemonic if you already have a wallet)", entropyFilePath, err)
	}
	return entropy, nil
}

func printShare(s shamir.Share) {
	fmt.Printf("  x-coordinate: %d\n", s.X)
	fmt.Printf("  value (hex):  %s\n", hex.EncodeToString(s.YVal))
}