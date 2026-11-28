package main

import (
	"bufio"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"

	"golang.org/x/term"

	"github.com/xbuyan/kinga/internal/bip39"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

func runSplit() {
	fs := flag.NewFlagSet("split", flag.ExitOnError)
	entropyFile := fs.String("entropy-file", "./kinga-entropy.bin", "entropy file written by 'kinga generate' (used when no mnemonic option is given)")
	fromStdin := fs.Bool("stdin", false, "read an existing wallet's mnemonic (12 to 24 words) from the terminal (hidden) or from piped input; recommended")
	fromMnemonic := fs.String("from-mnemonic", "", "existing wallet's mnemonic as an argument; leaves the seed in your shell history, prefer --stdin")
	fs.Parse(os.Args[2:])

	if *fromStdin && strings.TrimSpace(*fromMnemonic) != "" {
		fatalf("use either --stdin or --from-mnemonic, not both")
	}

	var entropy []byte
	var err error
	usedMnemonic := false

	switch {
	case *fromStdin:
		raw, rerr := readMnemonicStdin()
		if rerr != nil {
			fatalf("%v", rerr)
		}
		entropy, err = entropyFromMnemonic(raw)
		usedMnemonic = true
	case strings.TrimSpace(*fromMnemonic) != "":
		fmt.Fprintln(os.Stderr, "warning: --from-mnemonic leaves your seed in your shell history; prefer --stdin")
		entropy, err = entropyFromMnemonic(*fromMnemonic)
		usedMnemonic = true
	default:
		entropy, err = readEntropyFile(*entropyFile)
	}
	if err != nil {
		fatalf("%v", err)
	}

	shares, err := shamir.Split(entropy)
	if err != nil {
		fatalf("failed to split entropy: %v", err)
	}

	setID := recovery.SetID(entropy)
	encoded := make([]string, len(shares))
	for i, s := range shares {
		encoded[i], err = shareformat.Encode(s, setID)
		if err != nil {
			fatalf("failed to encode share %d: %v", i+1, err)
		}
	}

	fmt.Println("=== Kinga: Secret Split (2-of-3) ===")
	fmt.Println()
	fmt.Printf("Set ID: %s\n", hex.EncodeToString(setID))
	fmt.Println("(every share carries this ID so recovery can check the shares belong together)")
	fmt.Println()
	fmt.Println("Share 1 - KEEP THIS YOURSELF. Do not distribute it.")
	fmt.Printf("  %s\n\n", encoded[0])
	fmt.Println("Share 2 - give to Guardian A:")
	fmt.Printf("  %s\n\n", encoded[1])
	fmt.Println("Share 3 - give to Guardian B:")
	fmt.Printf("  %s\n\n", encoded[2])
	fmt.Println("Any 2 of these 3 shares recover your wallet. One alone reveals nothing.")
	fmt.Println("Copy each share exactly as shown; the dashes are optional when typing it back.")
	if usedMnemonic {
		fmt.Println()
		fmt.Println("NOTE: these shares protect the mnemonic words only. If your wallet also uses a")
		fmt.Println("BIP39 passphrase (a \"25th word\"), it is NOT covered. Store it separately, or")
		fmt.Println("recovery will open an empty wallet.")
	}
}

func readMnemonicStdin() (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, "Enter your mnemonic, 12 to 24 words (input is hidden): ")
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", fmt.Errorf("failed to read mnemonic: %w", err)
		}
		return string(b), nil
	}
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		return "", fmt.Errorf("no mnemonic received on stdin")
	}
	return line, nil
}

func entropyFromMnemonic(raw string) ([]byte, error) {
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

func readEntropyFile(path string) ([]byte, error) {
	entropy, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read entropy file %s: %w\n(run 'kinga generate' first, or use --stdin if you already have a wallet)", path, err)
	}
	if _, err := bip39.ToMnemonic(entropy); err != nil {
		return nil, fmt.Errorf("entropy file %s is not valid wallet entropy: %w", path, err)
	}
	return entropy, nil
}
