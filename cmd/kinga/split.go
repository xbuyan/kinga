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
	"github.com/xbuyan/kinga/internal/passphrase"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

// stdinReader is shared so piped input (mnemonic on line 1, passphrase
// on line 2) is not lost to buffering.
var stdinReader = bufio.NewReader(os.Stdin)

func runSplit() {
	fs := flag.NewFlagSet("split", flag.ExitOnError)
	entropyFile := fs.String("entropy-file", "./kinga-entropy.bin", "entropy file written by 'kinga generate' (used when no mnemonic option is given)")
	fromStdin := fs.Bool("stdin", false, "read an existing wallet's mnemonic (12 to 24 words) from the terminal (hidden) or from piped input; recommended")
	fromMnemonic := fs.String("from-mnemonic", "", "existing wallet's mnemonic as an argument; leaves the seed in your shell history, prefer --stdin")
	withPassphrase := fs.Bool("passphrase", false, "also split the wallet's BIP39 passphrase (the \"25th word\") into its own 2-of-3 share set, for separate guardians")
	fs.Parse(os.Args[2:])

	if *fromStdin && strings.TrimSpace(*fromMnemonic) != "" {
		fatalf("use either --stdin or --from-mnemonic, not both")
	}

	var entropy []byte
	var err error
	usedMnemonic := false

	switch {
	case *fromStdin:
		raw, rerr := readSecretLine("Enter your mnemonic, 12 to 24 words (input is hidden): ")
		if rerr != nil {
			fatalf("no mnemonic received: %v", rerr)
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

	var pass string
	if *withPassphrase {
		pass, err = readPassphrase()
		if err != nil {
			fatalf("%v", err)
		}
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

	printSet("Kinga: Secret Split (2-of-3)", setID, []string{
		"Share 1 - KEEP THIS YOURSELF. Do not distribute it.",
		"Share 2 - give to Guardian A:",
		"Share 3 - give to Guardian B:",
	}, encoded)
	fmt.Println("Any 2 of these 3 shares recover your wallet. One alone reveals nothing.")
	fmt.Println("Copy each share exactly as shown; the dashes are optional when typing it back.")

	if *withPassphrase {
		packed, perr := passphrase.Pack(pass)
		if perr != nil {
			fatalf("cannot protect the passphrase: %v", perr)
		}
		pShares, perr := shamir.Split(packed)
		if perr != nil {
			fatalf("failed to split the passphrase: %v", perr)
		}
		pSetID, perr := passphrase.NewSetID()
		if perr != nil {
			fatalf("%v", perr)
		}
		pEncoded := make([]string, len(pShares))
		for i, s := range pShares {
			pEncoded[i], perr = shareformat.EncodePassphrase(s, pSetID)
			if perr != nil {
				fatalf("failed to encode passphrase share %d: %v", i+1, perr)
			}
		}

		fmt.Println()
		printSet("Kinga: Passphrase Split (2-of-3)", pSetID, []string{
			"Passphrase share 1 - KEEP THIS YOURSELF. Do not distribute it.",
			"Passphrase share 2 - give to Guardian C:",
			"Passphrase share 3 - give to Guardian D:",
		}, pEncoded)
		fmt.Println("Choose Guardians C and D who are NOT Guardians A or B. The passphrase exists so")
		fmt.Println("that two seed guardians colluding still cannot open your wallet, and that only")
		fmt.Println("holds if they cannot also reach two passphrase shares.")
		fmt.Println("Recovering the wallet needs two shares of EACH set: 'kinga recover --passphrase'.")
	} else if usedMnemonic {
		fmt.Println()
		fmt.Println("NOTE: these shares protect the mnemonic words only. If your wallet also uses a")
		fmt.Println("BIP39 passphrase (a \"25th word\"), run again with --passphrase to protect it with")
		fmt.Println("its own set of shares, or store it separately; otherwise recovery opens an empty wallet.")
	}
}

func printSet(title string, setID []byte, labels, encoded []string) {
	fmt.Printf("=== %s ===\n\n", title)
	fmt.Printf("Set ID: %s\n", hex.EncodeToString(setID))
	fmt.Println("(every share in this set carries this ID so recovery can check the shares belong together)")
	for i := range encoded {
		fmt.Printf("\n%s\n  %s\n", labels[i], encoded[i])
	}
	fmt.Println()
}

// readSecretLine reads one line: hidden from the terminal, or the next
// line of piped input. Only the line ending is trimmed, because a
// passphrase may legitimately start or end with spaces.
func readSecretLine(prompt string) (string, error) {
	fd := int(os.Stdin.Fd())
	if term.IsTerminal(fd) {
		fmt.Fprint(os.Stderr, prompt)
		b, err := term.ReadPassword(fd)
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	line, err := stdinReader.ReadString('\n')
	if err != nil && line == "" {
		return "", err
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// readPassphrase reads the BIP39 passphrase and, on a terminal, asks for
// it twice: a typo here would silently protect the wrong passphrase.
func readPassphrase() (string, error) {
	first, err := readSecretLine("Enter your BIP39 passphrase (hidden): ")
	if err != nil {
		return "", fmt.Errorf("no passphrase received: %w", err)
	}
	if first == "" {
		return "", fmt.Errorf("the passphrase is empty; leave out --passphrase if your wallet does not use one")
	}
	if term.IsTerminal(int(os.Stdin.Fd())) {
		second, err := readSecretLine("Enter it again to confirm: ")
		if err != nil {
			return "", fmt.Errorf("no confirmation received: %w", err)
		}
		if second != first {
			return "", fmt.Errorf("the two entries do not match; nothing was split")
		}
	}
	return first, nil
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
