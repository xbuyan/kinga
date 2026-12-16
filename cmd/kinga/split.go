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
	"github.com/xbuyan/kinga/internal/flow"
	"github.com/xbuyan/kinga/internal/shamir"
)

// stdinReader is shared so piped input (mnemonic on line 1, passphrase
// on line 2) is not lost to buffering.
var stdinReader = bufio.NewReader(os.Stdin)

func runSplit() {
	fs := flag.NewFlagSet("split", flag.ExitOnError)
	entropyFile := fs.String("entropy-file", "./kinga-entropy.bin", "entropy file written by 'kinga generate' (used when no mnemonic option is given)")
	fromStdin := fs.Bool("stdin", false, "read an existing wallet's mnemonic (12 to 24 words) from the terminal (hidden) or from piped input; recommended")
	fromMnemonic := fs.String("from-mnemonic", "", "existing wallet's mnemonic as an argument; leaves the seed in your shell history, prefer --stdin")
	withPassphrase := fs.Bool("passphrase", false, "also split the wallet's BIP39 passphrase (the \"25th word\") into its own share set (same k-of-n), for separate guardians")
	threshold := fs.Int("threshold", shamir.DefaultThreshold, "k: how many shares recover the wallet; giving --threshold or --shares writes version 2 (kinga2) shares")
	shareTotal := fs.Int("shares", shamir.DefaultShares, "n: how many shares to create, yours included")
	fs.Parse(os.Args[2:])

	explicitShape := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "threshold" || f.Name == "shares" {
			explicitShape = true
		}
	})
	k, n := *threshold, *shareTotal
	if k < shamir.MinThreshold || n > shamir.MaxShares || k > n {
		fatalf("a %d-of-%d split is not valid: need %d <= --threshold <= --shares <= %d", k, n, shamir.MinThreshold, shamir.MaxShares)
	}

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
		entropy, err = flow.EntropyFromMnemonic(raw)
		usedMnemonic = true
	case strings.TrimSpace(*fromMnemonic) != "":
		fmt.Fprintln(os.Stderr, "warning: --from-mnemonic leaves your seed in your shell history; prefer --stdin")
		entropy, err = flow.EntropyFromMnemonic(*fromMnemonic)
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

	var setID []byte
	var encoded []string
	if explicitShape {
		setID, encoded, err = flow.SplitWalletKN(entropy, k, n)
	} else {
		setID, encoded, err = flow.SplitWallet(entropy)
	}
	if err != nil {
		fatalf("%v", err)
	}

	printSet(fmt.Sprintf("Kinga: Secret Split (%d-of-%d)", k, n), setID, shareLabels("Share", 0, n), encoded)
	fmt.Println(joinLines(trustLines(k, n)))
	fmt.Println("Copy each share exactly as shown; the dashes are optional when typing it back.")

	if *withPassphrase {
		var pSetID []byte
		var pEncoded []string
		var perr error
		if explicitShape {
			pSetID, pEncoded, perr = flow.SplitPassphraseKN(pass, k, n)
		} else {
			pSetID, pEncoded, perr = flow.SplitPassphrase(pass)
		}
		if perr != nil {
			fatalf("%v", perr)
		}

		fmt.Println()
		printSet(fmt.Sprintf("Kinga: Passphrase Split (%d-of-%d)", k, n), pSetID, shareLabels("Passphrase share", n-1, n), pEncoded)
		fmt.Printf("Choose these guardians from people who are NOT among the wallet guardians (%s).\n", guardianRange(0, n-1))
		fmt.Println("The passphrase exists so that guardians colluding on the seed still cannot open")
		fmt.Println("your wallet, and that only holds if they cannot also reach enough passphrase shares.")
		fmt.Printf("Recovering the wallet needs %d shares of EACH set: 'kinga recover --passphrase'.\n", k)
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
