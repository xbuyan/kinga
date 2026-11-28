package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/xbuyan/kinga/internal/bip39"
)

func runGenerate() {
	fs := flag.NewFlagSet("generate", flag.ExitOnError)
	words := fs.Int("words", 12, "mnemonic length: 12, 15, 18, 21 or 24")
	entropyFile := fs.String("entropy-file", "./kinga-entropy.bin", "where to write the new wallet's entropy for 'kinga split' (an existing file is never overwritten)")
	fs.Parse(os.Args[2:])

	entropy, err := bip39.GenerateWords(*words)
	if err != nil {
		fatalf("failed to generate entropy: %v", err)
	}
	mnemonic, err := bip39.ToMnemonic(entropy)
	if err != nil {
		fatalf("failed to encode mnemonic: %v", err)
	}

	// O_EXCL: refuse to overwrite an existing file.
	f, err := os.OpenFile(*entropyFile, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fatalf("cannot create %s: %v\n(Kinga never overwrites an existing file; choose another path with --entropy-file)", *entropyFile, err)
	}
	if _, err := f.Write(entropy); err != nil {
		f.Close()
		os.Remove(*entropyFile)
		fatalf("failed to write %s: %v", *entropyFile, err)
	}
	if err := f.Close(); err != nil {
		fatalf("failed to finish writing %s: %v", *entropyFile, err)
	}

	fmt.Println("=== Kinga: New Wallet ===")
	fmt.Println()
	fmt.Printf("Your %d-word mnemonic. Write it on paper; anyone who sees it can take your funds:\n", *words)
	fmt.Println()
	fmt.Printf("  %s\n", mnemonic)
	fmt.Println()
	fmt.Printf("Entropy written to %s (permissions 0600).\n", *entropyFile)
	fmt.Println("That file holds your seed unencrypted: run 'kinga split' now, then delete it.")
}
