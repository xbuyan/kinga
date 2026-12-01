package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// runGuardianKey creates the encryption keypair a guardian needs to
// receive shares. The private key goes to a file (never the screen or
// shell history); only the public key is printed.
func runGuardianKey() {
	fs := flag.NewFlagSet("guardian-key", flag.ExitOnError)
	out := fs.String("out", "./kinga-guardian.key", "where to write the private key (an existing file is never overwritten)")
	fs.Parse(os.Args[2:])

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		fatalf("failed to generate key: %v", err)
	}

	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fatalf("cannot create %s: %v\n(Kinga never overwrites an existing file; choose another path with --out)", *out, err)
	}
	if _, err := f.WriteString(hex.EncodeToString(priv.Serialize()) + "\n"); err != nil {
		f.Close()
		os.Remove(*out)
		fatalf("failed to write %s: %v", *out, err)
	}
	if err := f.Close(); err != nil {
		fatalf("failed to finish writing %s: %v", *out, err)
	}

	fmt.Println("=== Kinga: Guardian Key ===")
	fmt.Println()
	fmt.Printf("Private key written to %s (permissions 0600). Keep it safe and never share it.\n", *out)
	fmt.Println("It is unencrypted on disk; anyone who copies it can read shares sent to you.")
	fmt.Println()
	fmt.Println("Give the owner this PUBLIC key (it is safe to share):")
	fmt.Printf("  %s\n", hex.EncodeToString(priv.PubKey().SerializeCompressed()))
	fmt.Println()
	fmt.Println("Your signing key (x-only). If you ever release a share back to the owner,")
	fmt.Println("the owner pins this with 'kinga receive --owner-pubkey' to accept it:")
	fmt.Printf("  %x\n", schnorr.SerializePubKey(priv.PubKey()))
}
