package main

import (
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

// runOwnerKey creates the owner's delivery-signing key: a separate file
// from the wallet seed, so it can be backed up on its own.
func runOwnerKey() {
	fs := flag.NewFlagSet("owner-key", flag.ExitOnError)
	out := fs.String("out", "./kinga-owner.key", "where to write the owner signing key (must not exist yet)")
	fs.Parse(os.Args[2:])

	priv, err := btcec.NewPrivateKey()
	if err != nil {
		fatalf("could not generate a key: %v", err)
	}
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fatalf("cannot create %s: %v (it must not already exist)", *out, err)
	}
	if _, err := f.WriteString(hex.EncodeToString(priv.Serialize()) + "\n"); err != nil {
		f.Close()
		fatalf("could not write %s: %v", *out, err)
	}
	if err := f.Close(); err != nil {
		fatalf("could not finish writing %s: %v", *out, err)
	}
	fmt.Printf("Owner signing key written to %s (permissions 0600).\n", *out)
	fmt.Println("Back it up on its own. It is not derived from your wallet seed.")
	fmt.Printf("\nOwner public key (give this to every guardian for --owner-pubkey):\n  %x\n", schnorr.SerializePubKey(priv.PubKey()))
}

// loadOwnerKey reads the key file written by 'kinga owner-key'.
func loadOwnerKey(path string) (*btcec.PrivateKey, error) {
	raw, err := os.ReadFile(expandHome(path))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w (create one with 'kinga owner-key')", path, err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("%s does not contain a valid owner signing key", path)
	}
	priv, _ := btcec.PrivKeyFromBytes(b)
	return priv, nil
}
