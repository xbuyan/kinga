package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/xbuyan/kinga/internal/keysend"
)

// runReceive is the guardian's side: wait for one encrypted share to
// arrive over keysend, decrypt it with the guardian key, print it.
func runReceive() {
	fs := flag.NewFlagSet("receive", flag.ExitOnError)
	keyFile := fs.String("key-file", "./kinga-guardian.key", "your guardian private key file from 'kinga guardian-key'")
	timeout := fs.Duration("timeout", 5*time.Minute, "how long to wait for a share to arrive")
	lndHost := fs.String("lnd-host", "localhost:10009", "your LND gRPC host:port")
	lndDir := fs.String("lnd-dir", defaultLndDir(), "your LND data directory")
	network := fs.String("network", "regtest", "the bitcoin network LND runs on")
	fs.Parse(os.Args[2:])

	keyHex, err := os.ReadFile(expandHome(*keyFile))
	if err != nil {
		fatalf("cannot read %s: %v\n(create one with 'kinga guardian-key')", *keyFile, err)
	}
	privBytes, err := hex.DecodeString(strings.TrimSpace(string(keyHex)))
	if err != nil || len(privBytes) != 32 {
		fatalf("%s does not contain a valid guardian key", *keyFile)
	}
	priv, _ := btcec.PrivKeyFromBytes(privBytes)

	client, err := keysend.NewClient(lndConfig(*lndHost, *lndDir, *network))
	if err != nil {
		fatalf("could not connect to LND: %v\n(is your node running and unlocked? see docs/regtest-setup.md)", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	fmt.Println("Waiting for a share... ask the owner to run 'kinga distribute' now.")
	enc, err := client.ReceiveEncryptedShare(ctx)
	if err != nil {
		fatalf("no share received: %v", err)
	}

	plaintext, err := keysend.DecryptShare(priv, enc)
	if err != nil {
		fatalf("a payment arrived but could not be decrypted with your key (was it meant for another guardian?): %v", err)
	}
	canonical, share, isPass, err := canonicalShare(string(plaintext))
	if err != nil {
		fatalf("the decrypted data is not a valid Kinga share: %v", err)
	}

	kind := "wallet"
	if isPass {
		kind = "passphrase"
	}
	fmt.Printf("\nReceived %s share %d. Write it on paper and store it safely:\n\n  %s\n", kind, share.X, canonical)
}
