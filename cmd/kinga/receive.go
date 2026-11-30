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
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
	"github.com/xbuyan/kinga/internal/shareformat"
)

// receivedShare is a share that passed every check in 'kinga receive'.
type receivedShare struct {
	Canonical    string
	Share        shamir.Share
	IsPassphrase bool
	OwnerPub     []byte
	SetID        []byte
}

// parseReceivedShare validates a share string of either kind and keeps
// its set ID, which canonicalShare discards.
func parseReceivedShare(text string) (receivedShare, error) {
	lower := strings.ToLower(strings.TrimSpace(text))
	if strings.HasPrefix(lower, shareformat.PassphrasePrefix) {
		sh, id, err := shareformat.DecodePassphrase(text)
		if err != nil {
			return receivedShare{}, err
		}
		canonical, err := shareformat.EncodePassphrase(sh, id)
		if err != nil {
			return receivedShare{}, err
		}
		return receivedShare{Canonical: canonical, Share: sh, IsPassphrase: true, SetID: id}, nil
	}
	sh, id, err := shareformat.Decode(text)
	if err != nil {
		return receivedShare{}, err
	}
	canonical, err := shareformat.Encode(sh, id)
	if err != nil {
		return receivedShare{}, err
	}
	return receivedShare{Canonical: canonical, Share: sh, SetID: id}, nil
}

func parseExpectedSetID(s string) ([]byte, error) {
	cleaned := strings.ToLower(strings.Join(strings.Fields(s), ""))
	b, err := hex.DecodeString(cleaned)
	if err != nil {
		return nil, fmt.Errorf("--expect-set-id must be hexadecimal: %w", err)
	}
	if len(b) != recovery.SetIDLen {
		return nil, fmt.Errorf("--expect-set-id must be %d bytes (%d hex characters), got %d bytes", recovery.SetIDLen, 2*recovery.SetIDLen, len(b))
	}
	return b, nil
}

// runReceive is the guardian's side: wait for one encrypted share to
// arrive over keysend, decrypt it with the guardian key, print it.
// Payments that are not an acceptable share are reported and skipped.
func runReceive() {
	fs := flag.NewFlagSet("receive", flag.ExitOnError)
	keyFile := fs.String("key-file", "./kinga-guardian.key", "your guardian private key file from 'kinga guardian-key'")
	timeout := fs.Duration("timeout", 5*time.Minute, "how long to wait for a share to arrive")
	lndHost := fs.String("lnd-host", "localhost:10009", "your LND gRPC host:port")
	lndDir := fs.String("lnd-dir", defaultLndDir(), "your LND data directory")
	network := fs.String("network", "regtest", "the bitcoin network LND runs on")
	expectSetID := fs.String("expect-set-id", "", "only accept a share carrying this set ID: the hex 'Set ID' that 'kinga split' printed, which the owner tells you over a separate channel")
	ownerPubKey := fs.String("owner-pubkey", "", "the owner public key (64 hex characters) printed by kinga owner-key; when given, only deliveries signed by that key are accepted")
	fs.Parse(os.Args[2:])

	var wantSetID []byte
	if strings.TrimSpace(*expectSetID) != "" {
		var perr error
		wantSetID, perr = parseExpectedSetID(*expectSetID)
		if perr != nil {
			fatalf("%v", perr)
		}
	}

	var ownerPub []byte
	if strings.TrimSpace(*ownerPubKey) != "" {
		var oerr error
		ownerPub, oerr = parseOwnerPubKey(*ownerPubKey)
		if oerr != nil {
			fatalf("%v", oerr)
		}
	} else {
		fmt.Fprintln(os.Stderr, "WARNING: no --owner-pubkey given, so shares cannot be checked against a known owner. Anyone who learns your guardian key could send you a forged share. Ask the owner for the public key printed by 'kinga owner-key'. This option becomes mandatory in a later release.")
	}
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
	if wantSetID != nil {
		fmt.Printf("Only a share with set ID %x will be accepted.\n", wantSetID)
	} else {
		fmt.Fprintln(os.Stderr, "note: no --expect-set-id given, so the first valid-looking share to arrive will be shown.")
	}

	var got receivedShare
	skipped := 0
	err = client.ReceiveShare(ctx, newVerifiedAcceptor(priv, wantSetID, ownerPub, &got), func(reason error) {
		skipped++
		fmt.Fprintf(os.Stderr, "Ignored an incoming payment: %v. Still waiting...\n", reason)
	})
	if err != nil {
		if skipped > 0 {
			fatalf("no acceptable share received (ignored %d payment(s)): %v", skipped, err)
		}
		fatalf("no share received: %v", err)
	}

	kind := "wallet"
	if got.IsPassphrase {
		kind = "passphrase"
	}
	fmt.Printf("\nReceived %s share %d. Write it on paper and store it safely:\n\n  %s\n", kind, got.Share.X, got.Canonical)
	if got.OwnerPub != nil {
		fmt.Printf("  signature verified, owner key %x (pinned: %v)\n", got.OwnerPub, ownerPub != nil)
	}
	if skipped > 0 {
		fmt.Fprintf(os.Stderr, "\n(%d other payment(s) were ignored while waiting.)\n", skipped)
	}
}
