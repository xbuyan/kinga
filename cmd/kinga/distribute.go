package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/xbuyan/kinga/internal/delivery"
	"github.com/xbuyan/kinga/internal/keysend"
	kingalog "github.com/xbuyan/kinga/internal/log"
)

func runDistribute() {
	fs := flag.NewFlagSet("distribute", flag.ExitOnError)
	guardianID := fs.String("guardian-id", "", "a label for this guardian, recorded in the distribution log (required)")
	guardianKey := fs.String("guardian-key", "", "the guardian's Kinga public key from 'kinga guardian-key', 66 hex characters (required)")
	node := fs.String("node", "", "the guardian's Lightning node public key (required)")
	amount := fs.Int64("amount-sat", 1000, "satoshis sent with the keysend payment")
	logPath := fs.String("log", "./kinga-distribution.jsonl", "hash-chained distribution log (created if missing)")
	lndHost := fs.String("lnd-host", "localhost:10009", "your LND gRPC host:port")
	lndDir := fs.String("lnd-dir", defaultLndDir(), "your LND data directory")
	network := fs.String("network", "regtest", "the bitcoin network LND runs on")
	ownerKeyFile := fs.String("owner-key-file", "", "your owner signing key from 'kinga owner-key'; signs the delivery so the guardian can verify it came from you")
	fs.Parse(os.Args[2:])

	if *guardianID == "" || *guardianKey == "" || *node == "" {
		fatalf("--guardian-id, --guardian-key and --node are all required (see 'kinga distribute -h')")
	}
	if *amount <= 0 {
		fatalf("--amount-sat must be positive")
	}

	fmt.Print("Paste the share to send: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		fatalf("no share received")
	}
	canonical, share, isPass, err := canonicalShare(line)
	if err != nil {
		fatalf("that is not a valid share: %v", err)
	}
	if share.X == 1 {
		fatalf("share number 1 is yours to keep; refusing to send it. Send share 2 or 3.")
	}
	kind := "wallet"
	if isPass {
		kind = "passphrase"
	}

	toSend := []byte(canonical)
	if *ownerKeyFile != "" {
		ownerPriv, oerr := loadOwnerKey(*ownerKeyFile)
		if oerr != nil {
			fatalf("%v", oerr)
		}
		guardianPub, gerr := hex.DecodeString(strings.TrimSpace(*guardianKey))
		if gerr != nil || len(guardianPub) != 33 {
			fatalf("--guardian-key must be 66 hex characters")
		}
		sealed, serr := delivery.Seal(ownerPriv, guardianPub, canonical, uint64(time.Now().Unix()))
		if serr != nil {
			fatalf("could not sign the delivery: %v", serr)
		}
		toSend = sealed
	} else {
		fmt.Fprintln(os.Stderr, "warning: no --owner-key-file given, so this share is sent UNSIGNED and the guardian cannot verify who sent it. Create a key with 'kinga owner-key'.")
	}
	enc, err := keysend.EncryptShare(*guardianKey, toSend)
	if err != nil {
		fatalf("could not encrypt the share to the guardian key: %v", err)
	}

	client, err := keysend.NewClient(lndConfig(*lndHost, *lndDir, *network))
	if err != nil {
		fatalf("could not connect to LND: %v\n(is your node running and unlocked? see docs/regtest-setup.md)", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	result, err := client.SendEncryptedShare(ctx, *node, enc, *amount)
	if err != nil {
		fatalf("keysend failed: %v", err)
	}

	payload, err := keysend.SerializeEncryptedShare(enc)
	if err != nil {
		fatalf("the share was sent but could not be serialized for the log: %v", err)
	}
	lg, err := kingalog.Open(*logPath)
	if err != nil {
		fatalf("the share was sent but the log could not be opened: %v", err)
	}
	rec, err := lg.Append(*guardianID, payload)
	if err != nil {
		fatalf("the share was sent but could not be logged: %v", err)
	}

	fmt.Printf("\nSent %s share %d to guardian %q.\n", kind, share.X, *guardianID)
	fmt.Printf("  payment hash: %v\n", result.PaymentHash)
	fmt.Printf("  status:       %v\n", result.Status)
	fmt.Printf("  logged in %s (record hash %s)\n", *logPath, rec.Hash)
}
