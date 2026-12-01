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

	"github.com/btcsuite/btcd/btcec/v2"

	"github.com/xbuyan/kinga/internal/keysend"
	kingalog "github.com/xbuyan/kinga/internal/log"
	"github.com/xbuyan/kinga/internal/release"
)

// loadGuardianKey reads the key file written by 'kinga guardian-key'.
func loadGuardianKey(path string) (*btcec.PrivateKey, error) {
	raw, err := os.ReadFile(expandHome(path))
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %w (create one with 'kinga guardian-key')", path, err)
	}
	b, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("%s does not contain a valid guardian key", path)
	}
	priv, _ := btcec.PrivKeyFromBytes(b)
	return priv, nil
}

// logRelease records a release event. It is the only place that calls
// the log's event API, so a signature change is a one-line fix here.
func logRelease(lg *kingalog.Log, guardianID string, payload []byte, note string) (*kingalog.Record, error) {
	return lg.AppendEvent(guardianID, "release", note, payload)
}

// runRelease is the guardian's side of the manual return path: after
// verifying the owner out of band, send the share you hold back to a
// fresh key the owner made for this, signed with your guardian key.
func runRelease() {
	fs := flag.NewFlagSet("release", flag.ExitOnError)
	guardianID := fs.String("guardian-id", "", "a label for yourself, recorded in the release log (required)")
	keyFile := fs.String("key-file", "./kinga-guardian.key", "your guardian private key file from 'kinga guardian-key'; it signs the release")
	ownerKey := fs.String("owner-key", "", "a FRESH public key the owner made with 'kinga guardian-key' for this return, 66 hex characters (required)")
	node := fs.String("node", "", "the owner's Lightning node public key (required)")
	verifiedBy := fs.String("verified-by", "", "how you confirmed this is really the owner; recorded in the log (required)")
	amount := fs.Int64("amount-sat", 1000, "satoshis sent with the keysend payment")
	logPath := fs.String("log", "./kinga-release.jsonl", "hash-chained release log (created if missing)")
	lndHost := fs.String("lnd-host", "localhost:10009", "your LND gRPC host:port")
	lndDir := fs.String("lnd-dir", defaultLndDir(), "your LND data directory")
	network := fs.String("network", "regtest", "the bitcoin network LND runs on")
	yes := fs.Bool("yes", false, "skip the confirmation question")
	fs.Parse(os.Args[2:])

	if *guardianID == "" || *ownerKey == "" || *node == "" {
		fatalf("--guardian-id, --owner-key, --node and --verified-by are all required (see 'kinga release -h')")
	}
	if *amount <= 0 {
		fatalf("--amount-sat must be positive")
	}
	guardianPriv, err := loadGuardianKey(*keyFile)
	if err != nil {
		fatalf("%v", err)
	}
	recipient, note, err := release.Check(guardianPriv, *ownerKey, *verifiedBy)
	if err != nil {
		fatalf("%v", err)
	}

	fmt.Printf("Your signing key (the owner must pin this to accept the share):\n  %x\n", release.SigningKey(guardianPriv))
	fmt.Println("Tell the owner this over the same channel you used to verify them. They run:")
	fmt.Printf("  kinga receive --owner-pubkey %x --key-file <their fresh key file>\n\n", release.SigningKey(guardianPriv))

	in := bufio.NewReader(os.Stdin)
	fmt.Print("Paste the share you hold: ")
	line, err := in.ReadString('\n')
	if err != nil && strings.TrimSpace(line) == "" {
		fatalf("no share received")
	}
	canonical, share, isPass, err := canonicalShare(line)
	if err != nil {
		fatalf("that is not a valid share: %v", err)
	}
	kind := "wallet"
	if isPass {
		kind = "passphrase"
	}

	if !*yes {
		fmt.Printf("\nAbout to send %s share %d to owner key %x...\n", kind, share.X, recipient[:8])
		fmt.Printf("Verified by: %s\n", strings.TrimSpace(*verifiedBy))
		fmt.Print("This cannot be undone. Type 'yes' to send: ")
		ans, _ := in.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(ans)) != "yes" {
			fatalf("cancelled, nothing was sent")
		}
	}

	sealed, err := release.Seal(guardianPriv, recipient, canonical, time.Now())
	if err != nil {
		fatalf("could not sign the release: %v", err)
	}
	enc, err := keysend.EncryptShare(hex.EncodeToString(recipient), sealed)
	if err != nil {
		fatalf("could not encrypt the share to the owner's key: %v", err)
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
	rec, err := logRelease(lg, *guardianID, payload, note)
	if err != nil {
		fatalf("the share was sent but could not be logged: %v", err)
	}

	fmt.Printf("\nReleased %s share %d to the owner.\n", kind, share.X)
	fmt.Printf("  payment hash: %v\n", result.PaymentHash)
	fmt.Printf("  status:       %v\n", result.Status)
	fmt.Printf("  logged in %s (record hash %s)\n", *logPath, rec.Hash)
}
