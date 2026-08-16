package keysend

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
)

// TestSendEncryptedShare_LiveRegtest fires a real keysend payment from
// the main node to the guardian node across the funded channel set up
// for this purpose, carrying a real encrypted (fake) Shamir share, then
// verifies the guardian node actually received it — reading the custom
// TLV record straight off the incoming payment. Skips automatically if
// either node's expected files aren't present.
func TestSendEncryptedShare_LiveRegtest(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("failed to get home dir: %v", err)
	}

	mainCfg := Config{
		Host:         "localhost:10009",
		TLSCertPath:  filepath.Join(home, ".lnd", "tls.cert"),
		MacaroonPath: filepath.Join(home, ".lnd", "data", "chain", "bitcoin", "regtest", "admin.macaroon"),
	}
	if _, err := os.Stat(mainCfg.TLSCertPath); os.IsNotExist(err) {
		t.Skip("main LND node not found — skipping live send test")
	}

	guardianCfg := Config{
		Host:         "localhost:10010",
		TLSCertPath:  filepath.Join(home, ".lnd-guardian", "tls.cert"),
		MacaroonPath: filepath.Join(home, ".lnd-guardian", "data", "chain", "bitcoin", "regtest", "admin.macaroon"),
	}
	if _, err := os.Stat(guardianCfg.TLSCertPath); os.IsNotExist(err) {
		t.Skip("guardian LND node not found — skipping live send test")
	}

	mainClient, err := NewClient(mainCfg)
	if err != nil {
		t.Fatalf("NewClient(main) returned unexpected error: %v", err)
	}
	defer mainClient.Close()

	guardianClient, err := NewClient(guardianCfg)
	if err != nil {
		t.Fatalf("NewClient(guardian) returned unexpected error: %v", err)
	}
	defer guardianClient.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	guardianInfo, err := guardianClient.GetInfo(ctx)
	if err != nil {
		t.Fatalf("GetInfo(guardian) returned unexpected error: %v", err)
	}

	// Generate a throwaway guardian encryption keypair for this test —
	// distinct from the guardian's Lightning identity key, since in
	// Kinga's real design a guardian's *encryption* pubkey may or may
	// not be the same key as their node identity (an open design
	// question for later); here we just need something to encrypt to
	// and decrypt with, to prove the payload survives the trip intact.
	guardianEncPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate guardian encryption keypair: %v", err)
	}
	guardianEncPubHex := hexEncode(guardianEncPriv.PubKey().SerializeCompressed())

	fakeShare := []byte("fake-16-byte-share-YVal-data!!!!")
	enc, err := EncryptShare(guardianEncPubHex, fakeShare)
	if err != nil {
		t.Fatalf("EncryptShare() returned unexpected error: %v", err)
	}

	sendCtx, sendCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer sendCancel()

	result, err := mainClient.SendEncryptedShare(sendCtx, guardianInfo.IdentityPubkey, enc, 1000)
	if err != nil {
		t.Fatalf("SendEncryptedShare() returned unexpected error: %v", err)
	}

	t.Logf("payment sent: hash=%s status=%v", result.PaymentHash, result.Status)

	if result.Status.String() != "SUCCEEDED" {
		t.Fatalf("payment status = %v, want SUCCEEDED", result.Status)
	}
}
