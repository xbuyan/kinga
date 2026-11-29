package keysend

import (
	"context"
	"github.com/xbuyan/kinga/internal/testlock"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestClient_GetInfo_LiveRegtest is an integration test against a real,
// running LND regtest node — not a unit test in the style of File 1-3.
// It requires LND to be running locally with the standard file layout.
// Skips automatically if the expected files aren't present, so this
// doesn't break `go test ./...` on machines without LND running.
func TestClient_GetInfo_LiveRegtest(t *testing.T) {
	testlock.Lock(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("failed to get home dir: %v", err)
	}

	cfg := Config{
		Host:         "localhost:10009",
		TLSCertPath:  filepath.Join(home, ".lnd", "tls.cert"),
		MacaroonPath: filepath.Join(home, ".lnd", "data", "chain", "bitcoin", "regtest", "admin.macaroon"),
	}

	if _, err := os.Stat(cfg.TLSCertPath); os.IsNotExist(err) {
		t.Skip("LND TLS cert not found — skipping live integration test")
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient() returned unexpected error: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	info, err := client.GetInfo(ctx)
	if err != nil {
		t.Fatalf("GetInfo() returned unexpected error: %v", err)
	}

	if info.IdentityPubkey == "" {
		t.Fatal("GetInfo() returned empty IdentityPubkey")
	}
	if info.Chains[0].Network != "regtest" {
		t.Fatalf("GetInfo() network = %q, want regtest", info.Chains[0].Network)
	}

	t.Logf("connected to LND node: pubkey=%s block_height=%d synced=%v",
		info.IdentityPubkey, info.BlockHeight, info.SyncedToChain)
}
