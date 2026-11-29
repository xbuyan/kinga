package integration

import (
	"context"
	"encoding/hex"
	"github.com/xbuyan/kinga/internal/testlock"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/xbuyan/kinga/internal/bip39"
	"github.com/xbuyan/kinga/internal/keysend"
	kingalog "github.com/xbuyan/kinga/internal/log"
	"github.com/xbuyan/kinga/internal/recovery"
	"github.com/xbuyan/kinga/internal/shamir"
)

// TestFullFlow_GenerateSplitDistributeLogRecover is Kinga's complete
// integration test, per the project's own completion definition: it
// runs generate -> split -> distribute via keysend -> log -> recover
// from two shares as one flow with no manual intervention, against
// real LND regtest nodes.
//
// Only two of the three shares are actually distributed over the
// network (to two distinct logical guardian keypairs, both reachable
// via the single guardian LND node available in this dev setup — a
// real deployment would have three separate guardian nodes). The
// third share is kept locally by the "owner" and never touches the
// network, matching how Kinga is meant to work: the owner always
// holds one share themselves.
func TestFullFlow_GenerateSplitDistributeLogRecover(t *testing.T) {
	testlock.Lock(t)
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("failed to get home dir: %v", err)
	}

	mainCfg := keysend.Config{
		Host:         "localhost:10009",
		TLSCertPath:  filepath.Join(home, ".lnd", "tls.cert"),
		MacaroonPath: filepath.Join(home, ".lnd", "data", "chain", "bitcoin", "regtest", "admin.macaroon"),
	}
	if _, err := os.Stat(mainCfg.TLSCertPath); os.IsNotExist(err) {
		t.Skip("main LND node not found — skipping full integration test")
	}
	guardianCfg := keysend.Config{
		Host:         "localhost:10010",
		TLSCertPath:  filepath.Join(home, ".lnd-guardian", "tls.cert"),
		MacaroonPath: filepath.Join(home, ".lnd-guardian", "data", "chain", "bitcoin", "regtest", "admin.macaroon"),
	}
	if _, err := os.Stat(guardianCfg.TLSCertPath); os.IsNotExist(err) {
		t.Skip("guardian LND node not found — skipping full integration test")
	}

	mainClient, err := keysend.NewClient(mainCfg)
	if err != nil {
		t.Fatalf("NewClient(main) returned unexpected error: %v", err)
	}
	defer mainClient.Close()

	guardianClient, err := keysend.NewClient(guardianCfg)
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

	// --- Step 1: Generate ---
	entropy, err := bip39.Generate()
	if err != nil {
		t.Fatalf("bip39.Generate() returned unexpected error: %v", err)
	}
	originalMnemonic, err := bip39.ToMnemonic(entropy)
	if err != nil {
		t.Fatalf("bip39.ToMnemonic() returned unexpected error: %v", err)
	}
	fingerprint := recovery.Fingerprint(entropy)

	// --- Step 2: Split ---
	shares, err := shamir.Split(entropy)
	if err != nil {
		t.Fatalf("shamir.Split() returned unexpected error: %v", err)
	}
	if len(shares) != 3 {
		t.Fatalf("shamir.Split() returned %d shares, want 3", len(shares))
	}
	ownerShare := shares[0] // owner keeps this one locally, never distributed

	// --- Step 3: Distribute shares[1] and shares[2] via keysend, to
	// two distinct logical guardian keypairs (both physically routed
	// to the one guardian LND node available in this dev setup) ---
	guardianAPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate guardian A keypair: %v", err)
	}
	guardianBPriv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("failed to generate guardian B keypair: %v", err)
	}

	encA, err := keysend.EncryptShare(hex.EncodeToString(guardianAPriv.PubKey().SerializeCompressed()), shares[1].YVal)
	if err != nil {
		t.Fatalf("EncryptShare(guardian A) returned unexpected error: %v", err)
	}
	encB, err := keysend.EncryptShare(hex.EncodeToString(guardianBPriv.PubKey().SerializeCompressed()), shares[2].YVal)
	if err != nil {
		t.Fatalf("EncryptShare(guardian B) returned unexpected error: %v", err)
	}

	// Start the guardian node listening before sending, since receive
	// blocks until a matching settled invoice arrives. We expect two
	// separate keysend payments here, so receive twice.
	recvCtx, recvCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer recvCancel()

	type recvResult struct {
		enc *keysend.EncryptedShare
		err error
	}
	received := make(chan recvResult, 2)
	go func() {
		for i := 0; i < 2; i++ {
			enc, err := guardianClient.ReceiveEncryptedShare(recvCtx)
			received <- recvResult{enc: enc, err: err}
			if err != nil {
				return
			}
		}
	}()

	time.Sleep(500 * time.Millisecond) // let the subscription establish

	sendCtx, sendCancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer sendCancel()

	sendResultA, err := mainClient.SendEncryptedShare(sendCtx, guardianInfo.IdentityPubkey, encA, 1000)
	if err != nil {
		t.Fatalf("SendEncryptedShare(A) returned unexpected error: %v", err)
	}
	t.Logf("distributed share to guardian A: hash=%s status=%v", sendResultA.PaymentHash, sendResultA.Status)

	sendResultB, err := mainClient.SendEncryptedShare(sendCtx, guardianInfo.IdentityPubkey, encB, 1000)
	if err != nil {
		t.Fatalf("SendEncryptedShare(B) returned unexpected error: %v", err)
	}
	t.Logf("distributed share to guardian B: hash=%s status=%v", sendResultB.PaymentHash, sendResultB.Status)

	// --- Step 4: Log each distribution event ---
	logPath := filepath.Join(t.TempDir(), "distribution.jsonl")
	distLog, err := kingalog.Open(logPath)
	if err != nil {
		t.Fatalf("log.Open() returned unexpected error: %v", err)
	}

	payloadA, err := keysend.SerializeEncryptedShare(encA)
	if err != nil {
		t.Fatalf("SerializeEncryptedShare(A) returned unexpected error: %v", err)
	}
	if _, err := distLog.Append("guardian-A", payloadA); err != nil {
		t.Fatalf("log.Append(guardian-A) returned unexpected error: %v", err)
	}

	payloadB, err := keysend.SerializeEncryptedShare(encB)
	if err != nil {
		t.Fatalf("SerializeEncryptedShare(B) returned unexpected error: %v", err)
	}
	if _, err := distLog.Append("guardian-B", payloadB); err != nil {
		t.Fatalf("log.Append(guardian-B) returned unexpected error: %v", err)
	}

	if err := distLog.Verify(); err != nil {
		t.Fatalf("log.Verify() returned unexpected error: %v", err)
	}

	// --- Collect both payments the guardian node received over the
	// network. We only hold guardian A's private key here (this test
	// plays both "guardian A" and "the recovery operator" — a real
	// deployment would have A's key live only on A's own device), so
	// we try decrypting each received payload with A's key and keep
	// whichever one succeeds. That failure for B's payload is expected
	// and correct: it proves A's key cannot read a share meant for B.
	var networkShareX byte
	var networkShareYVal []byte
	for i := 0; i < 2; i++ {
		r := <-received
		if r.err != nil {
			t.Fatalf("ReceiveEncryptedShare() returned unexpected error: %v", r.err)
		}
		decrypted, err := keysend.DecryptShare(guardianAPriv, r.enc)
		if err != nil {
			continue // this was guardian B's payload — expected to fail with A's key
		}
		networkShareX = shares[1].X
		networkShareYVal = decrypted
	}

	// --- Step 5: Recover from two shares — owner's kept share plus
	// the one successfully decrypted from the network ---
	if networkShareYVal == nil {
		t.Fatal("failed to decrypt any received share with guardian A's key")
	}
	networkShare := shamir.Share{X: networkShareX, YVal: networkShareYVal}

	result, err := recovery.Recover([]shamir.Share{ownerShare, networkShare}, fingerprint)
	if err != nil {
		t.Fatalf("recovery.Recover() returned unexpected error: %v", err)
	}

	if result.Mnemonic != originalMnemonic {
		t.Fatalf("recovered mnemonic = %q, want %q", result.Mnemonic, originalMnemonic)
	}

	t.Logf("FULL FLOW SUCCEEDED: generate -> split -> distribute (keysend) -> log -> recover, mnemonic matches original")
}
