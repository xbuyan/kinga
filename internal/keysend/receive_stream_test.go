package keysend

import (
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/lightningnetwork/lnd/lnrpc"
)

// scriptedStream replays a fixed list of invoices, then reports io.EOF.
type scriptedStream struct {
	invoices []*lnrpc.Invoice
	next     int
}

func (s *scriptedStream) Recv() (*lnrpc.Invoice, error) {
	if s.next >= len(s.invoices) {
		return nil, io.EOF
	}
	inv := s.invoices[s.next]
	s.next++
	return inv, nil
}

func settledWith(payload []byte) *lnrpc.Invoice {
	return &lnrpc.Invoice{
		State: lnrpc.Invoice_SETTLED,
		Htlcs: []*lnrpc.InvoiceHTLC{{CustomRecords: map[uint64][]byte{kingaShareRecordType: payload}}},
	}
}

func recvStreamKey(t *testing.T) *btcec.PrivateKey {
	t.Helper()
	priv, err := btcec.NewPrivateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return priv
}

func encryptedTo(t *testing.T, pub *btcec.PublicKey, plaintext string) []byte {
	t.Helper()
	enc, err := EncryptShare(hex.EncodeToString(pub.SerializeCompressed()), []byte(plaintext))
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	payload, err := SerializeEncryptedShare(enc)
	if err != nil {
		t.Fatalf("serialize: %v", err)
	}
	return payload
}

// acceptFor mimics the guardian-side check: decrypt with priv and
// require the plaintext to equal want.
func acceptFor(priv *btcec.PrivateKey, want string, got *string) func(*EncryptedShare) error {
	return func(enc *EncryptedShare) error {
		pt, err := DecryptShare(priv, enc)
		if err != nil {
			return err
		}
		if string(pt) != want {
			return errors.New("unexpected plaintext")
		}
		*got = string(pt)
		return nil
	}
}

func TestReceiveFromStream_SkipsNoiseThenAcceptsTheRealShare(t *testing.T) {
	guardian := recvStreamKey(t)
	other := recvStreamKey(t)

	unsettled := settledWith(encryptedTo(t, guardian.PubKey(), "real"))
	unsettled.State = lnrpc.Invoice_OPEN
	noRecord := &lnrpc.Invoice{
		State: lnrpc.Invoice_SETTLED,
		Htlcs: []*lnrpc.InvoiceHTLC{{CustomRecords: map[uint64][]byte{1: {0x01}}}},
	}
	stream := &scriptedStream{invoices: []*lnrpc.Invoice{
		unsettled,
		noRecord,
		settledWith([]byte{1, 2, 3}),
		settledWith(encryptedTo(t, other.PubKey(), "real")),
		settledWith(encryptedTo(t, guardian.PubKey(), "real")),
	}}

	var got string
	skips := 0
	err := receiveFromStream(stream, acceptFor(guardian, "real", &got), func(error) { skips++ })
	if err != nil {
		t.Fatalf("expected the real share to be accepted, got: %v", err)
	}
	if got != "real" {
		t.Fatalf("accepted the wrong share: %q", got)
	}
	if skips != 2 {
		t.Fatalf("expected 2 reported skips (malformed and wrong key), got %d", skips)
	}
}

func TestReceiveFromStream_RejectsWellFormedForgeryAndWaitsForRealShare(t *testing.T) {
	guardian := recvStreamKey(t)
	stream := &scriptedStream{invoices: []*lnrpc.Invoice{
		settledWith(encryptedTo(t, guardian.PubKey(), "forged")),
		settledWith(encryptedTo(t, guardian.PubKey(), "real")),
	}}

	var got string
	skips := 0
	if err := receiveFromStream(stream, acceptFor(guardian, "real", &got), func(error) { skips++ }); err != nil {
		t.Fatalf("expected the real share to be accepted, got: %v", err)
	}
	if got != "real" || skips != 1 {
		t.Fatalf("got %q with %d skips, want \"real\" with 1", got, skips)
	}
}

func TestReceiveFromStream_StreamEndsWithoutAnAcceptableShare(t *testing.T) {
	guardian := recvStreamKey(t)
	stream := &scriptedStream{invoices: []*lnrpc.Invoice{settledWith([]byte{9, 9})}}

	var got string
	skips := 0
	err := receiveFromStream(stream, acceptFor(guardian, "real", &got), func(error) { skips++ })
	if !errors.Is(err, io.EOF) {
		t.Fatalf("expected the stream error to be returned, got: %v", err)
	}
	if got != "" || skips != 1 {
		t.Fatalf("got %q with %d skips, want \"\" with 1", got, skips)
	}
}

func TestReceiveFromStream_NilSkipCallbackIsSafe(t *testing.T) {
	guardian := recvStreamKey(t)
	stream := &scriptedStream{invoices: []*lnrpc.Invoice{
		settledWith([]byte{1}),
		settledWith(encryptedTo(t, guardian.PubKey(), "real")),
	}}

	var got string
	if err := receiveFromStream(stream, acceptFor(guardian, "real", &got), nil); err != nil || got != "real" {
		t.Fatalf("err=%v got=%q", err, got)
	}
}
