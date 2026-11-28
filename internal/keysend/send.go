package keysend

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"fmt"

	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnrpc/routerrpc"
)

const (
	// keySendPreimageType is the community-standardized TLV record type
	// for keysend's random preimage, recognized by LND and other
	// implementations as "accept this payment without an invoice."
	keySendPreimageType = 5482373484

	// kingaShareRecordType is a Kinga-specific custom TLV record type
	// carrying the encrypted share payload. Chosen above LND's reserved
	// range and below the "experimental" range ceiling, avoiding
	// collision with any standardized record type.
	kingaShareRecordType = 100001

	// defaultKeysendFeeLimitSat bounds routing fees for this payment —
	// keysend payments should never be allowed unlimited fee spend.
	defaultKeysendFeeLimitSat = 1000
)

// SendResult carries what the caller needs to confirm and later audit
// a distribution: the payment hash (derived from the keysend preimage)
// and LND's final payment status.
type SendResult struct {
	PaymentHash string
	Status      lnrpc.Payment_PaymentStatus
}

// SendEncryptedShare sends a Shamir share, already encrypted to a
// guardian's pubkey via EncryptShare, as a keysend payment carrying
// the encrypted payload in a custom TLV record. amtSat is the payment
// amount in satoshis — this is real routing-fee-bearing value, not
// just a payload carrier, since keysend requires a genuine payment to
// route.
func (c *Client) SendEncryptedShare(ctx context.Context, destPubKeyHex string, enc *EncryptedShare, amtSat int64) (*SendResult, error) {
	destPubKey, err := hexDecodeStr(destPubKeyHex)
	if err != nil {
		return nil, fmt.Errorf("keysend: invalid destination pubkey: %w", err)
	}

	preimage := make([]byte, 32)
	if _, err := rand.Read(preimage); err != nil {
		return nil, fmt.Errorf("keysend: failed to generate preimage: %w", err)
	}
	paymentHash := sha256.Sum256(preimage)

	payload, err := SerializeEncryptedShare(enc)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to serialize encrypted share: %w", err)
	}

	req := &routerrpc.SendPaymentRequest{
		Dest:           destPubKey,
		Amt:            amtSat,
		PaymentHash:    paymentHash[:],
		FinalCltvDelta: 144,
		FeeLimitSat:    defaultKeysendFeeLimitSat,
		DestCustomRecords: map[uint64][]byte{
			keySendPreimageType:  preimage,
			kingaShareRecordType: payload,
		},
		TimeoutSeconds: 60,
	}

	stream, err := c.router.SendPaymentV2(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to start payment stream: %w", err)
	}

	for {
		update, err := stream.Recv()
		if err != nil {
			return nil, fmt.Errorf("keysend: payment stream error: %w", err)
		}

		switch update.Status {
		case lnrpc.Payment_SUCCEEDED:
			return &SendResult{
				PaymentHash: update.PaymentHash,
				Status:      update.Status,
			}, nil
		case lnrpc.Payment_FAILED:
			return nil, fmt.Errorf("keysend: payment failed: %s", update.FailureReason)
		}
	}
}

// SerializeEncryptedShare packs an EncryptedShare into a single byte
// slice for transmission as one TLV record value: fixed-length
// ephemeral pubkey, fixed-length nonce, then ciphertext (which carries
// its own implicit length as the remainder).
func SerializeEncryptedShare(enc *EncryptedShare) ([]byte, error) {
	if len(enc.EphemeralPubKey) != 33 {
		return nil, fmt.Errorf("unexpected ephemeral pubkey length: %d", len(enc.EphemeralPubKey))
	}
	if len(enc.Nonce) != 12 {
		return nil, fmt.Errorf("unexpected nonce length: %d", len(enc.Nonce))
	}
	out := make([]byte, 0, 33+12+len(enc.Ciphertext))
	out = append(out, enc.EphemeralPubKey...)
	out = append(out, enc.Nonce...)
	out = append(out, enc.Ciphertext...)
	return out, nil
}

// deserializeEncryptedShare reverses SerializeEncryptedShare — used on
// the receiving guardian's side to reconstruct an EncryptedShare from
// the raw TLV record bytes.
func deserializeEncryptedShare(data []byte) (*EncryptedShare, error) {
	if len(data) < 33+12 {
		return nil, fmt.Errorf("payload too short: %d bytes", len(data))
	}
	return &EncryptedShare{
		EphemeralPubKey: data[:33],
		Nonce:           data[33:45],
		Ciphertext:      data[45:],
	}, nil
}
