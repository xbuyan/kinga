package keysend

import (
	"context"
	"fmt"

	"github.com/lightningnetwork/lnd/lnrpc"
)

// ReceiveEncryptedShare blocks until an incoming keysend payment
// carrying a Kinga encrypted-share record is settled on this node,
// then returns the reconstructed EncryptedShare. This runs on the
// guardian's node — the receiving side of a distribution — and reads
// straight off LND's invoice stream, since settled keysend payments
// surface there with their custom TLV records attached per-HTLC.
func (c *Client) ReceiveEncryptedShare(ctx context.Context) (*EncryptedShare, error) {
	stream, err := c.rpc.SubscribeInvoices(ctx, &lnrpc.InvoiceSubscription{})
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to subscribe to invoices: %w", err)
	}

	for {
		inv, err := stream.Recv()
		if err != nil {
			return nil, fmt.Errorf("keysend: invoice stream error: %w", err)
		}

		if inv.State != lnrpc.Invoice_SETTLED {
			continue // still pending, or an unrelated invoice — keep waiting
		}

		for _, htlc := range inv.Htlcs {
			payload, ok := htlc.CustomRecords[kingaShareRecordType]
			if !ok {
				continue // settled invoice, but not one carrying a Kinga share
			}
			return deserializeEncryptedShare(payload)
		}
		// Settled invoice with no matching custom record — not ours,
		// keep waiting for the next one rather than erroring out.
	}
}
