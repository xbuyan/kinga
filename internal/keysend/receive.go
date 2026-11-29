package keysend

import (
	"context"
	"fmt"

	"github.com/lightningnetwork/lnd/lnrpc"
)

// invoiceStream is the part of LND's invoice subscription that the
// receive loop needs, so a test can feed it scripted invoices without
// a running node.
type invoiceStream interface {
	Recv() (*lnrpc.Invoice, error)
}

// ReceiveShare runs on the guardian's node. It waits for settled keysend
// payments that carry a Kinga encrypted-share record and passes each
// candidate to accept. If the record cannot be parsed, or accept returns
// an error, the payment is reported through onSkip (which may be nil)
// and waiting continues. The first candidate that accept approves ends
// the wait and ReceiveShare returns nil. Only invoices settled after
// subscribing are seen (no backlog). It returns an error when the stream
// ends or ctx is done.
func (c *Client) ReceiveShare(ctx context.Context, accept func(*EncryptedShare) error, onSkip func(error)) error {
	stream, err := c.rpc.SubscribeInvoices(ctx, &lnrpc.InvoiceSubscription{})
	if err != nil {
		return fmt.Errorf("keysend: failed to subscribe to invoices: %w", err)
	}
	return receiveFromStream(stream, accept, onSkip)
}

// ReceiveEncryptedShare blocks until a settled keysend payment carrying
// a well-formed Kinga record arrives and returns it. It performs no
// check on who the share was encrypted to; use ReceiveShare for that.
func (c *Client) ReceiveEncryptedShare(ctx context.Context) (*EncryptedShare, error) {
	var got *EncryptedShare
	err := c.ReceiveShare(ctx, func(enc *EncryptedShare) error {
		got = enc
		return nil
	}, nil)
	if err != nil {
		return nil, err
	}
	return got, nil
}

func receiveFromStream(stream invoiceStream, accept func(*EncryptedShare) error, onSkip func(error)) error {
	skip := func(err error) {
		if onSkip != nil {
			onSkip(err)
		}
	}
	for {
		inv, err := stream.Recv()
		if err != nil {
			return fmt.Errorf("keysend: invoice stream error: %w", err)
		}
		if inv.State != lnrpc.Invoice_SETTLED {
			continue // still pending: wait for the settled update
		}
		for _, htlc := range inv.Htlcs {
			payload, ok := htlc.CustomRecords[kingaShareRecordType]
			if !ok {
				continue // not a Kinga payment
			}
			enc, err := deserializeEncryptedShare(payload)
			if err != nil {
				skip(fmt.Errorf("malformed share record: %w", err))
				continue
			}
			if err := accept(enc); err != nil {
				skip(err)
				continue
			}
			return nil
		}
	}
}
