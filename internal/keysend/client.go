package keysend

import (
	"context"
	"fmt"
	"os"

	"github.com/lightningnetwork/lnd/macaroons"

	"github.com/lightningnetwork/lnd/lnrpc"
	"github.com/lightningnetwork/lnd/lnrpc/routerrpc"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	macaroon "gopkg.in/macaroon.v2"

)

// Client wraps an authenticated gRPC connection to a single LND node.
type Client struct {
	conn   *grpc.ClientConn
	rpc    lnrpc.LightningClient
	router routerrpc.RouterClient
}

// Config holds everything needed to establish a connection: LND's gRPC
// host, and the paths to its TLS certificate and macaroon on disk.
type Config struct {
	Host         string // e.g. "localhost:10009"
	TLSCertPath  string
	MacaroonPath string
}

// NewClient establishes an authenticated gRPC connection to an LND node.
// Both TLS and macaroon auth are required — this function does not
// support connecting without them, since an unauthenticated or
// unencrypted connection to a node holding real funds is not a
// configuration Kinga should ever make possible.
func NewClient(cfg Config) (*Client, error) {
	creds, err := credentials.NewClientTLSFromFile(cfg.TLSCertPath, "")
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to load TLS cert: %w", err)
	}

	macBytes, err := os.ReadFile(cfg.MacaroonPath)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to read macaroon file: %w", err)
	}
	mac := &macaroon.Macaroon{}
	if err := mac.UnmarshalBinary(macBytes); err != nil {
		return nil, fmt.Errorf("keysend: failed to unmarshal macaroon: %w", err)
	}
	macCred, err := macaroons.NewMacaroonCredential(mac)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to build macaroon credential: %w", err)
	}

	conn, err := grpc.NewClient(
		cfg.Host,
		grpc.WithTransportCredentials(creds),
		grpc.WithPerRPCCredentials(macCred),
	)
	if err != nil {
		return nil, fmt.Errorf("keysend: failed to connect to LND at %s: %w", cfg.Host, err)
	}

	return &Client{
		conn:   conn,
		rpc:    lnrpc.NewLightningClient(conn),
		router: routerrpc.NewRouterClient(conn),
	}, nil
}

// Close releases the underlying gRPC connection.
func (c *Client) Close() error {
	return c.conn.Close()
}

// GetInfo calls LND's GetInfo RPC — used here purely to prove the
// connection is live and authenticated, ahead of writing the actual
// keysend logic.
func (c *Client) GetInfo(ctx context.Context) (*lnrpc.GetInfoResponse, error) {
	resp, err := c.rpc.GetInfo(ctx, &lnrpc.GetInfoRequest{})
	if err != nil {
		return nil, fmt.Errorf("keysend: GetInfo call failed: %w", err)
	}
	return resp, nil
}
