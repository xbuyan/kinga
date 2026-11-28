## Test Coverage

Kinga has 35 tests total across its four components: 30 unit tests and
5 tests that run live against real LND nodes on Bitcoin regtest rather
than mocks.

| Component | Tests | What's covered |
|---|---|---|
| `internal/bip39` | 9 unit | Known BIP39 test vectors (encode + decode), corrupted-checksum rejection, wrong-length rejection, entropy uniqueness, full round-trip |
| `internal/shamir` | 11 unit | 2-of-3 reconstruction correctness, explicit threshold enforcement, one-share-reveals-nothing, exhaustive GF(256) inverse correctness (all 255 nonzero field elements), corrupted-share behavior documented |
| `internal/recovery` | 5 unit | Valid reconstruction, wrong share count, mismatched shares, corrupted-share rejection via fingerprint verification, invalid combination |
| `internal/log` | 5 unit | Chaining correctness, intact/empty chain verification, field-tampering detection, record-reordering detection |
| `internal/keysend` | 4 unit + 3 live | Encryption round-trip, wrong-key rejection, tampered-ciphertext rejection (unit); live gRPC connection, live keysend send, live send-and-receive round trip against two independently-run LND regtest nodes |
| `internal/integration` | 1 live | Full pipeline — generate, split, distribute via real keysend payments, hash-chain log, recover — against the same live two-node setup, no manual steps |

## Getting Started

### Prerequisites

- Go 1.26+
- For live/integration tests only: a local LND + bitcoind regtest environment — see [docs/regtest-setup.md](./docs/regtest-setup.md). Not required for the standard unit test suite.

### Build

```bash
git clone https://github.com/xbuyan/kinga.git
cd kinga
go build -o kinga ./cmd/kinga
```

Note: `go build ./...` alone checks that everything compiles but does **not** produce the `kinga` binary — always build the CLI explicitly as shown above.

### Run

Kinga's CLI has three subcommands today. Sending a share to a guardian over Lightning keysend (`distribute`) exists as a library and is being wired into the CLI.

```bash
# Create a brand-new wallet: 12 words by default, or --words 24 (prints the mnemonic, writes an entropy file)
./kinga generate

# Split it into 3 shares (any 2 recover it)
./kinga split

# Or split a wallet you already have; the mnemonic is read hidden from the terminal
./kinga split --stdin

# Rebuild the mnemonic from any 2 shares
./kinga recover
```

Each share is a single line such as `kinga1-0a1b-2c3d-...` that carries its own checksum and set ID, so a mistyped character is caught immediately and no separate fingerprint has to be kept.

Limitations: a BIP39 passphrase (the "25th word") is not covered by the shares.

### Test

```bash
# Unit tests only (no external dependencies required)
go test ./internal/bip39/... ./internal/shamir/... ./internal/recovery/... ./internal/log/... -v

# Full suite including live tests against a running LND regtest setup
go test ./... -v
```

Live tests (in `internal/keysend` and `internal/integration`) skip automatically if the expected LND environment isn't present, so `go test ./...` is safe to run without any setup — it just won't exercise the live payment paths.
