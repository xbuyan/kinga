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

Kinga is a CLI with four subcommands:

```bash
# Generate a brand-new wallet (12-word mnemonic + entropy file)
./kinga generate

# Split an existing entropy file (from 'generate') into 3 Shamir shares
./kinga split

# Split an existing wallet's mnemonic you already have, instead
./kinga split --from-mnemonic "your twelve word mnemonic phrase goes here now"

# Distribute a share to a guardian as an encrypted Lightning keysend payment
# (requires a running, unlocked LND node — see docs/regtest-setup.md)
./kinga distribute

# Recover the original mnemonic from any 2 of the 3 shares
./kinga recover
```

Run `./kinga <command>` with no further arguments to see each subcommand's expected prompts.

### Test

```bash
# Unit tests only (no external dependencies required)
go test ./internal/bip39/... ./internal/shamir/... ./internal/recovery/... ./internal/log/... -v

# Full suite including live tests against a running LND regtest setup
go test ./... -v
```

Live tests (in `internal/keysend` and `internal/integration`) skip automatically if the expected LND environment isn't present, so `go test ./...` is safe to run without any setup — it just won't exercise the live payment paths.

Run the full suite:

```bash
go test ./... -v
```

Live tests (tagged in their names with `LiveRegtest`) require two running
LND nodes and skip automatically if they aren't present — see
[docs/regtest-setup.md] *(to be written)* for how to stand up the local
two-node environment these tests run against.

