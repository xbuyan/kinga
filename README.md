## Test Coverage

Kinga has 76 top-level tests across nine packages: 72 unit tests and
4 live tests that run against real LND nodes on Bitcoin regtest rather
than mocks. The count comes from `go test -list '.*' ./...`.

| Package | Tests | What's covered |
|---|---|---|
| `cmd/kinga` | 13 unit | Share canonicalisation (wallet and passphrase shares, garbage and typo rejection), `~` expansion, default LND dir and path config, the `receive` share acceptor (accepts wallet and passphrase shares; rejects payments for another key, non-share data, bad checksums; enforces the expected set ID), `--expect-set-id` parsing |
| `internal/bip39` | 12 unit | Known BIP39 vectors (12 and 24 words), round-trips for every supported word count, corrupted-checksum and wrong-word-count rejection, undefined lengths rejected, entropy uniqueness |
| `internal/shamir` | 9 unit | Correct share count, empty-secret rejection, any 2 of 3 reconstruct, wrong share count rejected, one share reveals nothing, corrupted shares detected, mismatched lengths and duplicate x-coordinates rejected, GF(256) known values |
| `internal/shareformat` | 9 unit | Encode/decode round-trip, tolerance of formatting, every single-character typo detected, malformed input rejected, passphrase kind kept separate, golden v0.1.1 shares still recover, end-to-end wallet recovery, shares from different wallets rejected |
| `internal/recovery` | 9 unit | Legacy `Recover` (valid reconstruction, wrong share count, mismatched shares, corrupted share, invalid combination) and `RecoverWithSetID` (any two shares, wrong set ID, corrupted share, bad share count or set ID length) |
| `internal/passphrase` | 7 unit | Pack/unpack round-trip, length hidden within a block, empty and too-long input rejected, corruption detected, any two shares recover, shares from different passphrases rejected, random set IDs |
| `internal/log` | 5 unit | Append and chaining, intact and empty chains verify, field tampering detected, chain breaks detected |
| `internal/keysend` | 8 unit + 3 live | Encryption round-trip, wrong private key and tampered ciphertext rejected, invalid pubkey rejected, four `ReceiveFromStream` tests (unit); live gRPC connection, live keysend send, live send-and-receive round trip against two independently-run LND regtest nodes |
| `internal/integration` | 1 live | Full pipeline (generate, split, distribute via real keysend payments, hash-chain log, recover) against the same live two-node setup, no manual steps |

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
