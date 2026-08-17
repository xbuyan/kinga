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

Run the full suite:

```bash
go test ./... -v
```

Live tests (tagged in their names with `LiveRegtest`) require two running
LND nodes and skip automatically if they aren't present — see
[docs/regtest-setup.md] *(to be written)* for how to stand up the local
two-node environment these tests run against.