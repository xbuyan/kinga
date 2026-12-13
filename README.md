# Kinga

[![ci](https://github.com/xbuyan/kinga/actions/workflows/ci.yml/badge.svg)](https://github.com/xbuyan/kinga/actions/workflows/ci.yml)

**Kinga** (Kiswahili for "protect") helps people keep control of their Bitcoin savings when a phone is lost or stolen, or has to be left behind in an emergency. It splits a wallet's recovery seed into three shares so that any two can restore it and one alone reveals nothing, then delivers the shares to trusted guardians over the Lightning Network.

It is built for communities in East Africa that have lived through political instability and forced displacement, where a single phone or a single written seed phrase is a single point of failure.

**Status:** early but working. The cryptographic core, Lightning delivery, signed deliveries, a manual return path and fully local recovery are built and tested on Bitcoin regtest (v0.2.0). Kinga has not had an independent audit and is not ready for mainnet funds. The [Roadmap](#roadmap-work-in-progress) describes what is being built next, and the [Test Coverage](#test-coverage) table shows what is verified today. Security documents: [SECURITY.md](./SECURITY.md) and [THREAT_MODEL.md](./THREAT_MODEL.md).

## Test Coverage

Kinga has 104 top-level tests across eleven packages: 100 unit tests and
4 live tests that run against real LND nodes on Bitcoin regtest rather
than mocks. The count comes from `go test -list '.*' ./...`.

| Package | Tests | What's covered |
|---|---|---|
| `cmd/kinga` | 21 unit | Share canonicalisation (wallet and passphrase shares, garbage and typo rejection), `~` expansion, default LND dir and path config, the `receive` share acceptor (accepts wallet and passphrase shares; rejects payments for another key, non-share data, bad checksums; enforces the expected set ID), `--expect-set-id` parsing, and the signed-delivery checks (a signed delivery is accepted with or without a pinned owner key; rejected for another owner key, unsigned while a key is pinned, a repeated delivery ID, or a delivery addressed to another guardian), and the owner's side of a released share (accepted when the guardian's signing key is pinned, ignored when another key is pinned) |
| `internal/bip39` | 12 unit | Known BIP39 vectors (12 and 24 words), round-trips for every supported word count, corrupted-checksum and wrong-word-count rejection, undefined lengths rejected, entropy uniqueness |
| `internal/shamir` | 9 unit | Correct share count, empty-secret rejection, any 2 of 3 reconstruct, wrong share count rejected, one share reveals nothing, corrupted shares detected, mismatched lengths and duplicate x-coordinates rejected, GF(256) known values |
| `internal/shareformat` | 9 unit | Encode/decode round-trip, tolerance of formatting, every single-character typo detected, malformed input rejected, passphrase kind kept separate, golden v0.1.1 shares still recover, end-to-end wallet recovery, shares from different wallets rejected |
| `internal/recovery` | 9 unit | Legacy `Recover` (valid reconstruction, wrong share count, mismatched shares, corrupted share, invalid combination) and `RecoverWithSetID` (any two shares, wrong set ID, corrupted share, bad share count or set ID length) |
| `internal/passphrase` | 7 unit | Pack/unpack round-trip, length hidden within a block, empty and too-long input rejected, corruption detected, any two shares recover, shares from different passphrases rejected, random set IDs |
| `internal/log` | 8 unit | Append and chaining, intact and empty chains verify, field tampering detected, chain breaks detected; event records (`AppendEvent`, with an event name and a note) verify among plain records, an edited note or a stripped event breaks the chain, and logs written before events existed still verify |
| `internal/keysend` | 8 unit + 3 live | Encryption round-trip, wrong private key and tampered ciphertext rejected, invalid pubkey rejected, four `ReceiveFromStream` tests (unit); live gRPC connection, live keysend send, live send-and-receive round trip against two independently-run LND regtest nodes |
| `internal/integration` | 1 live | Full pipeline (generate, split, distribute via real keysend payments, hash-chain log, recover) against the same live two-node setup, no manual steps |
| `internal/release` | 8 unit | Manual release: the owner accepts a release only when the guardian's signing key is pinned, and rejects it for another pinned key or another recipient; `--verified-by` refused when empty, multi-line or too long; owner key refused when malformed, not a curve point or the guardian's own key; the log note names how the owner was verified and which key received the share, never the share |
| `internal/delivery` | 9 unit | Signed delivery envelope: round trip, an old unsigned share is recognised as not an envelope, wrong owner key, wrong guardian (no forwarding), tampered share, tampered signature, truncated and padded input, fresh delivery IDs, bad input to Seal |

## Roadmap (work in progress)

Kinga is at an early but working stage: the cryptographic core and the Lightning delivery path are built and tested on Bitcoin regtest. This section describes the eight workstreams that turn it into a tool ordinary families and communities can use, and what each one achieves. Everything here is **planned** unless marked otherwise, and each workstream states its current status.

Each workstream is tracked as a GitHub issue in the [v0.2 roadmap milestone](https://github.com/xbuyan/kinga/milestone/1).

### Current stage and how each gap is addressed

| Today (v0.2.0) | Planned solution | Workstream |
|---|---|---|
| Command-line interface | A web front end, then Android, with guided split, distribute and recovery flows designed for non-technical users | 4 |
| Guardians need their own Lightning node | Node-free delivery over encrypted Nostr messages, QR codes and printable paper shares | 1 |
| Shares are signed by the owner, but a guardian must choose to pin the owner key | Make the pin mandatory one release later | 2 |
| A guardian can return a share with `kinga release`, but only after checking the owner by hand | A signed request that asks a guardian to release, and the owner key backed up as its own share set | 2 |
| Share format is defined only in code | A published specification with test vectors and a SLIP-39 comparison | 3 |
| Recovery is not checked against a real wallet | Recovery tested in real wallets, with an address check before funds move | 5 |
| No fuzzing, CI or audit yet | Fuzz tests, CI with vulnerability scanning, signed releases, an independent audit | 6 |
| Developer-oriented, English-only documentation | Swahili user guides, a plain-language threat model, community workshops | 8 |

### Build order

Signed shares and the return path (2) change the message format, so the format specification (3) follows them. The front end and pilot (4) depend on node-free guardians (1). Hardening (6), upstream work (7) and documentation (8) run alongside everything else.

### 1. Node-free guardians

**Solution.** Delivery becomes pluggable. The encryption of each share to the guardian's key stays exactly as it is; only the channel changes. Planned channels: encrypted Nostr messages (evaluating NIP-44 encryption and NIP-17 private messages), QR codes, and printable paper shares. The share format already carries a checksum that catches every single-character typo, which suits hand-copied paper shares. A guardian then needs only a phone or a piece of paper. Lightning keysend remains available for guardians who run a node.

**Outcome.** A grandmother, a pastor or a neighbour can be a guardian. Kinga stops being limited to Lightning operators and becomes something a whole community can use.

**Status.** Not started.

### 2. Authenticated shares and a recovery return path

**Solution.** The owner signs each delivery, binding it to the set ID, the share number and the intended guardian. Guardians pin the owner's public key, so a share from anyone else is rejected and logged. A return path lets a guardian send their share back, encrypted to the owner's key, over the same transport used to deliver it. Replay, wrong-guardian and wrong-set cases each get explicit tests.

**Outcome.** A guardian knows who sent a share, and recovery no longer depends on phone calls and hand-copied hex. The owner can recover with only a key and two guardians.

**Design decisions.** The owner signing key is a separate key file (permissions 0600) that the owner backs up on its own, and it is designed so that it can later be backed up as its own Kinga share set. Deriving it from the wallet seed was rejected because the key is needed exactly when the seed has been lost. If the owner loses the signing key, a guardian who personally verifies the owner out of band (a video call, a question only the owner can answer, and the set ID) may release the share through a documented manual release that writes an entry to the log; a signed request stays the preferred path. For guardians, the owner public key option is optional with a loud warning in v0.2 and becomes mandatory one release later.

**Status.** In progress. The signed delivery envelope (`internal/delivery`: an owner Schnorr signature over the share, bound to the guardian it is addressed to) is built and tested. `kinga owner-key` creates the signing key, `distribute --owner-key-file` signs each delivery, and `receive --owner-pubkey` pins the owner key: unsigned and wrongly signed shares are rejected when a key is pinned, a loud warning is printed when none is, and a repeated delivery ID is dropped. A live regtest check over two real LND nodes passed: a signed delivery is accepted with or without a pinned key, and a delivery signed by another owner and an unsigned delivery are both ignored when a key is pinned. A guardian without a pinned key only learns that the sender holds the key embedded in the delivery, so the pin is what ties a share to a known owner, and it becomes mandatory one release later. `kinga release` is the guardian's side of the manual return: the guardian signs the share with their own key and sends it, encrypted, to a fresh key the owner made with `kinga guardian-key`. It refuses to run without `--verified-by` (how the guardian confirmed the owner out of band), asks for a typed `yes`, and writes a `release` event to the guardian's own hash-chained log with that note, the owner's key and the hash of the encrypted envelope, never the share. The owner receives with `kinga receive --owner-pubkey` pinned to the guardian's signing key, which `guardian-key` and `release` both print. A second live regtest check on 1 Dec 2026 passed: a release with the right key pinned was accepted, a release with another key pinned was ignored while `receive` kept waiting, an empty `--verified-by` was refused, and answering no at the prompt sent nothing. The tool cannot check that the guardian really verified the owner; the note is the guardian's own statement. Not yet built: the signed request that asks a guardian to release, backing up the owner signing key as its own share set, and the mandatory pin.

### 3. A published share-format specification

**Solution.** A written specification of the share formats, with versioning rules and published test vectors. The existing golden tests, which prove that v0.1.1 shares still recover, are the starting point. It includes an honest comparison with SLIP-39 that explains where Kinga differs and why. It is written after workstream 2 so that signing is included in the first public version.

**Outcome.** Shares can be recovered without Kinga's own binary, so users are never locked in, and independent reviewers can check the design.

**Status.** Not started.

### 4. A front end for non-technical users, and a user pilot

**Solution.** The command-line tool is the first stage: it proves the cryptography and the delivery path. The product built on it is a web front end, with an Android client evaluated next. It offers guided, step-by-step split, distribute and recovery flows, plain-language explanations and clear error messages, all calling the same tested core library. Secrets are handled on the user's own device and no server holds shares. The front end is tested with real people on testnet or signet, with the aim that participants complete a split, a distribution and a recovery without help. Where they cannot, the interface is changed. The intended pilot community is Afribit Africa in Kibera; the approach to them is still to be made.

**Outcome.** Kinga becomes usable by the people it is designed for, and its design is checked against real users instead of assumptions. Mainnet use waits for the audit in workstream 6.

**Status.** Not started.

### 5. Wallet interoperability

**Solution.** Recovery is documented and tested end to end in widely used wallets (for example Sparrow). Before any funds move, Kinga derives and shows the first receiving address of the recovered seed so the user can compare it with the wallet they had. BDK and output descriptors are evaluated for stronger verification.

**Outcome.** The worst failure for a recovery tool is a recovery that looks successful but restores the wrong wallet. This check catches it before it matters.

**Status.** Not started.

### 6. Security hardening and audit

**Solution.** Go native fuzz tests for the share decoder, Shamir combine and passphrase unpacking; `govulncheck` and `gosec` in a CI workflow that runs on every push; reproducible, signed releases; a review of how secrets are held in memory, including the limits Go's garbage collector places on wiping them; and a real audit quote that replaces the budget placeholder. Mainnet use is gated on the audit.

**Outcome.** Reviewers can see that parser bugs and memory handling, the places most likely to hold flaws, are tested continuously, and the audit is scoped on evidence.

**Status.** In progress. CI runs gofmt, vet, the tests and `govulncheck` on every push. The first `govulncheck` run found 17 reachable vulnerabilities in the Go standard library and three dependencies; all were fixed by moving to Go 1.26.11 and updating `x/net`, `grpc`, `runc` and `klauspost/compress`. One finding remains: GO-2026-7067 (Moby, Swarm overlay networking), which has no fix on the `github.com/docker/docker` module path. Kinga runs no Docker daemon and imports only Docker API type definitions, through `lnd` > `sqldb` > `golang-migrate` > `dktest`. Upgrading to LND v0.21.8-beta was tried and did not remove that import. CI exempts this one ID, so any other reachable finding still fails the build; the exemption is removed once an LND release no longer pulls in `dktest`, or a fixed module is available. Fuzzing, signed releases, the memory review and the audit are not started.

### 7. Upstream contributions

**Solution.** Problems met while building Kinga, such as regtest nodes reporting as not synced until a block is mined and keysend behaviour that is easy to misuse, are documented and, where appropriate, fixed or reported upstream in LND and other Go Bitcoin and Lightning projects. Kinga's own regtest guide is extended so that others can reproduce the live tests.

**Outcome.** The projects Kinga depends on improve, Kinga's author builds a public record in them, and the next developer saves the debugging time.

**Status.** Not started.

### 8. Documentation, writing and teaching

**Solution.** Swahili user guides, a plain-language version of the threat model, and talks and workshops at local Bitcoin and developer communities. Documentation in the users' own language is treated as part of the security model, since people can only protect what they understand.

**Outcome.** Adoption by communities that cannot audit the code but can decide whether to trust the tool.

**Status.** Not started.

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

Kinga's commands, grouped by who runs them. All of them read secrets from files or hidden prompts, never from the command line.

| Command | Run by | What it does |
|---|---|---|
| `generate`, `split`, `recover` | owner | Create a wallet, split it into three shares (any two recover it), rebuild it from two shares. `--passphrase` covers a BIP39 passphrase as its own share set |
| `owner-key` | owner | Create the owner's signing key, used to sign every delivery |
| `guardian-key` | guardian (and the owner, for a fresh return key) | Create a key that shares are encrypted to; prints the public key and the signing key |
| `distribute` | owner | Send one share to a guardian over Lightning keysend, signed with the owner key (`--owner-key-file`) |
| `receive` | guardian, or the owner for a returned share | Wait for a share and check its signature; `--owner-pubkey` pins the sender's key and is strongly advised |
| `release` | guardian | After verifying the owner out of band, send your share back to a fresh owner key; refuses without `--verified-by` |
| `verify-log` | anyone | Check the hash chain of a distribution or release log |

```bash
# Local: create or bring a wallet, split it, recover it
./kinga generate                 # or: ./kinga split --stdin  for a wallet you already have
./kinga split
./kinga recover

# Delivery to a guardian (regtest setup: docs/regtest-setup.md)
./kinga owner-key                # once, on the owner's machine
./kinga guardian-key             # on the guardian's machine; send the owner the public key it prints
./kinga distribute --guardian-id guardian-a --guardian-key <66 hex> --node <guardian node pubkey> --owner-key-file ./kinga-owner.key
./kinga receive --key-file ./kinga-guardian.key --owner-pubkey <64 hex x-only owner key>

# Return of a share by hand, after the guardian has verified the owner
./kinga release --guardian-id guardian-a --owner-key <66 hex fresh key> --node <owner node pubkey> --verified-by "how you confirmed it is the owner"
```

Each share is a single line such as `kinga1-0a1b-2c3d-...` that carries its own checksum and set ID, so a mistyped character is caught immediately and no separate fingerprint has to be kept. Run any command with `-h` for its flags.

Limitations: guardians need their own Lightning node (workstream 1), the sender pin on `receive` is optional and warns when absent, and everything is tested on regtest only.

### Test

```bash
# Everything. The live tests skip themselves when no LND regtest nodes are running
go test ./...

# With the regtest nodes up and synced, run the live tests one package at a time
go test -p 1 -count=1 ./... -v
```

Live tests (in `internal/keysend` and `internal/integration`) skip automatically if the expected LND environment isn't present, so `go test ./...` is safe to run without any setup — it just won't exercise the live payment paths.

## Browser demo (experimental)

A static page runs Kinga's split and recover code in your browser as WebAssembly (`cmd/wasm`, built by `scripts/build-web.ps1`). It covers wallet and passphrase split and recover, shows the set ID after a split, and verifies the hash chain of a pasted log. **Use a test phrase, never a real seed.** Kinga has not been audited, and the limits below are the reason a browser page is not a place for real funds.

A smoke test (`scripts/smoke.mjs`, 13 checks) loads the built wasm in Node and runs in CI on every push. It does not open the page, so the page itself is tested by hand, and it has no valid-log check yet.

The demo is live at https://xbuyan.github.io/kinga/ on GitHub Pages. `.github/workflows/pages.yml` rebuilds the wasm with the `go.mod` toolchain, runs the smoke test on the exact files it publishes, and deploys on every push to `main`, so the page always matches the latest code, not only tagged releases. The checksums are at `/SHA256SUMS` and the Go version at `/GO_VERSION.txt`.

| Limit of the demo | Planned fix |
|---|---|
| The server hosting the page could swap the wasm for a malicious build | Done: the SHA-256 of `kinga.wasm` is published beside the page (`/SHA256SUMS`, with `/GO_VERSION.txt`). The build is reproducible (CI and a Windows laptop produce the same hash), so anyone can rebuild and compare. The hash is served from the same host as the wasm, so it only protects people who rebuild and compare |
| Browser extensions and page memory can read what you type | Use the command-line tool on an offline machine for real funds; guided Android flows are planned (workstream 4) |
| No live distribute or receive: Lightning delivery needs a node | Node-free delivery over Nostr, QR codes and paper shares (workstream 1) |
| Removing the end of a log is not detected | Verify the log against a saved head hash kept by the owner |
| The wasm is about 4.2 MB | Serve it compressed and evaluate a smaller build |
| The build reproduces only with the pinned Go version (1.26.12, from `go.mod`) | Publish the toolchain version with the hash, and have CI compare the hash on every release |
