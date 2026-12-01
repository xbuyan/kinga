# Kinga Threat Model

*Status: MVP-stage self-assessment, not a substitute for external audit. See [SECURITY.md](./SECURITY.md) for overall project status. Last reviewed against the code on main after v0.1.6 (30 Nov 2026).*

## 1. What Kinga protects

The asset under protection is a person's Bitcoin savings, represented as
128 to 256 bits of entropy encoded into a 12- to 24-word BIP39 mnemonic (`split` accepts 12, 15, 18, 21 or 24 words). The core claim
Kinga makes: this secret can be split into 3 shares such that any 2
reconstruct it exactly, 1 alone reveals nothing, and shares can be
distributed to trusted guardians without a bank, company, or government
intermediary — using Bitcoin's own Lightning Network as the transport.

## 2. Actors

- **Owner** — the person whose savings this is. Holds one share personally.
- **Guardians** (2 per owner, in the current 2-of-3 design) — trusted
  individuals (family, community elders, pastors per the project's stated
  design intent) who each hold one share, received via an encrypted
  keysend payment.
- **Network observer** — anyone able to see Lightning Network traffic
  but not decrypt it (e.g., a roadblock checkpoint, an ISP, a
  surveillance actor).
- **Malicious or coerced guardian** — a guardian who is bribed, coerced,
  or independently decides to misuse their share.
- **Device attacker** — anyone with physical or remote access to the
  owner's or a guardian's device.

## 3. Threats and current mitigation, by component

### 3.1 Secret generation and splitting (`internal/bip39`, `internal/shamir`)

| Threat | Mitigation | Residual risk |
|---|---|---|
| Weak/predictable entropy source | `crypto/rand` exclusively, never `math/rand`; verified via a defensive short-read check even though the OS API is documented never to short-read | Low — standard, well-understood mitigation |
| Bit-packing/checksum bug producing wrong mnemonics | Delegated to `go-bip39`, an externally audited library, rather than hand-rolled — a deliberate reversal from an initial hand-rolled draft | Low, bounded by that library's own audit history |
| Custom Shamir/GF(256) implementation bug | Unit tests in `internal/shamir` including exhaustive verification of all 255 nonzero field-element inverses; ECDH portion uses `btcec`'s audited `GenerateSharedSecret` rather than hand-rolled elliptic curve arithmetic | **Not externally audited** — this is hand-rolled cryptographic code and is the single highest-risk component in the codebase today |
| Reconstructing with a wrong-threshold assumption (e.g. code expecting 3-of-3 silently "succeeding" on the wrong math) | `Combine` explicitly checks `len(shares) == threshold`; threshold is never inferred from share count | Low |

### 3.2 Distribution (`internal/keysend`)

| Threat | Mitigation | Residual risk |
|---|---|---|
| Network observer reads a share in transit | ECIES: fresh ephemeral keypair per share, ECDH + HKDF-SHA256 + AES-256-GCM; the payload is encrypted end-to-end inside the Lightning payment, not merely hidden by onion routing | Low, standard construction |
| Tampered ciphertext accepted as valid | AES-GCM's built-in authentication; tested explicitly | Low |
| Wrong recipient decrypts a share | ECIES binds ciphertext to the intended recipient's private key; tested explicitly (wrong-key rejection) | Low |
| Guardian's Lightning node is compromised, revealing their share | **Not mitigated.** A compromised guardian device with the share already decrypted and stored is a real gap — no secret-hygiene measures (memory zeroing, encrypted-at-rest storage guidance) currently exist | **High — explicit known gap** |
| Sybil or eclipse attack against payment routing, preventing or intercepting distribution | **Not analyzed.** Lightning's routing layer has its own known attack surface (routing-node visibility, timing/amount correlation, channel-jamming); Kinga inherits whatever LND's own posture is, unmodified | **Unaddressed — flagged for future work** |
| Distributing node (the owner's) is itself compromised before distribution | **Not mitigated.** No hardening guidance yet for the machine running the split/distribute flow | **High — explicit known gap** |
| Receiver accepts the wrong payment: `receive` subscribes to new invoices only (no backlog) and takes a settled invoice carrying a Kinga record. ECIES with a fresh ephemeral key ties the ciphertext to the guardian's public key but does not authenticate the sender. | Found by the live regtest tests (a test race, fixed with a file lock in v0.1.5). Since v0.1.6 `kinga receive` skips, with a warning on stderr, any payment that is malformed, was not encrypted to the guardian's key or does not decode as a valid Kinga share, and keeps waiting. With `--expect-set-id`, set to the set ID the owner reads out over a separate channel, it also rejects shares from any other set. Proven live on regtest on 29 Nov 2026: a payment encrypted to another key and a share from a different set were both ignored, and the correct share was then accepted. | **Partly mitigated.** Without the flag the first well-formed share still wins, so a forgery can be shown as the real one. With the flag, an attacker must also know the set ID, which is printed on every share and is not secret from anyone who has held one. Without a pinned owner key (next row) there is still no sender authentication, and there is no backlog: a payment that arrived while `receive` was not running is not read. A forged share is still caught when recovery fails its set ID or integrity check, but only then. |
| Forged share from someone who knows the guardian's public key, or a share signed by the wrong owner | Signed delivery envelope (`internal/delivery`): an owner Schnorr signature over the share, bound to the guardian's public key it is addressed to and to a random delivery ID. With `receive --owner-pubkey`, unsigned shares, shares signed by another key and shares addressed to another guardian are rejected. Proven live on regtest on 30 Nov 2026 over two real LND nodes: a wrong-owner delivery and an unsigned delivery were ignored, and the correctly signed one was accepted. | **Partly mitigated.** The pin is optional in v0.2 (a loud warning is printed) and becomes mandatory one release later. A guardian without it only learns that the sender holds the key embedded in the delivery. The owner public key must reach the guardian over a second channel, and the tool does not check that it did. |
| A signed delivery is replayed or delivered twice | The delivery ID is signed and unique per `Seal`; `receive` drops a repeated delivery ID (unit-tested). | **Open, low impact.** The seen-set lives in memory and `receive` exits after the first accepted share, so it protects nothing across runs; the signed `issuedAt` is not checked for freshness. A replay carries the same share, so the main risk is an old share from an earlier set, which `--expect-set-id` catches. The duplicate LND notification seen earlier did not reproduce live, so the dedupe is defence in depth, not a fix for it. |
| The owner signing key is lost or stolen | A separate key file (permissions 0600), not derived from the wallet seed, because it is needed exactly when the seed has been lost. | **Open.** The key is plaintext on disk like the guardian key (3.6). Anyone holding it can sign deliveries that guardians who pinned it will accept. Backing it up as its own Kinga share set is planned (issue 2) and not built. If the key is lost, a guardian can still return a share by hand with `kinga release` (3.7). |
| Owner encrypts a share to the wrong key: the guardian's Kinga public key reaches the owner out of band and `distribute` takes it as a flag | `distribute` encrypts to the key it is given and never asks the owner to confirm a fingerprint with the guardian. The guardian's Lightning node key is a separate flag with no link to the Kinga key. | **Open.** A substituted key (for example an attacker answering in place of the guardian) yields a share only the attacker can decrypt. Verifying the key over a second channel is the owner's responsibility; the tool does not help. |

### 3.3 Recovery (`internal/recovery`, `internal/shareformat`, `cmd/kinga/recover.go`)

Wallet shares are one-line strings (`kinga1-...`) carrying the share number, a set ID, the share value and a 4-byte checksum. `kinga recover` takes exactly two shares and combines them locally.

| Threat | Mitigation | Residual risk |
|---|---|---|
| A share is mistyped or truncated when copied back by hand | The share string ends in a 4-byte checksum, domain-separated by prefix (`kinga1` wallet, `kingap1` passphrase), so a share of one kind cannot be read as the other. `recover` rejects a bad share with a specific message and allows 3 attempts per share. | Low. The checksum catches typos, not an adversary. |
| Shamir reconstruction "succeeds" on corrupted or mismatched shares, producing a wrong wallet silently | A real bug caught during development: the BIP39 checksum is recomputed from whatever entropy `Combine` produces, so it cannot detect this. Every wallet share therefore carries a set ID derived from the original entropy. `recover` checks that both shares carry the same set ID and that the entropy recovered from them reproduces it (`RecoverWithSetID`) before converting to a mnemonic. Until v0.1.0 a fingerprint the user had to keep and type in did this job; v0.1.1 moved it onto the shares. | Low. A wrong share makes recovery fail instead of producing a wrong wallet. With only two shares the tool cannot say which one is wrong. |
| The set ID printed on every wallet share lets a single guardian test guesses of the secret | The set ID is derived from the entropy, so a guardian holding a candidate mnemonic can check it against their share offline. | Low for random entropy; **higher for an imported wallet with weak or well-known entropy**. The passphrase set avoids this by design (3.5); the wallet set does not. |
| Recovery attempted over a network, exposing reconstructed entropy | Recovery is local-only: `internal/recovery` has no network imports by design, verifiable by inspection, and `kinga recover` reads shares from standard input. | Low |
| Recovered secrets remain on screen | `recover` prints the mnemonic (and, with `--passphrase`, the passphrase) to the terminal; nothing is written to disk. | Medium: scrollback and screen capture are the owner's responsibility (3.6). |

### 3.4 Distribution log (`internal/log`)

| Threat | Mitigation | Residual risk |
|---|---|---|
| Log entries tampered with after the fact | Hash-chained records; `Verify` re-reads from disk (never trusts an in-memory cache) specifically so it catches tampering that happened outside the running process; tested against both single-field tampering and record reordering | Low |
| Log itself leaks the secret or a guardian's decryption capability | Log stores only a hash of the encrypted share (`SHA256` of the exact ciphertext bytes sent), never plaintext, never a key | Low |

### 3.5 Passphrase share set (`internal/passphrase`, `split --passphrase`, `recover --passphrase`)

A wallet that uses a BIP39 passphrase (the "25th word") can have it protected by its own 2-of-3 share set, held by different guardians from the seed set. The passphrase is packed as a length byte, the passphrase, zero padding and an 8-byte integrity tag, padded to a multiple of 32 bytes, then Shamir-split like the seed. Passphrase shares use the prefix `kingap1` and travel over the same keysend path as wallet shares. On 29 Nov 2026 a passphrase share was sent to a guardian over live regtest keysend and logged, and `recover --passphrase` recovered both the mnemonic and the passphrase.

| Threat | Mitigation | Residual risk |
|---|---|---|
| Two seed guardians collude | They recover the mnemonic but not the passphrase; the mnemonic alone derives a different, empty wallet. | Medium: only holds if no one holds two shares of each set. Kinga does not enforce disjoint guardians (`--guardian-id` is a free-text label); the choice is the owner's. |
| One passphrase guardian tries to guess the passphrase offline | The integrity tag sits inside the secret and only appears once two shares are combined, and the passphrase set ID is random rather than a hash. Nothing printed on a share can confirm a guess. | Low |
| A share reveals the passphrase length | Packing pads to a multiple of 32 bytes, so a share shows only the length class (up to 23 bytes, 24 to 55, and so on). | Low |
| Wrong, corrupted or mismatched passphrase shares combine into a wrong passphrase | `recover --passphrase` checks the share prefix and checksum, that both shares carry the same set ID and different share numbers, and the integrity tag after combining; on failure it refuses with a specific message instead of printing a result. | Low |
| A passphrase set from a different split is accepted | The passphrase set is not cryptographically linked to the wallet set. `recover --passphrase` accepts any internally consistent pair, and BIP39 has no passphrase validity check: a wrong passphrase simply opens another, empty wallet. | **Open.** Medium: the owner must label the sets and check the recovered wallet (for example, a known address) before relying on it. |
| The passphrase is held in process memory as a Go string | Entered hidden on a terminal and confirmed twice there; piped input skips the confirmation. Go strings cannot be reliably zeroed. | Medium; same class as the memory-hygiene gap in SECURITY.md. |

### 3.6 Command-line handling of secrets (`cmd/kinga`)

| Threat | Current behaviour | Residual risk |
|---|---|---|
| The seed leaks through shell history | `split --stdin` reads the mnemonic hidden on a terminal or from piped input; `--from-mnemonic` takes it as an argument and prints a warning that it lands in shell history. | Medium: the argument form still exists. |
| Entropy is left on disk | `kinga generate` writes the entropy, unencrypted, to a file (`./kinga-entropy.bin` by default) that `split` reads; `split` does not remove it. | **High if the file is left behind:** it is the whole secret in the clear. |
| Shares are visible in the terminal | `split` prints all three wallet shares, including the owner's, in one run; `distribute` reads the pasted share with the typed text visible; `receive` prints the received share; `recover` prints the mnemonic. | Medium: scrollback, session logging and screen capture. Same exposure as the distributing-node gap in 3.2. |
| The guardian's private key is read from disk | `receive` reads the guardian's private key from a plain hex file (`--key-file`); there is no passphrase protection. | **High if the guardian's device is compromised;** see 3.2. |

### 3.7 Manual release (`cmd/kinga/release.go`, `internal/release`)

A guardian who has verified the owner out of band sends the share they hold back to a fresh key the owner made. It reuses the signed delivery envelope with the roles swapped: the guardian signs, and the owner pins the guardian's signing key with `receive --owner-pubkey`.

| Threat | Mitigation | Residual risk |
|---|---|---|
| An impostor talks a guardian into releasing a share | `release` refuses without `--verified-by`, asks for a typed `yes`, and records the guardian's note, the receiving key and the hash of the encrypted envelope in the guardian's hash-chained log (`event: release`). One share alone reveals nothing (3.1). | **Medium.** The tool cannot check that the verification happened; the note is the guardian's own statement. An impostor who also holds a second share can reconstruct. |
| The share goes to the wrong key (typo or a key from the wrong person) | `--owner-key` must be 66 hex characters and a valid curve point, the guardian's own key is refused, and the confirmation prompt shows the start of the key. | **Low to medium.** A valid but wrong key is accepted, and there is no fingerprint check with the owner. |
| A forged or misdirected release reaches the owner | `receive --owner-pubkey` pinned to the guardian's x-only signing key. Proven live on regtest on 1 Dec 2026: a release with the right key pinned was accepted, one with another key pinned was ignored while `receive` kept waiting. | **Partly mitigated.** The owner must get the guardian's signing key over a second channel. Without the pin, `receive` warns and accepts any delivery signed by the key it carries (3.2). |
| The release log leaks the share | Entries hold the guardian label, the event name, a one-line note (at most 200 characters) and the hash of the encrypted envelope, never the share. | **Low.** The note is free text the guardian types, so it must not hold anything secret. The log is the guardian's own file; the owner never sees it, and it cannot show records deleted from its end. |

## 4. Explicitly out of scope for the current MVP

These are not oversights so much as scoping decisions appropriate to an
MVP, listed here so they're visible rather than silently assumed away:

- Physical coercion of the owner or a guardian (rubber-hose cryptanalysis)
  is not something any software design fully solves; the 2-of-3 threshold
  limits a single coerced party's power but does not eliminate the risk.
- Guardian selection itself (who an owner chooses to trust) is a social,
  not cryptographic, problem, and is entirely the user's responsibility.
- No formal verification of the Shamir/GF(256) implementation has been
  done (e.g. no property-based testing beyond the exhaustive inverse
  check, no formal proof).
- Denial-of-service resistance for the distributing node has not been
  considered.

## 5. How this threat model extends to downstream projects

Kinga is the first project in a committed sequence: **Kinga → Aegis →
Orizu → Sentinel → Deni → Msafiri.** Each later project reuses a specific
piece of Kinga's foundation, which means Kinga's residual risks are
inherited, not reset, at each step:

- **Orizu** (dead man's switch using Shamir's Secret Sharing for digital
  inheritance) directly reuses Kinga's Shamir splitting logic. Any
  unaudited flaw in `internal/shamir` propagates directly into Orizu's
  security guarantees. Orizu should not be considered more trustworthy
  than Kinga's own audit status permits, regardless of what's built on
  top of it.
- **Deni** reuses Kinga's Lightning/keysend integration. The same
  routing-layer and node-compromise gaps noted in §3.2 apply there too,
  and Deni's own threat model will need to account for whatever new
  attack surface its specific use case adds on top of this shared base.
- **Aegis** and **Sentinel** both build on Kinga's hash-chained
  distribution log pattern (`internal/log`). The log's core guarantee —
  tamper-evidence, not tamper-prevention — needs to be understood
  correctly by anyone building on it: a hash chain proves *that*
  something was altered, after the fact; it does not prevent alteration
  or guarantee availability of the log itself.

The practical implication: **the audit gate stated in SECURITY.md for
Kinga is a prerequisite for the whole downstream sequence, not just for
Kinga in isolation.** Treating Kinga as "done enough" to build on top of,
without the audit, would mean every later project inherits an unaudited
cryptographic foundation. This is a deliberate reason to hold the line on
Kinga's own stated mainnet gate rather than let downstream momentum
pressure it.

## 6. Summary of highest-priority open risks

In rough priority order, based on the analysis above:

1. No external audit of the hand-rolled Shamir/GF(256) implementation, the ECIES composition and the keysend record protocol.
2. No secret-hygiene hardening: no zeroing of key material, a plaintext guardian key file, a plaintext entropy file from `generate`, and secrets shown on the terminal (3.6).
3. Sender authentication is optional (3.2). Signed deliveries and `receive --owner-pubkey` exist and were proven live on regtest, but the pin is optional in v0.2 and mandatory one release later; until then an unpinned guardian can be sent a forged share by anyone who knows the guardian key. The owner signing key is a plaintext file, the manual release (`kinga release`, 3.7) exists but depends on the guardian's own out-of-band check of the owner, and the owner is still never asked to confirm a guardian's key.
4. No hardening guidance for the distributing node, which sees all three shares during `split` (3.2, 3.6).
5. No analysis of Lightning routing-layer attack surface (Sybil/eclipse) as it applies to keysend-based distribution.
6. The passphrase share set is not linked to the wallet set, and the wallet set ID lets a single guardian test guesses against weak entropy (3.3, 3.5).
7. Only regtest has been exercised; there is no testnet deployment yet (see SECURITY.md).
8. No formal threat modeling yet done *per downstream project*: this document covers Kinga's own surface and flags inheritance, but Orizu, Deni, Aegis and Sentinel will each need their own addendum once built.
