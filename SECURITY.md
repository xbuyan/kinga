# Security

## Current Status: MVP, regtest-verified — not production ready

Kinga is at MVP stage. All four core components are implemented, individually
unit-tested, and proven working together in a full end-to-end integration
test — including real Lightning payments between two independently operated
LND nodes, not simulated or mocked. This is a genuine working proof of
concept. **It has not been externally audited and is not authorized for
mainnet use.**

## What has been verified

- The Go test suite (`go test ./...`) passes at v0.1.5 across all packages, including live tests against real LND nodes on Bitcoin regtest. Those live tests skip themselves when the regtest nodes are not running, and since v0.1.5 they take a shared file lock so packages cannot interfere with each other.
- The command-line flow was run by hand on regtest (29 Nov 2026): guardian-key, split, split --passphrase, distribute of wallet and passphrase shares over real keysend payments, receive with a guardian key file, verify-log (hash chain intact) and recover --passphrase (recovered the test mnemonic and passphrase).
- Signed distribution was run live on two real LND nodes on regtest (30 Nov 2026): a delivery signed by the pinned owner key was accepted, a delivery signed by another key and an unsigned delivery were both ignored by a pinned guardian, and an unpinned guardian printed a warning and accepted the signed delivery. This code is on main and not yet in a tagged release.
- 1 full end-to-end pipeline test: generate entropy → split into 3 shares →
  distribute 2 via real keysend payments to a second, independently-run node
  → log both distributions as hash-chained, tamper-evident records → recover
  the original secret from the owner's kept share plus one network-received
  share → confirm the recovered mnemonic matches the original exactly.

See the test coverage table in [README.md](./README.md) for the full
breakdown.

## What is explicitly NOT yet done

- **No external security audit.** This is the single largest gap between
  MVP and production. Custom-composed cryptography (ECIES over secp256k1,
  a hand-rolled GF(256) Shamir implementation, a custom keysend TLV
  protocol) needs expert review beyond what a solo implementer's own
  testing can catch, however rigorous that testing is.
- **No testnet deployment yet.** Development and integration testing have
  been on regtest, which is fully controlled and does not expose real
  network conditions — routing failures, peer availability, timing
  variance under load.
- **The threat model is a self-assessment, not an external review.** [THREAT_MODEL.md](./THREAT_MODEL.md) covers each component and lists the open risks; the main ones are guardian device compromise (vs. simple loss, which the 2-of-3 threshold already tolerates), sender authentication that is optional rather than mandatory (owner-signed deliveries exist on main and are not yet in a tagged release), Sybil/eclipse attacks against keysend routing, and operational security for the distributing node, which will hold real value once deployed.
- **No secret-hygiene hardening.** Sensitive byte slices (entropy, share
  values, decryption keys) are not currently zeroed from memory after use,
  and no protection against swap-to-disk or core-dump exposure is in place.
- **No key-rotation or guardian-replacement flow** if a guardian needs to
  be swapped out after shares have already been distributed.

## Path to mainnet

Kinga's own architecture already gates mainnet use behind two conditions,
and this gate is not negotiable regardless of external pressure or
timeline:

1. A testnet deployment demonstrating stable operation under real network
   conditions.
2. An independent security audit of the cryptographic implementation and
   the keysend distribution protocol.

Until both are complete, Kinga should be treated as a research and
demonstration project, not a custody tool for real funds.

## Reporting a vulnerability

Please report security vulnerabilities privately via email to
kevobuyan@gmail.com. If the report involves sensitive details, you may
encrypt it using the GPG key used for commit signing in this repository
(key ID: EA4BA99CEF935952B6B7CC66D8827C9C9A7E4CDE).

Please do not open a public GitHub issue for security vulnerabilities.
