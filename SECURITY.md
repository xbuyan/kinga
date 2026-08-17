# Security

## Current Status: MVP, regtest-verified — not production ready

Kinga is at MVP stage. All four core components are implemented, individually
unit-tested, and proven working together in a full end-to-end integration
test — including real Lightning payments between two independently operated
LND nodes, not simulated or mocked. This is a genuine working proof of
concept. **It has not been externally audited and is not authorized for
mainnet use.**

## What has been verified

- 30 unit tests across all four components (entropy generation and BIP39
  encoding, Shamir secret sharing over GF(256), recovery/reconstruction,
  hash-chained distribution logging).
- 4 live integration tests against real LND nodes on Bitcoin regtest,
  including a full send-and-receive round trip of an encrypted Shamir share
  as an actual Lightning keysend payment.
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
- **Threat model is not yet formally written up.** Known open questions
  include: guardian device compromise (vs. simple loss, which the 2-of-3
  threshold already tolerates), Sybil/eclipse attacks against keysend
  routing, and operational security for the distributing node itself,
  which will hold real value once deployed.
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
## Reporting a vulnerability

Please report security vulnerabilities privately via email to
kevobuyan@gmail.com. If the report involves sensitive details, you may
encrypt it using the GPG key used for commit signing in this repository
(key ID: EA4BA99CEF935952B6B7CC66D8827C9C9A7E4CDE).

Please do not open a public GitHub issue for security vulnerabilities.
