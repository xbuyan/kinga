# Regtest Development Environment Setup

This documents how to stand up the local two-node LND + bitcoind
environment that Kinga's live integration tests run against
(`internal/keysend`'s `*_LiveRegtest` tests and
`internal/integration`'s full pipeline test). All tests skip
automatically if this environment isn't present — you don't need it
to run the unit test suite.

## Prerequisites

- Go 1.26+
- A C++ build toolchain (if building Bitcoin Core from source) or the
  ability to download official pre-built binaries
- `libzmq3-dev` (or equivalent) if building Bitcoin Core from source
  with ZMQ support

## 1. Install Bitcoin Core

**Use an official, stable, tagged release — not a self-built dev
snapshot.** This project initially hit a hard-to-diagnose failure
(`node backend does not support taproot`) traced to an unstable
pre-release build; a verified stable release avoids this entirely.

```bash
wget https://bitcoincore.org/bin/bitcoin-core-28.1/bitcoin-28.1-x86_64-linux-gnu.tar.gz
wget https://bitcoincore.org/bin/bitcoin-core-28.1/SHA256SUMS
sha256sum --ignore-missing --check SHA256SUMS   # must say "OK" before proceeding
tar -xzf bitcoin-28.1-x86_64-linux-gnu.tar.gz
sudo cp bitcoin-28.1/bin/bitcoind /usr/local/bin/bitcoind
sudo cp bitcoin-28.1/bin/bitcoin-cli /usr/local/bin/bitcoin-cli
```

Verify: `bitcoind --version` should show a real release version (e.g.
`v28.1.0`), not a `.99`-suffixed dev build.

## 2. Start bitcoind in regtest with ZMQ enabled

LND's `bitcoind` backend requires ZMQ block/transaction notifications
— this is not optional.

```bash
bitcoind -regtest -daemon -txindex \
  -rpcuser=kinga -rpcpassword=kinga_regtest_dev \
  -fallbackfee=0.0002 \
  -zmqpubrawblock=tcp://127.0.0.1:28332 \
  -zmqpubrawtx=tcp://127.0.0.1:28333

bitcoin-cli -regtest -rpcuser=kinga -rpcpassword=kinga_regtest_dev createwallet "kinga_regtest"
bitcoin-cli -regtest -rpcuser=kinga -rpcpassword=kinga_regtest_dev -generate 101
```

Confirm: `bitcoin-cli -regtest -rpcuser=kinga -rpcpassword=kinga_regtest_dev getzmqnotifications` should list both `pubrawblock` and `pubrawtx` endpoints.

## 3. Install LND

```bash
git clone https://github.com/lightningnetwork/lnd.git
cd lnd
git checkout $(git describe --tags $(git rev-list --tags --max-count=1))
make install
```

Ensure `$(go env GOPATH)/bin` is on your `PATH`.

## 4. Configure and start the main node

`~/.lnd/lnd.conf`:

```ini
[Application Options]
debuglevel=info
maxpendingchannels=10
accept-keysend=true   # lets this node receive a share the guardian releases back

[Bitcoin]
bitcoin.regtest=1
bitcoin.node=bitcoind

[Bitcoind]
bitcoind.rpchost=127.0.0.1
bitcoind.rpcuser=kinga
bitcoind.rpcpass=kinga_regtest_dev
bitcoind.zmqpubrawblock=tcp://127.0.0.1:28332
bitcoind.zmqpubrawtx=tcp://127.0.0.1:28333
```

```bash
lnd   # leave running in its own terminal
lncli --network=regtest create   # first time only; set a wallet password
```

## 5. Configure and start the guardian (second) node

A second node is required to test real payment routing — sending to
yourself doesn't exercise the actual network path. It needs its own
data directory and non-colliding ports, and **must** accept
spontaneous (keysend) payments, which LND does not do by default.

`~/.lnd-guardian/lnd.conf`:

```ini
[Application Options]
debuglevel=info
maxpendingchannels=10
listen=127.0.0.1:10012
rpclisten=127.0.0.1:10010
restlisten=127.0.0.1:8081
accept-keysend=true

[Bitcoin]
bitcoin.regtest=1
bitcoin.node=bitcoind

[Bitcoind]
bitcoind.rpchost=127.0.0.1
bitcoind.rpcuser=kinga
bitcoind.rpcpass=kinga_regtest_dev
bitcoind.zmqpubrawblock=tcp://127.0.0.1:28332
bitcoind.zmqpubrawtx=tcp://127.0.0.1:28333
```

`accept-keysend=true` must be under `[Application Options]` — LND's
config parser is section-scoped, and placing it elsewhere fails
silently or is rejected outright depending on placement.

```bash
lnd --lnddir=~/.lnd-guardian --configfile=~/.lnd-guardian/lnd.conf   # own terminal
lncli --network=regtest --rpcserver=localhost:10010 --lnddir=~/.lnd-guardian create
```

## 6. Peer the two nodes and open a channel

```bash
# Get the guardian's pubkey
lncli --network=regtest --rpcserver=localhost:10010 --lnddir=~/.lnd-guardian getinfo

# From the main node, connect to it
lncli --network=regtest connect <guardian_pubkey>@127.0.0.1:10012

# Fund the main node
lncli --network=regtest newaddress p2wkh
bitcoin-cli -regtest -rpcuser=kinga -rpcpassword=kinga_regtest_dev -rpcwallet=kinga_regtest sendtoaddress <address> 1
bitcoin-cli -regtest -rpcuser=kinga -rpcpassword=kinga_regtest_dev -rpcwallet=kinga_regtest -generate 6

# Open a channel
lncli --network=regtest openchannel --node_key=<guardian_pubkey> --local_amt=5000000
bitcoin-cli -regtest -rpcuser=kinga -rpcpassword=kinga_regtest_dev -rpcwallet=kinga_regtest -generate 6
```

Confirm on both sides: `lncli --network=regtest listchannels` should
show `"active": true`.

## 7. Run the live tests

```bash
cd ~/projects/kinga
go test ./internal/keysend/... -v
go test ./internal/integration/... -v
```

## Common issues

- **`connection refused` on either RPC port** — one of the two `lnd`
  processes isn't running or was closed; restart and unlock it
  (`lncli ... unlock`).
- **`synced_to_chain: false` right after a restart** — normal
  transiently; wait a few seconds or mine one more block.
- **`FAILURE_REASON_INCORRECT_PAYMENT_DETAILS`** — the receiving node
  is missing `accept-keysend=true` in the correct config section.
- **`No wallet is loaded` when mining after a restart** — `bitcoind` does not
  reload wallets on its own: `bitcoin-cli -regtest loadwallet <name>`, then
  mine one block so both LND nodes sync.
- **`FAILURE_REASON_INSUFFICIENT_BALANCE` on a funded channel** — the nodes
  are not synced yet, so the channel is inactive; mine one block and check
  `listchannels` shows `"active": true`.
- **`node backend does not support taproot`** — your `bitcoind` build
  is not a real stable release; reinstall per step 1.
  