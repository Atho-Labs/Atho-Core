# Setup

This guide starts from a clean machine and gets Atho running either with the desktop client and a managed local node or through the standalone headless node/miner/wallet tools.

Atho is experimental software. Choose mainnet, testnet or regnet with the
launchers below; testnet and regnet are available for evaluation.

## Requirements

- Rust and Cargo from the stable toolchain
- Git and `curl` for source checkout and `rustup`
- Python 3 for `run/runmainnet.py`, `run/runtestnet.py`, and `run/runregnet.py`
- A C/C++ toolchain for native builds
- Optional OpenCL headers/runtime for GPU mining builds

Debian or Ubuntu base prerequisites:

```bash
sudo apt-get update
sudo apt-get install -y build-essential ca-certificates curl git pkg-config python3
```

macOS command-line toolchain:

```bash
xcode-select --install
```

The command blocks in this repository use Bash. On Windows, use WSL or the
equivalent PowerShell commands with the Rust MSVC toolchain, Git, and Python 3.
Cross-OS release validation is still listed as a production blocker.

Check the required tools:

```bash
git --version
curl --version
rustc --version
cargo --version
python3 --version
cc --version
```

If Rust is missing, install it with `rustup`:

```bash
curl https://sh.rustup.rs -sSf | sh
source "$HOME/.cargo/env"
```

## Clone

```bash
git clone https://github.com/Atho-Labs/Atho-Core.git
cd Atho-Core
```

## Build

Quick build:

```bash
cargo build
```

Release, headless, and GPU-enabled build variants are in
[Commands](commands.md).

On Linux, a new node automatically selects conservative memory, database-reader,
and peer limits when the machine has at most 8 GiB of RAM or two CPU cores.
Saved operator settings and environment variables always override these
first-run defaults. The desktop Settings → Node screen also offers editable
Lightweight, Balanced, and High throughput presets. The launcher separately
limits build parallelism on low-memory machines.

## Launch

The public servers now run mainnet. Public testnet bootstraps and DNS seeds
have been retired; a private testnet needs its own explicit peers, for example
`ATHO_P2P_PEERS="your-private-node:9100"`. Do not use a mainnet bootstrap as a
testnet peer. The mainnet IP fallback list is in
`crates/atho-p2p/src/config.rs`; operator configuration can add independent peers.

Mainnet:

```bash
python3 run/runmainnet.py
```

Private testnet (configure your peers first):

```bash
python3 run/runtestnet.py
```

Local regnet:

```bash
python3 run/runregnet.py
```

Useful first check:

```bash
python3 run/runtestnet.py --dry-run
```

Launcher controls are available without editing a script:

```bash
python3 run/runtestnet.py --help
python3 run/runtestnet.py --rebuild
python3 run/runtestnet.py --data-dir "$HOME/.local/share/Atho-testnet"
```

Use `--no-build` to require existing current release binaries. Use
`--network-overrides-local` only when intentionally discarding local chain
databases before a fresh sync; wallet files are preserved.

The launcher prepares runtime directories named `db`, `logs`, `wallet`, `audit`, and `quarantine` under the selected data directory and then starts `atho-qt` in managed local-node mode.

To keep that local node syncing after closing the window, enable **Settings >
Client > Keep local node running after closing Atho**. Reopening the same
network reconnects to it. Wallet and key access close with the window. An
active **Mine Loop** continues in a detached `atho-mine` process with the
current reward address; reopen the client and use **Stop Miner** or clear
**Loop blocks** to stop it. **Mine Once** never becomes a background loop.

While the GUI is closed, use `athod status`, `athod logs`, `atho-cli
getstatus`, or the HTTP `/api/v1/health` route shown under **Verify It Works**
below. The desktop **Node Window > Logs** tab provides a 250-record viewer that
refreshes every seven seconds. **Node Window > Notifications** lists major
node, sync, peer, mining, block, and transaction events; click a block or
transaction to inspect it in the Console. Its compact table keeps the newest
100 events. **Desktop alerts** and category choices auto-save and apply to the
client, detached node, and standalone miner without restarting them.
Clean shutdown and release-binary examples are in
[Desktop Background Node Operations](commands.md#desktop-background-node-operations).

You can mine from the client after sync. Standalone mining and GPU instructions live in [Mining](mining.md). Direct node, CLI, and advanced commands live in [Commands](commands.md).

## Run A Node Directly

```bash
cargo run -p atho-node --bin athod -- --network testnet
```

Run a local regnet node:

```bash
cargo run -p atho-node --bin athod -- --network regnet --data-dir /tmp/atho-regnet
```

## Verify It Works

In another terminal, check status:

```bash
cargo run -p atho-node --bin athod -- status --network testnet
```

Check the HTTP API:

```bash
curl http://127.0.0.1:8080/api/v1/health
```

Check the command console:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet getstatus
cargo run -p atho-node --bin atho-cli -- --network testnet getinflationinfo
curl http://127.0.0.1:8080/api/v1/inflation
```

Enable the local mining/operator HTTP routes when you want template, solved
block, header-submit, or metrics access for pool-side tooling. Start the node
in terminal 1 with the flag from the outset, or stop the earlier node before
restarting it:

```bash
ATHO_API_MINING_ENABLED=1 cargo run -p atho-node --bin athod -- --network testnet
```

Then query it from terminal 2:

```bash
curl http://127.0.0.1:8080/api/v1/mining/info
curl http://127.0.0.1:8080/api/v1/metrics
```

## Headless Wallet And Miner Path

Create an encrypted wallet datafile without opening the GUI:

Read the password without storing it in shell history, then keep it available
to wallet subprocesses in this terminal:

```bash
read -rsp 'Wallet password: ' ATHO_WALLET_PASSWORD
printf '\n'
export ATHO_WALLET_PASSWORD
export ATHO_WALLET_FILE="$HOME/atho-testnet-wallet.datafile"
cargo run -p atho-wallet --bin atho-wallet -- \
  create testnet --out "$ATHO_WALLET_FILE" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Inspect the wallet and issue a reward or receive address from that wallet:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  getwalletinfo --wallet "$ATHO_WALLET_FILE" \
  --wallet-password-env ATHO_WALLET_PASSWORD
cargo run -p atho-wallet --bin atho-wallet -- \
  getnewaddress --wallet "$ATHO_WALLET_FILE" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

For a dedicated offline signer, copy the release binaries and encrypted wallet
backup to the isolated machine, then start the desktop client without a node:

```bash
cargo run -p atho-qt --bin atho-qt -- --network testnet --offline
```

Use **Send > Offline Transaction** to import, review, and sign `.psat` files.
The equivalent headless workflow is documented in
[Offline Transactions And PSAT](offline-transactions.md). Do not use the same
wallet concurrently on multiple online machines, and keep its password separate
from both removable media and cloud backups.

For a cold receive-only workflow, load the encrypted wallet, open **Options >
Advanced Wallet**, and use **Export Offline Receive Addresses**. The client
reserves the selected receive indexes, saves the updated encrypted wallet, and
writes a read-only public text list with numbered start/end markers and a
checksum. Increase the recovery window before exporting beyond it, and keep the
updated encrypted wallet backup with the address list.

In terminal 2, run a standalone node with wallet runtime disabled:

```bash
ATHO_WALLET_ENABLED=0 cargo run -p atho-node --bin athod -- --network testnet
```

In terminal 3, mine against that node:

```bash
REWARD_ADDRESS='paste-the-issued-testnet-address-here'
cargo run -p atho-node --bin atho-mine -- \
  --network testnet --reward-address "$REWARD_ADDRESS" --loop
```

The miner can push the reward address into the node over local RPC before requesting templates, so the desktop client is not required for reward-address setup. Balance, listunspent, send, address inspection, discovery, and message-signing examples are in [Commands](commands.md).

For multiple payout addresses, replace `--reward-address` with
`--reward-addresses "$REWARD_ADDRESSES"`, where the environment value is a
comma-separated same-network list. The miner validates the full list first and
advances once per accepted block, preserving the current entry across stale
work and retries.

When finished with wallet commands, return to terminal 1 and clear the
password:

```bash
unset ATHO_WALLET_PASSWORD
```

## Common Problems

- `cargo` is missing: install Rust with `rustup`.
- Port already in use: stop the old node or set `ATHO_RPC_ADDR` / `ATHO_P2P_ADDR`.
- Old chain data after a network update: stop the node and use the wipe command in [Commands](commands.md).
- API not responding: make sure `athod` is running and `ATHO_API_ENABLED` is not set to `false`.
