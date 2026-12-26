# Commands

For an existing dual-profile wallet, switch the receiving/spending branch with
`atho-wallet select-profile lattice|hash --wallet <path> --wallet-password-stdin`.
This offline-capable command preserves independent counters and saves wallet
file V1; it does not move funds between profiles.

This page is for power users. The quick launcher flow stays in the main [README](../README.md).

Examples cover every network mode. Use testnet or regnet for evaluation.

## Copy-Paste Setup

Run commands from the repository root. For wallet examples, initialize these
values once in the current terminal. The password prompt does not write the
password to shell history:

```bash
export ATHO_NETWORK=testnet
export ATHO_WALLET_FILE="$HOME/atho-testnet-wallet.datafile"
read -rsp 'Wallet password: ' ATHO_WALLET_PASSWORD
printf '\n'
export ATHO_WALLET_PASSWORD
```

Examples that need an address or raw hex assign a quoted variable first.
Replace only the value inside quotes. Clear wallet password material when done:

```bash
unset ATHO_WALLET_PASSWORD
```

## Install Dependencies

Checks that Rust, Cargo, and Python are available.

```bash
rustc --version
cargo --version
python3 --version
```

Expected result: each command prints a version.

Common error: `command not found` means the tool is not installed or is not on `PATH`.

## Build

Builds the main workspace binaries.

```bash
cargo build
```

Expected result: Cargo finishes successfully and creates binaries under `target/debug/`.

Build release-grade headless binaries:

```bash
cargo build --release -p atho-node -p atho-wallet
```

Build GPU-enabled release binaries for node, miner, wallet, and desktop client:

```bash
cargo build --release -p atho-node -p atho-wallet -p atho-qt --features gpu-native
```

## Launch Mainnet

Starts the desktop client with a managed local mainnet node.

```bash
python3 run/runmainnet.py
```

Expected result: the launcher builds missing binaries, prepares runtime directories, and opens `atho-qt`.

## Launch Testnet

Starts the desktop client with a managed local testnet node.

```bash
python3 run/runtestnet.py
```

Expected result: the launcher builds missing binaries, prepares runtime directories, and opens `atho-qt`.

## Launch Regnet

Atho uses `regnet` as the local deterministic test network.

```bash
python3 run/runregnet.py
```

Expected result: a local node starts without public mainnet or public testnet bootstrap peers.

Run a direct regnet node:

```bash
cargo run -p atho-node --bin athod -- --network regnet --data-dir /tmp/atho-regnet
```

Show all launcher options, including rebuild, custom data directory, dry-run,
and local-chain reset controls:

```bash
python3 run/runtestnet.py --help
```

## Run Node

Starts a mainnet node with local RPC and public P2P.

```bash
cargo run -p atho-node --bin athod -- --network mainnet
```

Expected result: the node prints its network, RPC address, height, sync state, and peer status.

Common error: if the RPC port is already in use, stop the old node or set `ATHO_RPC_ADDR`.

Run a standalone node with wallet runtime disabled:

```bash
ATHO_WALLET_ENABLED=0 cargo run -p atho-node --bin athod -- --network testnet
```

Expected result: the node starts normally without requiring the desktop wallet.

Check a running testnet node from another terminal:

```bash
cargo run -p atho-node --bin athod -- status --network testnet
```

## Desktop Background Node Operations

Enable **Settings > Client > Keep local node running after closing Atho**
before closing the desktop window, including with its normal close button. The
managed node continues P2P sync, relay, RPC, and API operation. The wallet UI
closes with the desktop process. If **Mine Loop** is active, the GUI hands it
to a detached `atho-mine` process using the selected network, RPC endpoint,
backend, thread count, and current reward address. **Mine Once** is not turned
into a background loop. Reopen the same network to inspect it, then use **Stop
Miner** or clear **Loop blocks** to stop it.

Show node and synchronization status:

```bash
cargo run -p atho-node --bin athod -- status --network testnet
```

If your shell exports `ATHO_RPC_ADDR`, it must identify that network's node.
Clear stale overrides with `unset ATHO_RPC_ADDR ATHO_NETWORK`, or pass the
matching `--network` and `--rpc-addr` values explicitly.

Show detailed RPC status:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet getstatus
```

Show the latest 250 activity records:

```bash
cargo run -p atho-node --bin athod -- logs --network testnet --lines 250
```

Follow only P2P activity until `Ctrl+C`:

```bash
cargo run -p atho-node --bin athod -- logs \
  --network testnet --component p2p --follow
```

Use `--component athod`, `atho-qt`, `api`, `chain`, `mempool`, `miner`, or
`notify` for an exact component filter. Add `--raw` for pipe-delimited output
suited to local scripts. The reader accepts at most 250 recent records and
reads a bounded tail instead of loading the complete file. Normal logging is
event-driven; set `ATHO_TRACE_LOGS=1` only while investigating routine
templates, transaction admission, sync metrics, or P2P messages.

Check the default local HTTP API:

```bash
curl --fail --silent --show-error http://127.0.0.1:8080/api/v1/health
```

Cleanly stop the background node:

```bash
cargo run -p atho-node --bin atho-cli -- \
  --network testnet --confirm stop
```

Release binaries provide the same operations without Cargo:

```bash
target/release/athod status --network testnet
target/release/athod logs --network testnet --lines 250
target/release/athod logs --network testnet --component p2p --follow
target/release/atho-cli --network testnet getstatus
target/release/atho-cli --network testnet --confirm stop
```

For a custom desktop data directory, give `athod status` the same path so it
can load the matching config and RPC cookie:

```bash
cargo run -p atho-node --bin athod -- status \
  --network testnet --data-dir "$HOME/.local/share/Atho-testnet"

cargo run -p atho-node --bin athod -- logs \
  --network testnet --data-dir "$HOME/.local/share/Atho-testnet" --lines 250
```

Use the configured API port instead of `8080` when it was changed. Reopening
`run/runtestnet.py`, `run/runregnet.py`, or the matching mainnet launcher
reattaches the GUI to a healthy background node when the preference remains
enabled. The desktop **Node Window > Logs** tab can filter, refresh, copy, open
the log folder, or launch the same live terminal view. **Node Window >
Notifications** lists the newest 100 major events in a compact table. Alert
choices apply immediately to the GUI, detached node, and standalone miner.
Click a block or transaction row to run its read-only details command in the
Console.

Verify genesis and runtime wiring without starting the long-running node:

```bash
cargo run -p atho-node --bin athod -- verify --network testnet
```

Check canonical history from a running node without loading all block bodies:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet verifychain
cargo run -p atho-node --bin atho-cli -- --network testnet verifychain 0 0
cargo run -p atho-node --bin atho-cli -- --network testnet verifychain 1 128
```

The default checks the six most recent retained block bodies. Checklevel `0`
checks headers, parent links, timestamps, difficulty, proof of work, and
chainwork; it works across pruned history. Checklevel `1` additionally checks
retained block bodies, commitments, transaction shape/fees, and profile-specific
signatures, but **does not** replay UTXO spends, fees, or historical adaptive
limits. A request spanning pruned bodies fails rather than silently skipping
them. `nblocks=0` requests the entire available chain.

On an archival node, `verifychain 3 0` explicitly replays full contextual
validation from genesis, including UTXOs and adaptive limits. It streams one
block body at a time and keeps replay UTXOs in a disposable LMDB directory
beside the network database under the configured data root. Memory is bounded
by the active block's inputs and header context, but operators must budget disk
space for another UTXO set.
At completion it compares the replayed UTXOs against the node's live set and
fails if they differ.

The scratch directory is removed on normal completion or an ordinary error;
after a hard crash, an orphaned `atho-verifychain-*` directory may need manual
cleanup. A partial-window level-3 request fails because it lacks a trusted
UTXO state at the window start. Pruned nodes cannot run level 3 from genesis.

## Run Miner

Runs the standalone miner against the selected node RPC endpoint.

```bash
REWARD_ADDRESS='paste-a-testnet-address-here'
cargo run -p atho-node --bin atho-mine -- \
  --network testnet --reward-address "$REWARD_ADDRESS" --loop
```

Expected result: the miner updates the node's runtime reward address, requests block templates, solves blocks, and submits them over RPC.

To rotate headless payouts fairly, provide a comma-separated list:

```bash
REWARD_ADDRESSES='first-testnet-address,second-testnet-address,third-testnet-address'
cargo run -p atho-node --bin atho-mine -- \
  --network testnet --reward-addresses "$REWARD_ADDRESSES" --loop
```

Every entry must be a unique address for the selected network. Rotation advances
only after an accepted block and wraps after every address has received one
coinbase; failed and stale rounds retry the current address.

Common error: `node_not_synced` or unsafe mining status means the node needs to finish sync first.

## Run Standalone Wallet

Run the [Copy-Paste Setup](#copy-paste-setup) block first. Operational systems
should supply `ATHO_WALLET_PASSWORD` from a secret manager instead of an
interactive shell.

Creates an encrypted wallet datafile without the GUI:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  create "$ATHO_NETWORK" --out "$ATHO_WALLET_FILE" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Restores an encrypted wallet without placing the mnemonic in shell history:

```bash
read -rsp 'Mnemonic phrase: ' ATHO_MNEMONIC
printf '\n'
cargo run -p atho-wallet --bin atho-wallet -- \
  restore "$ATHO_NETWORK" --out "$ATHO_WALLET_FILE" \
  --phrase "$ATHO_MNEMONIC" \
  --wallet-password-env ATHO_WALLET_PASSWORD
unset ATHO_MNEMONIC
```

Copies the complete encrypted wallet state to a selected backup path. The
backup keeps the existing password and is authenticated before the command
reports success:

```bash
ATHO_WALLET_BACKUP="$HOME/atho-wallet-backup.datafile"
cargo run -p atho-wallet --bin atho-wallet -- \
  backupwallet --wallet "$ATHO_WALLET_FILE" --out "$ATHO_WALLET_BACKUP" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

On success, `wallet_path` is the absolute saved destination and `wallet_bytes`
is the verified file size. The command refuses plaintext sources and existing
destinations, and it never reports success unless the destination is a visible
regular file.

In the desktop client, **Security & Backup > Export Encrypted Wallet Backup**
uses the current wallet password by default. An optional checkbox allows a
different backup password. Names without an extension receive `.backup`; the
completion notice shows the exact path and can open its containing folder.

Verifies an encrypted backup without installing it or exposing its mnemonic:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  verify-backup --wallet "$ATHO_WALLET_BACKUP" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Restores that authenticated file to a new managed path. Existing destinations
are never overwritten:

```bash
ATHO_RESTORED_WALLET="$HOME/atho-restored-wallet.datafile"
cargo run -p atho-wallet --bin atho-wallet -- \
  restorewallet --backup "$ATHO_WALLET_BACKUP" --out "$ATHO_RESTORED_WALLET" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

The restored file remains encrypted with the backup's existing password.
Keep the password separately; neither a backup nor its password replaces the
mnemonic as the independent disaster-recovery path.

Inspects that wallet in a bitcoin-style way:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  getwalletinfo --wallet "$ATHO_WALLET_FILE" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Issues a receive address:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  getnewaddress --wallet "$ATHO_WALLET_FILE" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Issues a change address:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  getrawchangeaddress --wallet "$ATHO_WALLET_FILE" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Lists generated wallet-owned receive addresses:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  listaddresses --wallet "$ATHO_WALLET_FILE" \
  --generated --kind receive --count 10 \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Queries the wallet balance through local RPC:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  getbalance --network "$ATHO_NETWORK" --cookie-auth \
  --wallet "$ATHO_WALLET_FILE" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Lists spendable wallet-owned UTXOs:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  listunspent --network "$ATHO_NETWORK" --cookie-auth \
  --wallet "$ATHO_WALLET_FILE" --discovery-limit 0 \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Builds and broadcasts a headless wallet send:

```bash
RECIPIENT_ADDRESS='paste-a-testnet-address-here'
cargo run -p atho-wallet --bin atho-wallet -- \
  send --network "$ATHO_NETWORK" --cookie-auth \
  --wallet "$ATHO_WALLET_FILE" \
  --address "$RECIPIENT_ADDRESS" --amount 1.25000000 \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

The wallet always pays the required consensus fee floor of `max(600 atoms, 1
atom per raw Lattice byte or virtual Hash byte)`. Add `--tip-rate N` only when you want extra
priority above that floor.

Builds the same transaction without broadcasting it:

```bash
RECIPIENT_ADDRESS='paste-a-testnet-address-here'
cargo run -p atho-wallet --bin atho-wallet -- \
  send --network "$ATHO_NETWORK" --cookie-auth \
  --wallet "$ATHO_WALLET_FILE" \
  --address "$RECIPIENT_ADDRESS" --amount 1.25000000 --dry-run \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Sends to more than one recipient from the headless wallet:

```bash
RECIPIENT_A='paste-the-first-testnet-address-here'
RECIPIENT_B='paste-the-second-testnet-address-here'
cargo run -p atho-wallet --bin atho-wallet -- \
  sendmany --network "$ATHO_NETWORK" --cookie-auth \
  --wallet "$ATHO_WALLET_FILE" \
  --recipient "$RECIPIENT_A=1.25000000" \
  --recipient "$RECIPIENT_B=0.50000000" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

### Offline PSAT Commands

The complete security model and desktop walkthrough are in
[Offline Transactions And PSAT](offline-transactions.md).

Prepare an unsigned PSAT on an online, synchronized coordinator:

```bash
RECIPIENT_ADDRESS='paste-a-testnet-address-here'
UNSIGNED_PSAT="$HOME/unsigned-payment.psat"
cargo run -p atho-wallet --bin atho-wallet -- \
  create-psat --network "$ATHO_NETWORK" --cookie-auth \
  --wallet "$ATHO_WALLET_FILE" \
  --address "$RECIPIENT_ADDRESS" --amount 1.25000000 \
  --out "$UNSIGNED_PSAT" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

If the single-recipient payment exceeds transaction limits, `create-psat`
uses the existing split planner and writes numbered files such as
`unsigned-payment-part-01-of-03.psat`. Every part must be reviewed, signed, and
broadcast independently.

Inspect a PSAT without contacting RPC:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  analyze-psat --offline --input "$UNSIGNED_PSAT"
```

Sign to a new file on the offline machine:

```bash
SIGNED_PSAT="$HOME/signed-payment.psat"
cargo run -p atho-wallet --bin atho-wallet -- \
  sign-psat --offline --wallet "$ATHO_WALLET_FILE" \
  --input "$UNSIGNED_PSAT" --out "$SIGNED_PSAT" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

The same command can sign without `--offline`, but it prints a network-enabled
wallet warning. The desktop presents an equivalent confirmation dialog. Use
the offline form for production or high-value signing.

Combine non-conflicting input signature groups from separate signers:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  combine-psat --offline \
  --input signer-a.psat --input signer-b.psat --out combined.psat
```

Finalize fee and size policy and print the complete raw transaction without RPC:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  finalize-psat --offline --input "$SIGNED_PSAT"
```

Validate, finalize fee and size policy, and broadcast through the online node:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  broadcast-psat --input "$SIGNED_PSAT" \
  --network "$ATHO_NETWORK" --cookie-auth
```

`--offline` permits local wallet and file operations but rejects `balance`,
`list-utxos`, `send`, `create-psat`, `broadcast-psat`, and their aliases because
those commands can contact node RPC.

Shows the mnemonic explicitly:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  dumpmnemonic --wallet "$ATHO_WALLET_FILE" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Signs a message proof with one wallet-owned address:

```bash
SIGNING_ADDRESS='paste-a-wallet-owned-testnet-address-here'
cargo run -p atho-wallet --bin atho-wallet -- \
  signmessage --wallet "$ATHO_WALLET_FILE" \
  --address "$SIGNING_ADDRESS" --message "Atho operator proof" \
  --out "$HOME/atho-proof.txt" \
  --wallet-password-env ATHO_WALLET_PASSWORD
```

Verifies that proof:

```bash
cargo run -p atho-wallet --bin atho-wallet -- verifymessage --proof-file "$HOME/atho-proof.txt"
```

Inspects wallet-file metadata without unlocking it:

```bash
cargo run -p atho-wallet --bin atho-wallet -- inspect "$ATHO_WALLET_FILE"
```

Expected result: the wallet utility can create, restore, inspect, and advance wallet-owned receive or change addresses entirely from the command line.

Headless wallet notes:

- `--cookie-auth` is the preferred local operator mode when the node writes a `.cookie` file.
- `--discovery-limit 0` scans only addresses already recorded in the wallet datafile.
- Increase `--discovery-limit` for restored wallets that need a wider preview-gap search.
- `--change-address` lets an operator force change to a specific same-network address they control.

Reserve a batch of receive addresses for an offline wallet or rotating invoice
system. The wallet state is saved before the command returns, so back up the
updated encrypted datafile afterward:

```bash
cargo run -p atho-wallet --bin atho-wallet -- \
  getnewaddress --wallet "$ATHO_WALLET_FILE" --count 100 \
  --wallet-password-env ATHO_WALLET_PASSWORD \
  > "$HOME/atho-public-receive-addresses.txt" && \
chmod 400 "$HOME/atho-public-receive-addresses.txt"
```

The desktop **Options > Advanced Wallet > Export Offline Receive Addresses**
workflow is safer for large batches because it adds progress, recovery-window
warnings, explicit start/end markers, a SHA3-256 checksum, and read-only output.
The exported addresses are public data, not a wallet backup. Preserve the
updated encrypted wallet and ensure mnemonic recovery scans through the highest
reserved index.

## Inspect Addresses

Inspects any Atho address for network and digest details:

```bash
ADDRESS='paste-an-atho-address-here'
cargo run -p atho-wallet --bin atho-address -- inspect "$ADDRESS"
```

Generates deterministic addresses from a mnemonic without placing the phrase
in shell history:

```bash
read -rsp 'Mnemonic phrase: ' ATHO_MNEMONIC
printf '\n'
cargo run -p atho-wallet --bin atho-address -- \
  generate prunetest --phrase "$ATHO_MNEMONIC" --count 3
unset ATHO_MNEMONIC
```

## Run Wallet

Starts the desktop wallet directly.

```bash
cargo run -p atho-qt --bin atho-qt -- --network mainnet --local-node
```

Expected result: the wallet opens and starts or connects to a managed local node.

Starts the desktop wallet as an offline signer without starting a node or
polling RPC:

```bash
cargo run -p atho-qt --bin atho-qt -- --network testnet --offline
```

`--offline` cannot be combined with `--local-node` or `--rpc-addr`. The same
mode can be selected during onboarding, but command-line startup provides the
stronger guarantee that Atho never initializes an online backend during that
session.

## Run CLI

Runs a local RPC command.

Use `--cookie-auth` when the local node requires cookie authentication. Avoid
putting RPC passwords directly in command history.

Discover all registered RPC commands or inspect one command/group:

```bash
cargo run -p atho-node --bin atho-cli -- --help
cargo run -p atho-node --bin atho-cli -- help
cargo run -p atho-node --bin atho-cli -- help getblocktemplate
cargo run -p atho-node --bin atho-cli -- help mining
```

```bash
cargo run -p atho-node --bin atho-cli -- --network mainnet getstatus
```

Get the 15.875 million ATHO soft-cap milestone, permanent-tail
status, and live annualized emission and inflation snapshot:

```bash
cargo run -p atho-node --bin atho-cli -- --network mainnet getinflationinfo
curl http://127.0.0.1:8080/api/v1/inflation
```

Look up error codes:

```bash
cargo run -p atho-node --bin atho-cli -- --network mainnet geterrorcodes ATHO-DB-009
```

Get lightweight mempool fee guidance for a 590-vbyte transaction:

```bash
cargo run -p atho-node --bin atho-cli -- --network mainnet getmempoolfeeestimate 590
```

Set a mining reward address on a running node:

```bash
REWARD_ADDRESS='paste-a-testnet-address-here'
cargo run -p atho-node --bin atho-cli -- \
  --network testnet setminingrewardaddress "$REWARD_ADDRESS"
```

Get the current candidate block template:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet getblocktemplate
```

Get the lighter mining template summary:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet gettemplateinfo
```

Get node mining readiness and sync state:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet getmininginfo
```

Inspect reorg counters, settlement readiness, and the durable event history:

```bash
cargo run -p atho-node --bin atho-cli -- --network mainnet getreorginfo
cargo run -p atho-node --bin atho-cli -- --network mainnet getreorghistory 20
TIP_HASH='paste-the-last-canonical-tip-hash-here'
cargo run -p atho-node --bin atho-cli -- \
  --network mainnet getchainchanges 0 100 "$TIP_HASH"
TXID='paste-a-transaction-id-here'
cargo run -p atho-node --bin atho-cli -- \
  --network mainnet gettxspendingprevout "$TXID" 0
cargo run -p atho-node --bin atho-cli -- \
  --network mainnet getsettlementassurance "$TXID" "$EXPOSURE_ATOMS"
cargo run -p atho-node --bin atho-cli -- \
  --network mainnet getsettlementevidence 20
cargo run -p atho-node --bin atho-cli -- \
  --network mainnet --confirm acknowledgereorg 4
```

`acknowledgereorg` records operator review but does not bypass the required 20
clean blocks. Automated settlement is safe only after both gates clear.
The optional fast-assurance result is separate, disabled by default, and never
reports consensus finality. See [Settlement Assurance](settlement-assurance.md).

After an initial canonical snapshot, persist `next_after_sequence` and
`applied_tip.hash` from `getchainchanges`. Send both on the next poll, process
all pages while `has_more` is true, and rescan canonical state whenever the
response sets `gap_detected`, `feed_continuous_from_known_tip=false`, or
`rescan_required=true`. Clear projected unconfirmed transactions when the feed
returns `mempool_reset`; the in-memory mempool starts empty after a process
restart. The feed retains 4,096 changes.

An exchange must store that cursor and applied tip atomically with its deposit
ledger and deduplicate deposits by transaction ID plus output index. See
[Exchange Integration](exchange-integration.md); the command examples are node
and wallet primitives, not a complete custodial accounting service.

Add a manually chosen peer by DNS name, IPv4 address, or bracketed IPv6
address, then inspect the configured set and outbound diversity:

```bash
PEER='node.example.org:56000'
cargo run -p atho-node --bin atho-cli -- \
  --network mainnet addnode "$PEER" add
cargo run -p atho-node --bin atho-cli -- --network mainnet getaddednodeinfo
cargo run -p atho-node --bin atho-cli -- --network mainnet getnetworkinfo
```

`add` retains the peer in the node's manual set for the current process;
`onetry` requests one connection attempt without retaining it. Set the
comma-separated `ATHO_P2P_PEERS` environment variable before startup when the
same explicit DNS names, IPv4 addresses, or bracketed IPv6 addresses must be
used after every restart. This startup list replaces normal seed bootstrap, so
include enough independent peers for recovery. Multiple names resolving to one
host do not provide independent topology.

`getnetworkinfo` includes outbound IPv4 `/16`, IPv6 `/32`, and hostname group
diversity, address-family count, and manual-peer count. `getmininginfo` includes
the rolling coinbase-destination concentration heuristic and its
rotating-address caveat.

Submit a canonical raw block header:

```bash
RAW_HEADER_HEX='paste-canonical-header-hex-here'
cargo run -p atho-node --bin atho-cli -- \
  --network testnet submitheader "$RAW_HEADER_HEX"
```

Submit a solved canonical raw block:

```bash
RAW_BLOCK_HEX='paste-canonical-block-hex-here'
cargo run -p atho-node --bin atho-cli -- \
  --network testnet submitblock "$RAW_BLOCK_HEX"
```

Enable the local HTTP mining/operator routes in terminal 1:

```bash
ATHO_API_MINING_ENABLED=1 cargo run -p atho-node --bin athod -- --network testnet
```

Query them from terminal 2:

```bash
curl http://127.0.0.1:8080/api/v1/mining/info
curl http://127.0.0.1:8080/api/v1/mining/template/summary
curl http://127.0.0.1:8080/api/v1/metrics
```

Submit a solved block over HTTP:

```bash
RAW_BLOCK_HEX='paste-canonical-block-hex-here'
curl -X POST http://127.0.0.1:8080/api/v1/mining/submitblock \
  -H 'Content-Type: application/json' \
  -d "{\"raw_block_hex\":\"$RAW_BLOCK_HEX\"}"
```

Expected result: JSON or pretty output describing the command result.

## Audit An Archived Block

Run a read-only forensic replay from the compiled network genesis through one
canonical archived block:

```bash
cargo run -p atho-node --bin atho-block-audit -- \
  --network testnet --height 11348 --data-dir "$HOME/.local/share/Atho"
```

The command independently tracks UTXO value flow while normal consensus replay
checks signatures, fee validation, maturity, fees, reward, parent
linkage, timestamp, target, proof of work, commitments, and adaptive size
limits. It also decodes and re-encodes the archived bytes and recomputes block
base size, raw size, weight, and vbytes. It is read-only and exits nonzero if
any audited invariant fails.

Audit the complete canonical target and timestamp history without replaying
transaction bodies:

```bash
cargo run -p atho-node --bin atho-block-audit -- \
  --network testnet --difficulty-history --data-dir "$HOME/.local/share/Atho"
```

The JSON report includes every height, spacing, target, scaled difficulty,
target-transition mismatch, out-of-bounds target, and invalid proof-of-work
height. It works with pruned block bodies because canonical header metadata is
retained.

## Run Tests

Runs the launcher tests and main Rust package tests.

```bash
python3 -m unittest discover -s tests -v
cargo test -p atho-errors -p atho-core -p atho-crypto -p atho-storage -p atho-p2p -p atho-rpc -p atho-wallet -p atho-node
```

Expected result: all tests pass.

## Clean Local Data

Wipes chain/runtime data for a selected data directory while preserving wallets.

```bash
ATHO_DATA_DIR="${ATHO_DATA_DIR:-$HOME/.local/share/Atho}"
cargo run -p atho-node --bin athod -- wipe --network mainnet --data-dir "$ATHO_DATA_DIR" --all
```

Expected result: `wiped <path>`.

Common error: the command refuses to wipe while a live local node for the same network is running. Stop the node first.

Do not add `--include-wallets` unless you intentionally want to delete every
wallet under the selected wallet directory. Normal wipes and `athod dev reset`
preserve wallets. For a single desktop wallet, use the password-authenticated
**Delete** action under **Settings > Wallet > Known Wallets**.

## Authenticated PSAT Hardware Signing

```bash
atho-wallet create-psat --wallet wallet.datafile --address ADDRESS --amount 1.0 --out unsigned.psat
atho-wallet hardware-request --input unsigned.psat --out request.ahwr
atho-wallet hardware-sign --offline --wallet wallet.datafile \
  --input request.ahwr --out response.ahws \
  --approve-txid REVIEWED_TXID --wallet-password-stdin
atho-wallet hardware-apply --request request.ahwr --response response.ahws --out signed.psat
atho-wallet broadcast-psat --input signed.psat
```

Convert a request or response to ordered QR frames and back:

```bash
atho-wallet hardware-qr-export --input request.ahwr --out request.qr.txt
atho-wallet hardware-qr-import --kind request --input request.qr.txt --out scanned.ahwr
```

## Audited Snapshot Reports

See [Validated Snapshot Release Process](snapshot-release.md). Core commands:

```bash
atho-snapshot export --network testnet --data-dir DATA_DIR \
  --out checkpoint.snapshot --report operator-one.json \
  --operator "operator one" --archive-confirmed
atho-snapshot inspect --input checkpoint.snapshot \
  --operator "operator two" --report operator-two.json
atho-snapshot compare --report operator-one.json --report operator-two.json
```

## Encrypted Mining Pool

See [Mining Pool Gateway](mining-pools.md). Keep the node RPC listener local;
miners connect to the separately encrypted pool listener.

```bash
atho-pool serve --network testnet --pool-id pool-operator-a \
  --listen 0.0.0.0:29951 \
  --rpc-addr 127.0.0.1:19850 --token-file ./pool-master.secret \
  --share-leading-zero-bits 12 --ledger ./pool-ledger.json

atho-pool identity --network testnet
atho-pool credential --worker company.rig-01 \
  --token-file ./pool-master.secret > company.rig-01.token

atho-pool mine --network testnet --worker company.rig-01 \
  --token-file ./company.rig-01.token \
  --pool primary.example:29951 --server-id PRIMARY_FALCON_ID \
  --pool failover.example:29951 --server-id FAILOVER_FALCON_ID
```

Create a separate independent observer key and sign a canonical view:

```bash
atho-observer init --network testnet --observer-id observer-a \
  --network-group operator-a --identity ./observer-a.json
atho-observer sign --network testnet --identity ./observer-a.json \
  --txid "$TXID" --block-height "$BLOCK_HEIGHT" --block-hash "$BLOCK_HASH" \
  --tip-height "$TIP_HEIGHT" --tip-hash "$TIP_HASH" --chainwork "$CHAINWORK" \
  > observer-report.json
atho-cli --network testnet submitobserverreport "$(cat observer-report.json)"
```
