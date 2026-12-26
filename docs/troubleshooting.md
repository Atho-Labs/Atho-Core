# Troubleshooting

## Dependency Missing

Check the tools:

```bash
rustc --version
cargo --version
python3 --version
```

Install Rust, Cargo, or Python if any command is missing.

## Build Failure

Run the command again and read the first compiler error:

```bash
cargo build -p atho-node -p atho-qt
```

For GPU build failures, install OpenCL prerequisites or build without `--features gpu-native`.

## Port Already In Use

Default testnet ports are P2P `9100` and RPC `9110`.

Stop the old node, or override ports:

```bash
ATHO_RPC_ADDR=127.0.0.1:19110 ATHO_P2P_ADDR=0.0.0.0:19100 cargo run -p atho-node --bin athod -- --network testnet
```

## Database Locked

Only one node should use a data directory at a time. Stop the existing node or choose a different `--data-dir`.

## Legacy Pruned Database Recovery

If startup reports `legacy pruned chainstate lacks an authenticated UTXO
fingerprint` or `legacy unchecked undo records`, the old chainstate cannot be
made trustworthy by adding a checksum after the fact. Atho moves the old node
database into the network-specific quarantine directory, leaves wallet files
alone, writes a storage-recovery notice, and starts a fresh chainstate. Allow
the node to synchronize from genesis or use an independently audited snapshot;
do not copy old UTXOs or undo records into the new database. Keep the
quarantined copy until the replacement has synchronized and wallet balances
have been reviewed.

## Node Will Not Start

Verify genesis/runtime wiring:

```bash
cargo run -p atho-node --bin athod -- verify --network testnet
```

If local data is stale after a consensus or network update, resync while preserving wallets:

```bash
DATA_DIR="${ATHO_DATA_DIR:-$HOME/.local/share/Atho}"
cargo run -p atho-node --bin athod -- \
  wipe --network testnet --data-dir "$DATA_DIR" --all
```

Stop the node first. On macOS or Windows, substitute the configured
platform-specific data root.

## Peer Connection Issues

Check status:

```bash
cargo run -p atho-node --bin athod -- status --network testnet
```

If needed, add an explicit peer:

```bash
cargo run -p atho-node --bin athod -- --network testnet --peer 3.148.250.86:9100
```

`ATHO-P2P-022` means the remote peer did not advertise both full-block and
full-witness services. Upgrade or replace that peer; do not work around the
error by weakening witness requirements.

### Many peers disconnect and reconnect together

If several healthy peers become idle at nearly the same time and subsequent
attempts report DNS failure, `No route to host`, timeout, or connection reset,
investigate the local route, resolver, VPN, firewall, router, or provider. That
pattern is an availability event, not evidence that every remote peer became
malicious.

Current nodes allow 90 seconds of ready-session inbound silence. Availability
failures apply reconnect backoff but preserve peer quality and do not add a ban
score. A successful authenticated handshake clears that availability backoff.
Malformed protocol data, invalid remote identity proofs, and resource abuse
remain penalized. In logs, `outbound availability retry` is expected during an
outage; `peer health penalized` should name an actual protocol fault.

### Advertised endpoint is missing or stale

Run `athod status --network NETWORK` and inspect `advertise_mode`,
`advertised_endpoint`, `endpoint_source`, `endpoint_verified`, observer count,
and verification time. Advertisement defaults to `off`. Static public nodes
should use `explicit`; dynamic public nodes may opt into `auto`. Auto mode does
not publish a candidate until independent authenticated observations and
reachability checks reach quorum. See
[Inbound Connectivity](network-connectivity.md).

## Slow Initial Sync Or Repeated Bridge Requests

An occasional `requesting urgent bridge parent` entry is normal when an
out-of-order branch is genuinely missing an ancestor. It is not normal for the
message to repeat about every two seconds for consecutive heights while the
same peer repeatedly sends headers through the advertised tip. Alternating
`received headers` and `peer sync source quarantined` entries in that state are
also abnormal.

Current Launch V1 code bounds every block request to a response the peer can
fully serve, pipelines replacement batches as bodies arrive, and does not
reinterpret an empty response at the known header tip as a stale advertisement.
After a persisted reorg, the node reloads the difficulty and median-time
history required at the fork point. If header sync says complete while the
connected chain is behind and body work has gone idle, maintenance restarts
from the connected tip and reopens missing block bodies instead of repeatedly
requesting headers from an ahead locator.
Rebuild or upgrade the syncing client, restart it, and let it resume from its
existing chainstate; this correction does not require a data wipe. If the
pattern remains with a current binary, capture trace logs from both endpoints
and compare their advertised height, last known header, and connected height.

## Testnet Or Regnet Data Mismatch

Do not reuse one data directory across different networks. Use separate directories:

```bash
cargo run -p atho-node --bin athod -- --network regnet --data-dir /tmp/atho-regnet
```

## Wallet File Missing

Wallet files live under the wallet directory, not inside the chain database. If `ATHO_WALLET_DIR` was set previously, start with the same value.

For a managed wallet named `.datafile`, check for the adjacent
`.datafile.recovery` file. The desktop client recognizes that copy when the
primary is missing and recreates the primary only after the wallet password is
accepted. It also repairs a damaged wallet registry from
`wallet-registry.json.recovery` and rediscovers managed wallet slots. An
unavailable custom path remains listed instead of being silently forgotten;
reconnect that volume and reopen the wallet.

Never delete wallet files unless you have a backup or seed phrase.

## API Not Responding

Make sure the node is running and the API is enabled:

```bash
curl http://127.0.0.1:8080/api/v1/health
```

If `ATHO_API_PORT` or `ATHO_API_BIND` is set, use that address instead.

## Mining Not Starting

Check node sync and mining safety:

```bash
cargo run -p atho-node --bin athod -- status --network testnet
```

Then run:

```bash
REWARD_ADDRESS='paste-a-testnet-address-here'
cargo run -p atho-node --bin atho-mine -- \
  --network testnet --reward-address "$REWARD_ADDRESS" --backend cpu --loop
```

If the node returns `ATHO-MINE-003`, pass a valid same-network address, set
`ATHO_MINING_REWARD_ADDRESS`, call `setminingrewardaddress`, or configure it in
the desktop client's **Options** panel.

`ATHO-RPC-010` means the node temporarily cannot create a new template or
accept a new transaction because peers, headers, validation, or clock status
are not ready. It does not mean the request is malformed. The headless miner
retries after readiness returns and refreshes a template when the active tip
changes. A solved block that still extends the exact active tip is submitted
for full validation even if a peer disconnects in the meantime.

Locking the desktop wallet does not stop a running node or miner. Locked mining
is deliberately restricted to public receive addresses already associated with
the active wallet. Unlock before changing the payout to an external address.

## RPC Authentication Failed

Use cookie authentication for a local node and make sure the CLI selects the
same network and data directory as that node:

```bash
cargo run -p atho-node --bin atho-cli -- \
  --network testnet --cookie-auth getstatus
```

If a custom data directory is in use, export the same path before running the
CLI:

```bash
export ATHO_DATA_DIR="$HOME/.local/share/Atho-testnet"
```

Do not put RPC passwords directly in shell history.

## Wallet Password Or Recovery Problem

Confirm the file is the expected wallet before attempting recovery:

```bash
WALLET_FILE="$HOME/atho-testnet-wallet.datafile"
cargo run -p atho-wallet --bin atho-wallet -- inspect "$WALLET_FILE"
```

An encrypted wallet cannot be unlocked without its password. Restore from the
offline mnemonic into a new wallet file when the password is unavailable; the
copy-paste restore flow is in [Commands](commands.md#run-standalone-wallet).

The desktop client keeps the active wallet's operating-system file lock while
its private material is locked. Unlocking that same wallet reuses the existing
writer lock. A genuine `already open for writing in another process` error now
means another client or wallet command owns the file; close that process before
trying again.

## Serialized-byte fee validation Rejected After An Upgrade

The client computes fee validation over a network-bound preimage.
If `ATHO-TX-014` appears immediately for every amount after a consensus or
genesis update, stop both programs and rebuild or reinstall the desktop client
and `athod` from the same commit. The desktop send path compares its compiled
genesis hash with `getblockchaininfo` before doing fee and size policy and reports a paired
binary mismatch directly; it also verifies the completed nonce locally before
submission.

## Transaction Stays Only In The Local Mempool

Public-network transaction inventory intentionally has a 250 ms batching
window, followed by the remote peer's `getdata` request and signature checks.
It should not wait for another block. Compare `getrawmempool` and `getpeerinfo`
on two current nodes if propagation takes more than a few seconds.

Launch V1 peers poll pending transaction announcements on every established
peer-loop cycle, including while headers or blocks are arriving continuously.
If a transaction appears remotely only after the next block, upgrade and
restart every involved node from the same release; an older peer-loop could
wait for an idle socket before announcing its mempool.

Wallet refreshes use the canonical address index when it is current, so they
do not rescan the entire chain while holding the node's shared runtime lock.
If the tip or mempool changes between wallet scan pages, the client discards
the mixed snapshot and retries without replacing its last consistent cache.
After an accepted send, the desktop client immediately removes its spent
inputs from the local spend cache and discards in-flight scans. If mempool
reservation lookup fails, it pauses transaction creation rather than assuming
cached inputs are unspent. A mempool conflict on the next send should therefore
be investigated with `gettxspendingprevout` and `getrawmempool`, not retried
with the same inputs.

An isolated RPC `Broken pipe` means a client closed its socket before the node
wrote a reply; it is trace-level diagnostic noise, not a consensus error.
Repeated client timeouts together with peer disconnects or slow wallet scans
still warrant checking node load and the current build on each endpoint.

## Encrypted Backup File Is Hard To Find

Desktop backup names without an extension are saved with `.backup`. A
successful export displays the complete verified path and provides **Show saved
file**. Headless `backupwallet` prints the absolute `wallet_path` and
`wallet_bytes`; it refuses plaintext sources and existing destinations.

## Exit Code 101

Rust programs usually exit with `101` after a panic. Check the shared
`logs/activity.log` under your data directory, then run:

```bash
cargo run -p atho-node --bin athod -- logs --network testnet --lines 250
cargo run -p atho-node --bin athod -- logs \
  --network testnet --component athod --follow
```

Use the same `--data-dir` used to launch the node when it is non-default. The
desktop client exposes the same records under **Node Window > Logs**. A
notification delivery problem can be isolated with `--component notify`; it
does not stop the node.

Normal logs intentionally omit routine templates, nonce progress, sync
metrics, and P2P wire messages. Reproduce a problem with
`ATHO_TRACE_LOGS=1` only when that extra detail is required.

Then inspect the error-code catalog:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet --cookie-auth geterrorcodes
```

For one error code:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet --cookie-auth geterrorcodes ATHO-DB-009
```

## Permission Errors

Use a data directory owned by your user:

```bash
python3 run/runtestnet.py --data-dir ~/.atho-testnet
```
