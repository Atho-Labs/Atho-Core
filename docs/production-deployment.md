# Atho Production Deployment Guide

## Scope

This guide covers node deployment, network configuration, signed artifacts
and operator handoff for Atho Launch V1. Atho is experimental software.

Review [Mainnet Readiness](mainnet-readiness.md) before selecting a candidate.
Use a nondefault RPC password/`rpcauth` entry or local cookie: the published
placeholder is rejected on every network, including when stored as a hash.
Keep default block-file syncing enabled for crash durability; disabling it with
`ATHO_SYNC_BLOCK_FILES=0` trades away that protection.

## Build

Debug build:

```bash
cargo build
```

Release build:

```bash
cargo build --release
```

If you need standalone binaries for operations, prefer release builds.

Full release candidates must pass `cargo audit` before packaging. Retain the
audit output, trace each warning path with `cargo tree -i <crate>`, and review
or replace allowed unmaintained dependencies before approving a real-value
mainnet release. The current local gate and release evidence requirements are
tracked in [Testing](testing.md).

Wallet release review should also follow
[Wallet Operation And Coin Selection](wallet.md), including large-UTXO-set,
canonical-size, fee, batching, and manual coin-control checks. These local
checks improve release readiness but do not replace production-scale testing
or operational readiness checks.

## Network Separation

Always set network intentionally:

- `mainnet`
- `testnet`
- `regnet`
- `prunetest`

Recommended rule: **one data directory per network**.

Example:

```bash
ATHO_DATA_DIR=/var/lib/atho/mainnet \
cargo run -p atho-node --bin athod --release -- --network mainnet
```

## Recommended Data Layout

Example filesystem layout:

```text
/var/lib/atho/
  mainnet/
    db/
    logs/
    wallet/
    audit/
    quarantine/
```

Wallet data should remain separate from ordinary chain wipes whenever possible.

## Safe Bind Defaults

### RPC

Keep RPC on loopback. This build refuses non-loopback RPC binds because the raw
RPC transport is not encrypted:

```bash
export ATHO_RPC_ADDR=127.0.0.1:9010
```

RPC request and response frames have a 10-second absolute delivery deadline,
bounded framing, and a bounded worker queue. A saturated queue drops new local
connections instead of allowing unbounded pending work.

### HTTP API

Keep the in-process HTTP API on loopback. This build refuses non-loopback API
binds; public read-only access must terminate TLS in a same-host reverse proxy
that forwards to loopback:

```bash
export ATHO_API_BIND=127.0.0.1
export ATHO_API_PORT=8080
```

Keep `ATHO_API_WALLET_ENABLED=0` and `ATHO_API_MINING_ENABLED=0` unless the
host is intentionally serving local operator tooling. When either write flag is
enabled, keep the API local-only and front it with separate controls if remote
access is required.

The front proxy must enforce absolute request-header and body-delivery
deadlines, maximum concurrent requests, bounded queues, response timeouts, and
public per-client limits. Atho rejects declared oversized bodies before reading
them, returns `503` instead of blocking when its bounded worker queue is full,
and stops its HTTP accept loop during clean node shutdown. Its current embedded
HTTP transport still cannot impose an absolute deadline on a slowly delivered
allowed body.

### P2P

Bind P2P explicitly:

```bash
export ATHO_P2P_ADDR=0.0.0.0:56000
export ATHO_P2P_ADVERTISE_MODE=explicit
export ATHO_P2P_ADVERTISE_ADDR=203.0.113.10:56000
```

`ATHO_P2P_ADDR` controls the local listener. Advertisement defaults to `off`;
a wildcard listener does not by itself publish the host's address. Use
`ATHO_P2P_ADVERTISE_MODE=explicit` with `ATHO_P2P_ADVERTISE_ADDR` for a static
IP or DNS endpoint. Use `ATHO_P2P_ADVERTISE_MODE=auto` only for a deliberately
public dynamic-IP node. Auto mode requires authenticated observations from
three peers across at least two network ranges and successful reachability
checks from at least two ranges before relaying a short-lived Falcon-signed
endpoint announcement. It periodically re-verifies the endpoint and retires a
superseded address. Keep advertisement `off` for private exchange, wallet, and
client nodes.

Security limitation: those observations and peer-reported reachability checks
are not independent proof that the endpoint belongs to this node (FABLE-084).
Prefer `off`, or an explicit
endpoint whose ownership and external reachability the operator has verified.

The current handshake requires full-block, full-witness, and
`NODE_PQC_TRANSPORT` service capabilities. Operators should investigate
repeated missing-service errors as an incompatible or downgraded peer, not as a
harmless partial-sync mode. Public nodes should also leave the default P2P
transport encryption enabled.

Deploy at least two independently operated DNS seed names and add them without
removing the built-in fallback list:

```bash
export ATHO_P2P_DNS_SEEDS="seed-a.example.org,seed-b.example.net"
```

Keep the host resolver configuration redundant as well; Atho uses the host's
resolver path. The node persists healthy outbound anchors, probes non-anchor
network groups with temporary feeler connections, and applies bounded per-peer
resource and validation queues. Monitor `GET /api/v1/peers/summary` for anchor,
useful-work, invalid-response, stall, resource-limit, queue-drop, and validation
latency fields. See [P2P Runtime Hardening](p2p-hardening.md).

### Pruning

`ATHO_PRUNE_TARGET_BYTES` controls the raw block-file target and defaults to
`2 GiB`. It does not override consensus recovery safety: the node only selects
files that are already at least 500,000 blocks behind the canonical tip. Size
pressure cannot force pruning across that horizon. Eligible block bodies,
transaction and witness records, body indexes, and expired undo are deleted
together; canonical headers, chainwork, UTXOs, and rollback state inside the
horizon remain. Run `athod --archive`, set `archive=1`, or set
`ATHO_ARCHIVE_MODE=1` on explorers and full snapshot producers that must retain
genesis-to-tip bodies.

The protected window is about 434 target-cadence days. `2 GiB` is therefore a
cleanup target, not a capacity guarantee. Budget roughly 1.6 TB near the launch
vbyte limit, 3.2 TB near the eventual vbyte limit for representative Falcon
payments, and as much as 4 TB at the raw-block ceiling, then add LMDB, logs,
filesystem reserve, and growth headroom. Pruning records an LMDB deletion
journal before unlinking flat files and retries interrupted deletions on restart.
Alert when `getblockchaininfo.pruning.healthy` or
`/api/v1/status.pruning.healthy` is false and inspect the pending files and last
error before disk pressure becomes an outage.

## Example Node Launch

Replace `203.0.113.10` with the node's reachable public address. Verify the
network wiring before starting the long-running process:

```bash
./target/release/athod verify \
  --network mainnet --data-dir /var/lib/atho/mainnet
```

```bash
ATHO_DATA_DIR=/var/lib/atho/mainnet \
ATHO_RPC_ADDR=127.0.0.1:9010 \
ATHO_P2P_ADDR=0.0.0.0:56000 \
ATHO_P2P_ADVERTISE_MODE=explicit \
ATHO_P2P_ADVERTISE_ADDR=203.0.113.10:56000 \
ATHO_API_BIND=127.0.0.1 \
ATHO_API_PORT=8080 \
./target/release/athod --network mainnet
```

## Reverse Proxy / TLS Recommendation

If you expose the read-only HTTP API publicly:

1. keep Atho bound to loopback,
2. terminate TLS in a reverse proxy,
3. apply request limits,
4. cache stable block data where appropriate,
5. do **not** expose wallet-enabled broadcast or mining routes through the public proxy.

## Firewall Recommendations

Allow only the ports you need:

- P2P port for the selected network
- reverse-proxy HTTPS port if exposing read-only API

Keep RPC and local HTTP API off the public interface unless there is an explicit reason.

## systemd Example

Prepare a dedicated service account, runtime directory, and release binary:

```bash
id -u atho >/dev/null 2>&1 || \
  sudo useradd --system --home /var/lib/atho --shell /usr/sbin/nologin atho
sudo install -d -o root -g root -m 0755 /opt/atho/bin
sudo install -d -o atho -g atho -m 0750 /var/lib/atho/mainnet
sudo install -m 0755 target/release/athod /opt/atho/bin/athod
```

Use this service file after replacing the example advertised address:

```ini
[Unit]
Description=Atho Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=atho
WorkingDirectory=/opt/atho
Environment=ATHO_DATA_DIR=/var/lib/atho/mainnet
Environment=ATHO_RPC_ADDR=127.0.0.1:9010
Environment=ATHO_P2P_ADDR=0.0.0.0:56000
Environment=ATHO_P2P_ADVERTISE_MODE=explicit
Environment=ATHO_P2P_ADVERTISE_ADDR=203.0.113.10:56000
Environment=ATHO_API_BIND=127.0.0.1
Environment=ATHO_API_PORT=8080
ExecStart=/opt/atho/bin/athod --network mainnet
Restart=on-failure
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
```

After installing that file as `/etc/systemd/system/athod.service`, validate and
start it:

```bash
sudo systemd-analyze verify /etc/systemd/system/athod.service
sudo systemctl daemon-reload
sudo systemctl enable --now athod
sudo systemctl status athod --no-pager
```

Follow service logs:

```bash
sudo journalctl -u athod -f
```

## Health and Readiness

For a desktop-managed node left running after the GUI closes, the same
headless health checks apply. Reopening the matching network reconnects the
desktop client; it does not restart a healthy background node.

```bash
cargo run -p atho-node --bin athod -- status --network testnet
cargo run -p atho-node --bin atho-cli -- --network testnet getstatus
```

Stop it cleanly with:

```bash
cargo run -p atho-node --bin atho-cli -- \
  --network testnet --confirm stop
```

Production operators should substitute the deployed network, binary path,
data directory, and RPC authentication configuration. The GUI wallet and GUI
key access are not background services. When **Mine Loop** is active, the GUI
hands mining to a detached `atho-mine` process using the current reward
address, selected backend, and thread count. Reopen the same network and use
**Stop Miner** or clear **Loop blocks** to stop it. **Mine Once** never becomes
a background loop.

Check health:

```bash
curl --fail --silent --show-error http://127.0.0.1:8080/api/v1/health
```

Check status:

```bash
curl --fail --silent --show-error http://127.0.0.1:8080/api/v1/status
```

Useful things to watch:

- local height vs target height
- peer count
- topology health score
- mempool size
- API responsiveness
- pruning health, retained raw bytes, and pending file deletions

## Clock Discipline

Atho consensus requires every new block timestamp to be greater than the
parent chain's 11-block median time past. The hardened timestamp and DAA rules
apply from block `1` on every network. Live node and P2P admission independently
reject or defer blocks more than 30 minutes ahead of the local clock.

A testnet reset is a coordinated new-chain deployment: upgrade every full node,
mining node, pool, wallet, explorer, and template producer, stop the old chain,
wipe only the selected testnet chain data, and then start the new genesis.
Current and minimum P2P protocol version `1`, plus mandatory genesis/ruleset
binding, isolate old binaries and histories. Do not start mining until bootstrap and miners
all report the new genesis and block-1 rules.

Keep production hosts on multiple reliable time sources such as NTP/chrony and
alert on loss of synchronization. Inspect `timestamp_status` through
`/api/v1/status`, `getblockchaininfo`, or `gethealth`; it reports local time,
the local admission ceiling, median time past, the next consensus minimum and
applicable maximum, and `clock_safe_to_mine`. Template generation pauses when
the local clock cannot produce an admissible timestamp. A bad clock can also
defer otherwise valid live work until the host clock catches up, although
deterministic historical replay never depends on the validator's current wall
clock.

## Logging

Use structured service logs where possible and keep log retention bounded.
Atho writes single-line UTC activity records under
`<data-directory>/logs/activity.log`. Records are capped at 1 KiB, the file is
capped at 256 KiB, and readers return at most the newest 250 records. Routine
templates, nonce progress, mempool detail, sync metrics, and P2P wire messages
are omitted unless `ATHO_TRACE_LOGS=1` is explicitly set. Inspect the bounded
tail without stopping the node:

```bash
target/release/athod logs --network mainnet --lines 250
target/release/athod logs --network mainnet --component p2p --follow
```

Minimum operator expectations:

- retain startup/shutdown logs
- retain sync warnings
- retain validation rejection summaries
- never log seeds or private keys

Desktop notifications are optional operator convenience, not monitoring or
consensus infrastructure. Configure `desktopnotifications=1` and the
`notifynode`, `notifysync`, `notifyblocks`, `notifypeers`, `notifymining`, and
`notifytransactions` categories only on hosts with an active desktop
notification service. The newest 100 major events remain in
`logs/operator-events.json` for the GUI even when system delivery is disabled.
Alerting for unattended production nodes should come from supervised service
and health monitoring.

Poll `getreorginfo` or `/api/v1/network/reorgs` and alert on every increase in
`reorg_count`. Custodial and merchant automation must stop settlement whenever
`automated_settlement_safe` is false, review the disconnected transaction
outcomes, persist that review with the confirmed local-write
`acknowledgereorg <sequence>` command, and remain paused until the reported
recovery height.

Incremental indexers and deposit processors must also poll `getchainchanges` or
`/api/v1/network/changes`, persist `next_after_sequence` together with the
returned `applied_tip.hash`, and send that applied tip back on the next request.
Process all pages while `has_more` is true. Stop settlement and rebuild from
canonical state whenever `gap_detected`,
`feed_continuous_from_known_tip=false`, or `rescan_required=true`. Use
`gettxspendingprevout` or the equivalent HTTP route when investigating a
displaced payment; a pruned node reports when its confirmed-history lookup is
incomplete. Clear projected unconfirmed transactions on `mempool_reset`, which
marks a process restart of the deliberately non-persistent mempool.

Alert on weak outbound network-group and address-family diversity from
`getnetworkinfo`, and on the lower-bound coinbase concentration signal from
`getmininginfo`. Runtime `addnode ... add` peers last only for that process;
configure `ATHO_P2P_PEERS` before startup for an explicit list reused after
restart. Keep that list distributed across independent operators, providers,
network groups, and address families.

## Exchange and Custody Deployment

An exchange should not use one public node as its node, indexer, customer
ledger, and signing host. Run at least two independently hosted archive nodes,
compare their height, tip hash, chainwork, and reorg state, and keep deposit
indexing and withdrawal coordination on a private service network. RPC remains
authenticated and private; wallet keys remain on a limited hot signer or an
offline/HSM signer. Stop automation whenever nodes disagree or
`automated_settlement_safe` is false.

The reference node supplies chain, transaction, UTXO, fee, broadcast, reorg,
and change-feed primitives. Customer accounting, deposit ownership,
idempotent withdrawal approval, compliance policy, and HSM operations belong
to the exchange. See [Exchange Integration](exchange-integration.md) for the
complete responsibility boundary and acceptance checklist.

## Backups

Recommended backup priorities:

1. wallet data
2. operator config/service files
3. explorer/index snapshots if you rely on them operationally

Do **not** assume chain data backups are a substitute for wallet backups.

## Wipe / Recovery Guidance

When chain rules or historical validation policy change, prefer a clean wipe and resync over in-place compatibility logic.

Examples:

- legacy lock policy changes
- schema changes without a trusted migration path
- corrupted chainstate detection
- testnet or release-candidate genesis/history resets

## Upgrade Process

1. build new release
2. stop node cleanly
3. backup wallet and operator configs
4. deploy binaries
5. start node
6. verify health/status endpoints
7. verify network, peer count, and sync progress

## Rollback Process

1. stop node
2. restore previous binaries
3. restore only known-good configs
4. if schema or consensus changes are involved, assess whether data wipe/resync is required before restart

Do not blindly roll back across schema or consensus transitions without checking storage compatibility.

## Current Operational Blockers

Current typed-size tests pin the Lattice one-input/one-output boundary at
1,805 payments / 999,919 vbytes; one more reaches 1,000,472 vbytes. Hash and
mixed workloads are additionally limited by verification work. The short
current [benchmark](benchmarking.md) is a development microbenchmark, not a
fresh release full-block, propagation, restart, or sustained multi-host result.

- the configured mainnet seed names are not yet backed by verified,
  independently operated and reachable bootstrap infrastructure
- production wallet creation and import must continue enforcing authenticated encryption
- no built-in HTTP auth layer exists
- public multi-host and sustained performance evidence is not yet sufficient for strong release signoff; the current single-host measurements and modern-hardware comparison requirements are documented in [Performance Baseline](benchmarking.md)
- a populated-history, release-class deep-reorg resource benchmark has not yet demonstrated operational recovery near the 500,000-block boundary
- allowed unmaintained dependencies must stay tracked and reviewed before every release
- cross-OS, native OpenCL GPU, sustained fuzz, mutation, and long hostile-network evidence is incomplete
- signed reproducible release artifacts, SBOM, provenance, incident response, and tested rollback ownership are not complete

## Deployment Verdict

For local development, regnet, and extended testnet operations, Atho is deployable with the current launcher and node stack.

Use the release checklist to track the outstanding deployment work listed above.
