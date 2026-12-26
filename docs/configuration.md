# Configuration

Atho currently uses CLI flags and environment variables. No static config file is required for normal operation.

## Networks

| Network | CLI value | P2P port | RPC port | Notes |
| --- | --- | ---: | ---: | --- |
| Mainnet | `mainnet` | `56000` | `9010` | Desktop launcher available through `run/runmainnet.py` |
| Testnet | `testnet` | `9100` | `9110` | Public testnet |
| Regnet | `regnet` or `regtest` | `9200` | `9210` | Local deterministic network |
| Prunetest | `prunetest` | `9300` | `9310` | Low-difficulty pruning/storage test network |

Use `python3 run/runmainnet.py` for mainnet, `python3 run/runtestnet.py` for public testnet
and `python3 run/runregnet.py` for the local deterministic network.

## Data Paths

`ATHO_DATA_DIR` sets the runtime root for node databases, logs, chain exports, audit files, and quarantine data.

If `ATHO_DATA_DIR` is not set, Atho uses the platform data directory:

- Linux: `$XDG_DATA_HOME/Atho` or `$HOME/.local/share/Atho`
- macOS: `$HOME/Library/Application Support/Atho`
- Windows: `%APPDATA%\\Atho`

`ATHO_WALLET_DIR` can override the wallet directory. Wallet data is intentionally separate from ordinary chain wipes.

The desktop client stores one network-specific `wallet-registry.json` plus an
atomic `wallet-registry.json.recovery` copy. Registry entries are retained when
a removable disk or custom wallet path is temporarily unavailable, and managed
`.datafile` wallets are rediscovered from disk if registry metadata is lost.
Each wallet save also maintains an encrypted adjacent
`<wallet-file>.recovery` copy. The client uses that copy only when the primary
file is missing, and restores the primary only after successful password
authentication.

Deleting a wallet from **Settings > Wallet > Known Wallets** requires its
password, verifies its fingerprint, and takes the wallet's exclusive file lock
before removing the primary and recovery files. Ordinary resyncs and
`athod dev reset` preserve wallets.

`ATHO_CONF_FILE` overrides the default `atho.conf` path.

## Operator Config File

When `atho.conf` does not exist, the node creates an owner-only file that can
also be edited through the desktop client's Node Settings page.

Configuration precedence is built-in defaults, then `atho.conf`, then
environment variables, then explicit CLI flags where a flag exists.

The default config path is `<data-directory>/atho.conf`. The node creates it
with owner-only permissions. A minimal headless testnet file looks like this:

```ini
network=testnet
rpcbind=127.0.0.1
rpcport=9110
rpccookieauth=1
wallet=0
api=1
apiwallet=0
apimining=0
```

Common file keys include `network`, `rpcbind`, `rpcport`, `rpcauth`,
`rpccookieauth`, `miningrewardaddress`, `wallet`, `walletrequireencryption`,
`maxmempool`, `maxmempooltx`, `prune`, `archive`, `dbcache`, `maxconnections`, `portmapping`, `advertisemode`, `peers`, `dnsseeds`, `advertiseaddr`, `fastsync`,
`backgroundvalidation`, `checkpointsync`, `api`, `apiwallet`, `apimining`,
`desktopnotifications`, `notifynode`, `notifysync`, `notifyblocks`, and
`notifypeers`, `notifymining`, and `notifytransactions`. Do not store a
plaintext RPC password in the file.

The published default RPC password cannot authenticate on any network, even
when an old `rpcauth` entry contains its hash. Use a nondefault credential or
local cookie authentication; do not copy placeholder credentials into a deployment.

## Storage And Pruning

Block-file syncing is enabled by default: file records are synced before the
database references them. `ATHO_SYNC_BLOCK_FILES=0` opts out and weakens crash
durability; leave it enabled during production preparation and measure its sync
cost on the intended disk.

`ATHO_PRUNE_TARGET_BYTES` sets the raw block-file byte target. The default is
`2 GiB`, and operator configuration also accepts `prune=<MiB>` or
`prunebytes=<bytes>`. This is a target, not permission to remove recent data:
files newer than the frozen 500,000-block reorg/prune horizon are never selected.
Eligible raw files, transaction bodies, witness records, body-membership indexes,
and expired undo records are removed together. Headers, canonical height indexes,
chainwork, UTXOs, and rollback state inside the horizon remain, so pruning does
not weaken validation or the configured reorg boundary.

At 35 seconds per block, the protected window is about 434 target-cadence days.
The default `2 GiB` value controls how aggressively files are removed only after
they become eligible; it is not a maximum disk allocation. Sustained full blocks
can require about 1.6 TB near the launch vbyte limit, about 3.2 TB near the
eventual vbyte limit for representative Falcon payments, or about 4 TB at the
hard raw ceiling, before database and operating headroom. Monitor
`getblockchaininfo.pruning` or `/api/v1/status` and alert whenever `healthy` is
false, `pending_delete_files` is nonempty, or `last_error` is set.

Set `archive=1`, `ATHO_ARCHIVE_MODE=1`, or pass `athod --archive` to preserve
all historical bodies. Archive mode is recommended for explorer backfills and
required to export a full genesis-to-tip snapshot. It is also required for a
public mobile-wallet backend that promises historical raw blocks or transaction
inclusion proofs for the entire chain. A default pruned node can still import
such a snapshot and can serve retained recent blocks, all headers, and all
persistent compact filters.

For a public mobile/light-client service, terminate HTTPS and WSS at a same-host
reverse proxy, apply request and connection limits there, and keep the node API
bound to loopback. Set `apiwallet=1` or `ATHO_API_WALLET_ENABLED=1` only when
the deployment is intended to accept transaction broadcasts. This opt-in
changes API exposure, not consensus or wallet custody.

`dbcache=<MiB>` or `dbcachebytes=<bytes>` configures the initial LMDB map size;
`ATHO_DB_CACHE_BYTES` is the equivalent environment override. The database still
reopens with a larger map if LMDB reports `MapFull`, up to the hard storage
ceiling. `dbmaxreaders=<count>`, `dbreaders=<count>`, or
`ATHO_DB_MAX_READERS` controls LMDB's reader slots and is clamped to the safe
operator range. The default remains `128` readers.

The desktop Node Settings page includes **Lightweight**, **Balanced**, and
**High throughput** resource presets. They stage bounded mempool, LMDB map,
reader, and peer limits without hiding the individual controls. Lightweight
uses a 16 MiB mempool, 10,000 transaction slots, a 128 MiB initial database
map, 64 readers, and 24 peers. Save the settings and restart the managed node
to apply a selected profile.

Runtime block processing also applies aggregate memory backpressure across the
mempool, compact-block reconstruction, side-branch storage, validation queues,
and outbound P2P queues. Download concurrency is reduced progressively before
the hard ceiling is reached. Historical extension commits are grouped into
transactional database batches capped at 32 MiB, and evicted side-branch blocks
use a bounded `<data-directory>/<network>/reorg-cache` disk cache. Set
`ATHO_REORG_DISK_CACHE_BYTES` to change its default 1 GiB ceiling.

Successful Falcon verification results are cached across mempool, block, and
reorg validation. `ATHO_SIGNATURE_CACHE_ENTRIES` controls the bounded entry
count (default 50,000), and `ATHO_VALIDATION_THREADS` controls the dedicated
validation pool (default: available logical CPUs minus one, capped at 16).
P2P message prevalidation also scales across available CPUs before entering the
ordered node-state commit path. `ATHO_P2P_VALIDATION_WORKERS` can override its
automatic worker count and is clamped to 1 through 4; low-core systems default
to one worker. This changes throughput only, never validation requirements.

OpenCL mining adapts its nonce batch size to keep node and P2P work responsive.
`ATHO_GPU_BATCH_SIZE` selects the initial batch and
`ATHO_GPU_TARGET_BATCH_MS` selects the target kernel duration (default 250 ms).

## Node Flags

Copyable headless testnet profile:

```bash
export ATHO_NETWORK=testnet
export ATHO_DATA_DIR="$HOME/.local/share/Atho-testnet"
export ATHO_WALLET_ENABLED=0
export ATHO_RPC_ADDR=127.0.0.1:9110
export ATHO_P2P_ADDR=0.0.0.0:9100
cargo run -p atho-node --bin athod -- --network "$ATHO_NETWORK"
```

Explicit flags can override the corresponding values:

```bash
cargo run -p atho-node --bin athod -- --network testnet --data-dir ~/.atho-testnet
```

Useful flags:

- `--network <mainnet|testnet|regnet|prunetest>`
- `--data-dir PATH`
- `--rpc-addr HOST:PORT`
- `--p2p-addr HOST:PORT`
- `--peer HOST:PORT`
- `--peer-only` (isolated mode; disables DNS and built-in bootstrap fallback)
- `--dns-seed HOST`
- `--advertise-mode <off|explicit|auto>`
- `--advertise-addr HOST:PORT`
- `--network-overrides-local`
- `--archive`

RPC binds to loopback and refuses non-loopback addresses because the raw RPC
transport is not encrypted. Keep `ATHO_RPC_ADDR` on `127.0.0.1` or `::1`; use
an encrypted operator boundary such as SSH, WireGuard, or a same-host TLS
gateway when remote administration is required.

Set `ATHO_WALLET_ENABLED=0` when you want a strictly headless node runtime with no embedded wallet process assumptions.

## Desktop Background Node

The desktop launchers start a managed local `athod` process. In the desktop
client, open **Settings** and enable **Keep local node running after closing
Atho** to hand that process to background mode when the window closes. The
preference is stored separately for each network and applies to the normal
window close button.

Background mode keeps P2P sync, relay, local RPC, and the HTTP API running. The
wallet and key access close with the desktop process. When **Mine Loop** is
active, the desktop hands mining to a detached `atho-mine` process with the
selected backend, thread count, and current reward address. Reopening the same
network reconnects to the node and detects that miner. Use **Stop Miner** or
clear **Loop blocks** to stop it. **Mine Once** does not continue in background.

Check the background node while the GUI is closed:

```bash
cargo run -p atho-node --bin athod -- status --network testnet
cargo run -p atho-node --bin atho-cli -- --network testnet getstatus
curl --fail --silent --show-error http://127.0.0.1:8080/api/v1/health
```

Disable the setting and close the desktop client to request a clean node
shutdown. You can also stop a background testnet node from a terminal:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet --confirm stop
```

The managed miner exits after the stopped node remains unavailable. Shell
variables such as `ATHO_RPC_ADDR` override default endpoints, so clear stale
values or supply matching network and RPC arguments when checking status.

The option applies only to a node launched and managed by the desktop client.
An external RPC node always keeps its independently managed lifecycle.
Replace `testnet`, the data directory, RPC credentials, and API port with the
values used by the running node. The complete operational command set is in
[Commands](commands.md#desktop-background-node-operations).

## Desktop Notifications And Logs

Desktop notifications are disabled by default. Enable them under **Settings >
Node Settings > Desktop system notifications**, or use:

```ini
desktopnotifications=1
notifynode=1
notifysync=1
notifyblocks=1
notifypeers=1
notifymining=1
notifytransactions=1
```

The equivalent environment settings are
`ATHO_DESKTOP_NOTIFICATIONS`, `ATHO_NOTIFY_NODE_EVENTS`,
`ATHO_NOTIFY_SYNC_EVENTS`, `ATHO_NOTIFY_BLOCK_EVENTS`, and
`ATHO_NOTIFY_PEER_EVENTS`, `ATHO_NOTIFY_MINING_EVENTS`, and
`ATHO_NOTIFY_TRANSACTION_EVENTS`. Operating-system delivery uses a bounded
non-blocking queue, so it cannot block validation or networking. Mined blocks
and locally sent transactions are not deduplicated. Incoming network
transaction events are limited to one every seven seconds. Notifications
contain short hashes and operational state, never wallet seeds, keys,
transaction contents, or RPC credentials.

Linux notification delivery requires `notify-send`, normally supplied by
`libnotify-bin`. Detached Linux processes recover the active user's D-Bus
session address from `/run/user/<uid>/bus` when it is not inherited. macOS uses
`osascript`; Windows uses PowerShell. Delivery results are shown in the
Notifications manager and recorded under the `notify` log component.

The node, GUI, and standalone miner all publish to the shared major-event
journal. **Node Window > Notifications** keeps the newest 100 events in
Date/Time, Event, Category, Details, and Open columns. Delivery categories
auto-save and are separate from the history filter. The Test Alert button works
even when desktop alerts are off; Clear History removes only the active
network's records. The journal remains available when operating-system alerts
are disabled.

The node writes readable UTC records to `<data-directory>/logs/activity.log`.
Records are single-line, capped at 1 KiB, and the file resets at 256 KiB. Log
readers expose at most the newest 250 records; the GUI refreshes every seven
seconds. Normal mode omits routine templates, nonce progress, mempool detail,
sync metrics, and wire-message transcripts. Temporarily set
`ATHO_TRACE_LOGS=1` when that diagnostic detail is needed. View the activity
stream in **Node Window > Logs** or with:

```bash
cargo run -p atho-node --bin athod -- logs \
  --network testnet --component p2p --follow
```

The desktop **Node Window > Network Traffic** view appends one compact sample
every 30 seconds to `<wallet-directory>/<network>/network-traffic.jsonl`.
History survives client and node restarts, is retained for seven days, and is
bounded to 8 MiB on disk. The graph downsamples displayed points and supports
time-range, zoom, timeline, and UTC hover inspection. **Clear History** clears
both memory and the journal.

Debug-console responses are display-bounded to 64 KiB each, 64 entries, and
2 MiB total retained text. Large block responses show a truncation marker;
full block data remains available through paginated explorer/API endpoints.

## P2P

`ATHO_P2P_ADDR` overrides the local P2P bind address.
The P2P listener is enabled by default on `0.0.0.0:<network P2P port>` while
the node also makes outbound connections. Outbound sync and mining do not
require a reachable inbound port. `portmapping=0` is the default; set
`portmapping=1` in `atho.conf`, or `ATHO_P2P_AUTO_PORT_MAPPING=1`, to opt in to
TCP PCP/NAT-PMP router mapping. UPnP and Tor are not used. A mapping failure
does not stop the listener or outbound connections. The desktop **Node Settings**
page shows the actual bound address, mapping result, and whether a public
inbound peer has connected. See [Inbound Connectivity](network-connectivity.md)
for setup and verification.

Endpoint advertisement defaults to `off`, so wallet and desktop nodes do not
publish their home address accidentally. `ATHO_P2P_ADVERTISE_MODE=explicit`
enables an operator-supplied static IP or DNS endpoint, while `auto` enables
peer-verified dynamic endpoint migration for a public full node.

`ATHO_P2P_ADVERTISE_ADDR` declares the reachable P2P address used by `explicit`
mode. Set it when the public host/IP differs from the local bind address or when
the node is behind static NAT/port-forwarding:

```bash
export ATHO_P2P_ADVERTISE_MODE=explicit
export ATHO_P2P_ADVERTISE_ADDR="203.0.113.10:56000"
```

In `auto` mode, interface and PCP/NAT-PMP candidates are not relayed immediately.
Three authenticated peer observations spanning at least two network ranges must
agree, and at least two ranges must successfully connect back to the candidate.
The resulting short-lived announcement is signed by the persistent Falcon node
identity. Newer sequence numbers replace older endpoints and expired endpoints
stop being relayed. Explicit DNS endpoints are refreshed periodically.

`ATHO_P2P_PEERS` sets priority outbound peers as a comma-separated list:

```bash
export ATHO_P2P_PEERS="node-a.example.org:56000,203.0.113.20:56000,[2001:db8::20]:56000"
```

`ATHO_P2P_DNS_SEEDS` adds independently operated DNS seed names. Manual peers
are tried first, while built-in discovery remains available if they are stale
or unreachable. The equivalent `atho.conf` keys are `peers=`, `peeronly=`,
`dnsseeds=`, and `advertiseaddr=`:

```bash
export ATHO_P2P_DNS_SEEDS="seed-a.example.org,seed-b.example.net"
```

Public networks use DNS seeds and built-in bootstrap peers after trying any
explicit peers. For a deliberately isolated deployment only, set
`ATHO_P2P_PEER_ONLY=1`, `peeronly=1`, or pass `--peer-only`. Peer-only mode
requires operators to keep every configured endpoint reachable and current.

At runtime, `addnode <host:port> add` retains a manual peer until the process
stops, while `addnode <host:port> onetry` attempts a connection without adding
it to the retained set. Use `getaddednodeinfo` to inspect runtime manual peers.
Use `ATHO_P2P_PEERS` for a priority startup list that survives restarts. Add
custom DNS seeds when desired, and configure several independently operated
network groups rather than several aliases for one machine. Avoid peer-only
mode for normal wallets and public nodes.

After a complete testnet reset, the first bootstrap miner would otherwise wait
for a ready peer that cannot exist yet. Only on the designated off-bootstrap
mining node, set `ATHO_ALLOW_ISOLATED_TESTNET_BOOTSTRAP=1` until a second independently
operated testnet node is connected. The override is testnet-only and still
requires the local tip to equal the sync target, empty download and validation
queues, no validation lag, no unresolved advertised height, and a mining-safe
clock. Never set it on mainnet, the AWS full-node-only bootstrap, or ordinary
testnet nodes; remove it once the network has another ready peer.

Verify working mainnet seed and bootstrap infrastructure before launch. The
current deployment guide treats it as an operational blocker.

Successful sync handshakes require peers to advertise full-block, full-witness,
and `NODE_PQC_TRANSPORT` service bits. Headers and compact relay are negotiated
optimizations; neither permits a peer to omit Falcon witness data.

P2P transport encryption is required by default. Nodes negotiate X25519 +
ML-KEM-768 before the normal `version` / `verack` messages, then carry existing
Atho frames inside ChaCha20-Poly1305 records. The first encrypted application
message is `peerauth`, which signs the transport transcript with an automatic
Falcon-512 node identity stored at `<network data root>/node-identity.json`.
Peer continuity records are stored in `<network data root>/peer-identities.json`.
The TCP runtime loads or creates the local node identity before it begins
accepting sockets, verifies remote `peerauth` signatures outside the main node
state write lock, and gives the encrypted identity-auth phase a `30 s` timeout
floor so simultaneous peer waves do not drop good encrypted peers during short
local CPU spikes.
Local regnet protocol tools and raw-frame fixtures can explicitly opt out:

```bash
export ATHO_P2P_TRANSPORT_ENCRYPTION=off
```

Mainnet, testnet, and prunetest ignore plaintext downgrade attempts and keep
transport encryption required. The opt-out is a local regnet diagnostic switch,
not a consensus rule.

Per-peer byte, message, transaction, header, and expensive-request budgets;
bounded priority delivery; persisted anchors; feeler probes; and peer-quality
accounting are local transport policy. They do not change consensus, block
validity, or transaction validity. Defaults and operator guidance are in
[P2P Runtime Hardening](p2p-hardening.md).

## API

The HTTP API is enabled by default on `127.0.0.1:8080`.

Environment variables:

- `ATHO_API_ENABLED`
- `ATHO_API_BIND`
- `ATHO_API_PORT`
- `ATHO_API_PUBLIC_READ_ONLY`
- `ATHO_API_ADMIN_ENABLED`
- `ATHO_API_WALLET_ENABLED`
- `ATHO_API_MINING_ENABLED`
- `ATHO_API_MAX_RESPONSE_BYTES`
- `ATHO_API_ALLOWED_ORIGINS`
- `ATHO_API_RATE_LIMIT_ENABLED`
- `ATHO_API_RATE_LIMIT_RPM`
- `ATHO_API_HEAVY_RATE_LIMIT_RPM`
- `ATHO_EXPLORER_INDEX_ENABLED`
- `ATHO_EXPLORER_SNAPSHOT_ENABLED`

Defaults are local, read-only, rate-limited, and CORS-restricted to `https://atho.io` and `https://www.atho.io`.

Important API feature flags:

- `ATHO_API_WALLET_ENABLED=1` enables raw transaction broadcast routes.
- `ATHO_API_MINING_ENABLED=1` enables the mining/operator routes:
  - `GET /api/v1/mining/info`
  - `GET /api/v1/mining/template`
  - `GET /api/v1/mining/template/summary`
  - `POST /api/v1/mining/submitblock`
  - `POST /api/v1/submitblock`
  - `POST /api/v1/mining/submitheader`
  - `POST /api/v1/submitheader`

The JSON metrics snapshot route `GET /api/v1/metrics` stays read-only and does
not require the mining flag.

## Settlement Assurance

The optional one-confirmation assurance policy is disabled by default and is
separate from the six-confirmation wallet default. Its environment controls
are:

- `ATHO_SETTLEMENT_ASSURANCE_ENABLED`
- `ATHO_SETTLEMENT_MAX_EXPOSURE_ATOMS`
- `ATHO_SETTLEMENT_MIN_HASHRATE_HPS`
- `ATHO_SETTLEMENT_OBSERVERS_JSON`
- `ATHO_SETTLEMENT_OBSERVER_QUORUM`
- `ATHO_SETTLEMENT_MIN_PEER_GROUPS`
- `ATHO_SETTLEMENT_MAX_MINER_SHARE_BPS`
- `ATHO_SETTLEMENT_MIN_MINING_SAMPLE_BLOCKS`
- `ATHO_SETTLEMENT_RECENT_REORG_BLOCKS`
- `ATHO_SETTLEMENT_BASE_CONVERGENCE_SECS`
- `ATHO_SETTLEMENT_MAX_CONVERGENCE_SECS`
- `ATHO_SETTLEMENT_MIN_SHARE_BITS`

Zero hashrate and exposure limits are treated as unconfigured and deny fast
eligibility. Observer JSON maps unique `observer_id`, `network_group`, and
`public_key_hex` values and is bounded to 16 observers. Use values measured
during the release-candidate soak; see
[Settlement Assurance](settlement-assurance.md) for the complete contract.

## Mining

`atho-mine` accepts:

- `--network <mainnet|testnet|regnet|prunetest>`
- `--rpc-addr HOST:PORT`
- `--reward-address BASE56`
- `--cores N`
- `--backend <cpu|gpu|auto>`
- `--probe-gpu`
- `--loop`
- `--retry-delay SECS`

`ATHO_NETWORK`, `ATHO_DATA_DIR`, `ATHO_RPC_ADDR`, and `ATHO_MINING_REWARD_ADDRESS` are also honored by the miner or node-side mining path.

## Headless Wallet

`atho-wallet` is the standalone wallet/operator binary. It can create, restore,
inspect, sign, verify, query balance/listunspent, and build or broadcast
wallet-owned sends without opening the desktop client.

The wallet binary accepts password material through:

- `--wallet-password <text>`
- `--wallet-password-env VAR`
- `--wallet-password-stdin`

Release operation requires an encrypted wallet. `--allow-plaintext` is limited
to regnet or developer builds for explicit local testing and must not be used
for funded wallets.

The desktop advanced wallet page can reserve and export a batch of public
receive addresses for offline use. It persists the advanced receive index and
warns when the selected count exceeds the configured recovery window. The
read-only text output is public data and contains no secret material; the
updated encrypted wallet and a sufficiently large recovery scan window remain
necessary for reliable recovery.

The wallet binary also accepts headless RPC access controls through:

- `--network <mainnet|testnet|regnet|prunetest>`
- `--rpc-url HOST:PORT`
- `--cookie-auth`
- `--no-cookie-auth`
- `--cookie-file PATH`
- `--rpcuser USER`
- `--rpcpassword PASSWORD`

PSAT and offline controls:

- `atho-qt --offline` starts the client with no node backend or RPC polling.
- `atho-wallet --offline <local-command>` rejects commands that can contact
  RPC while permitting PSAT inspection, signing, combining, and finalization.
- `create-psat` and `broadcast-psat` are online coordinator commands and remain
  blocked by `--offline`.
- `ATHO_QT_OFFLINE=1` is the launcher-to-client environment equivalent used by
  the desktop binary. Prefer the documented `--offline` argument for manual
  operation.

Offline mode controls Atho networking only. It does not disable network
interfaces or unrelated applications at the operating-system level. See
[Offline Transactions And PSAT](offline-transactions.md).

Headless wallet scan controls:

- `--discovery-limit N` widens or disables preview-gap scanning
- `--discovery-limit 0` scans only recorded wallet addresses
- `--min-confirmations N` raises the local spendability threshold above consensus minimums

The address helper binary `atho-address` can inspect or deterministically derive addresses without loading a wallet datafile.

