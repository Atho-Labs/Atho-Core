# Mining RPC And Operator Endpoints

This page documents the Atho node interfaces that help mining pools, solo
miners, monitoring systems, explorers, and other third parties interact with
the network.

The important boundary is simple:

- `athod` provides the validated node contract.
- Pool software still owns Stratum, share accounting, vardiff, payouts, worker
  auth, and operator dashboards.

If you only need the node-side contract for production-style mining
integrations, these are the routes and commands that matter.

## Production Role

The current Atho repo now provides the base mining/operator surfaces that are
normally expected from a full node:

- fetch a candidate block template
- inspect mining readiness and reward-address state
- submit a solved block
- submit a block header for header-level validation and sync-view updates
- fetch node/network metrics

It does **not** try to be full pool software.

## Safety Defaults

- RPC binds to loopback by default.
- The HTTP API binds to `127.0.0.1:8080` by default.
- Mining HTTP routes are disabled unless `ATHO_API_MINING_ENABLED=1`.
- There is no built-in HTTP auth layer in this repo.

Keep mining write routes local-only. Do not expose them through a public proxy
unless you build a separate authenticated encrypted operator gateway.

## Start A Node For Operator Use

Local node with local RPC only:

```bash
cargo run -p atho-node --bin athod -- --network testnet
```

Enable the HTTP mining/operator routes as well:

```bash
ATHO_API_MINING_ENABLED=1 cargo run -p atho-node --bin athod -- --network testnet
```

## RPC And CLI Commands

Use `atho-cli` for the command-style RPC surface:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet getmininginfo
```

### `getblocktemplate`

Returns the current candidate block template from the local node.

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet getblocktemplate
```

Use this when a miner or pool needs the actual block body, coinbase, header
bytes without nonce, and the transactions selected by the node.

Important fields:

- `height`
- `previous_block_hash`
- `target`
- `transaction_count`
- `fees_atoms`
- `header_bytes_without_nonce`
- `nonce_offset_bytes`
- `block`

### `gettemplateinfo`

Returns a lighter summary for monitoring and operator tooling.

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet gettemplateinfo
```

Important fields:

- `height`
- `previous_block_hash`
- `target`
- `transaction_count`
- `fees_atoms`
- `header_bytes_without_nonce`
- `nonce_offset_bytes`
- `coinbase_txid`

### `getmininginfo`

Returns node mining readiness and sync status.

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet getmininginfo
```

Important fields:

- `height`
- `best_block_hash`
- `next_target`
- `mempool_transaction_count`
- `mempool_total_fee_atoms`
- `mining_reward_address`
- `headers_synced`
- `chain_synced`
- `safe_to_mine`
- `mining_allowed`
- `mining_blocked_reason`
- `sync_mode`
- `validation_lag_blocks`
- `recent_coinbase_concentration`

Node status and health responses also expose `timestamp_status`. Miners should
require `clock_safe_to_mine=true`: activated Atho templates must be above
`median-time-past` and no more than 30 minutes ahead of the local clock. These
rules apply from block `1` after every mainnet or testnet genesis/reset.

This is the best first command to check when mining is paused.

`recent_coinbase_concentration` samples up to one day of canonical coinbase
destinations, flags observed shares at 35% and 50%, and explicitly reports that
rotating payout destinations can understate common miner or pool control.

### `getnetworkhashps`

Returns an estimated network hashrate derived from recent canonical chain work.

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet getnetworkhashps
```

Optional arguments:

- `nblocks`
- `height`

### `setminingrewardaddress`

Updates the running node's payout address for future block templates.

```bash
REWARD_ADDRESS='paste-a-testnet-address-here'
cargo run -p atho-node --bin atho-cli -- \
  --network testnet setminingrewardaddress "$REWARD_ADDRESS"
```

The address must be valid for the active network.

### `submitheader`

Submits canonical raw header bytes for header-level validation.

```bash
RAW_HEADER_HEX='paste-canonical-header-hex-here'
cargo run -p atho-node --bin atho-cli -- \
  --network testnet submitheader "$RAW_HEADER_HEX"
```

What it does:

- decodes canonical Atho header bytes
- checks network id
- checks active block version and frozen founder anchors
- checks the exact block-1 median-time-past rule
- checks the separate 30-minute local future-time admission bound
- derives and checks the exact next target from known branch history
- checks SHA3-384 header proof-of-work against that target
- checks parent/height continuity against the local sync view
- updates the local sync view when accepted

What it does **not** do:

- it does not advance the chain by itself
- it does not replace full block validation

Full chain advancement still requires a valid block body through `submitblock`.

### `submitblock`

Submits canonical raw block bytes for full node validation and chain
connection.

```bash
RAW_BLOCK_HEX='paste-canonical-block-hex-here'
cargo run -p atho-node --bin atho-cli -- \
  --network testnet submitblock "$RAW_BLOCK_HEX"
```

What it does:

- decodes canonical full block bytes
- rejects non-canonical encodings
- runs the normal node block-validation path
- rejects stale blocks that do not extend the active tip
- updates chainstate, sync state, and API views when accepted

This is the main endpoint a pool-side daemon needs after `getblocktemplate`.

## HTTP Endpoints

These routes are local by default and JSON-wrapped like the rest of the Atho
HTTP API.

### Read routes

- `GET /api/v1/mining/info`
- `GET /api/v1/mining/template`
- `GET /api/v1/mining/template/summary`
- `GET /api/v1/metrics`

`/api/v1/mining/*` requires `ATHO_API_MINING_ENABLED=1`.

`/api/v1/metrics` is always read-only and returns a lightweight operator
snapshot covering:

- node sync state
- peer counts
- mempool counts and size
- chain difficulty, blocktime, and hashrate gauges
- emission snapshot
- total network traffic counters
- mining reward address and next target

Example:

```bash
curl http://127.0.0.1:8080/api/v1/metrics
```

### Write routes

- `POST /api/v1/mining/submitblock`
- `POST /api/v1/submitblock`
- `POST /api/v1/mining/submitheader`
- `POST /api/v1/submitheader`

These require `ATHO_API_MINING_ENABLED=1`.

Accepted request-body styles:

- plain hex body
- JSON with `raw_block_hex` / `block_hex` / `hex` for block submission
- JSON with `raw_header_hex` / `header_hex` / `hex` for header submission

Block submission example:

```bash
RAW_BLOCK_HEX='paste-canonical-block-hex-here'
curl -X POST http://127.0.0.1:8080/api/v1/mining/submitblock \
  -H 'Content-Type: application/json' \
  -d "{\"raw_block_hex\":\"$RAW_BLOCK_HEX\"}"
```

Header submission example:

```bash
RAW_HEADER_HEX='paste-canonical-header-hex-here'
curl -X POST http://127.0.0.1:8080/api/v1/mining/submitheader \
  -H 'Content-Type: application/json' \
  -d "{\"raw_header_hex\":\"$RAW_HEADER_HEX\"}"
```

## Typical Pool Loop

At the node boundary, a simple Atho-compatible pool loop looks like this:

1. Call `getblocktemplate`.
2. Distribute work to workers using your own pool protocol.
3. Receive a winning result from a worker.
4. Rebuild the solved block locally.
5. Call `submitblock`.
6. Handle `accepted`, `stale`, or `rejected` outcomes.

Everything above worker distribution and accounting belongs to pool software,
not to `athod`.

## Common Errors

### RPC / CLI

- `block template generation is paused until the node is synced`
  - The node is not ready to mine yet.
- `stale mining template`
  - The solved block does not extend the current active tip anymore.
- `raw block is not valid canonical full block bytes`
  - The submitted block bytes are malformed or not canonical.
- `raw header is not valid canonical block header bytes`
  - The submitted header bytes are malformed or not canonical.
- `mining reward address targets <network> but node is on <network>`
  - Reward address/network mismatch.

### HTTP

- `mining_api_disabled`
  - `ATHO_API_MINING_ENABLED` is not enabled.
- `node_not_synced`
  - The node is still catching up or not safe to mine.
- `stale_block`
  - The submitted solved block is stale.
- `rejected_block`
  - Full block validation rejected the block.
- `rejected_header`
  - Header-level validation or sync-sequence checks rejected the header.
- `invalid_input`
  - Bad hash, malformed JSON, empty body, or non-hex content.
- `request_too_large`
  - The body exceeded the endpoint limit.

## Notes For Third Parties

Third-party services that only need information about Atho should start with:

- `/api/v1/health`
- `/api/v1/status`
- `/api/v1/tip`
- `/api/v1/block/*`
- `/api/v1/tx/*`
- `/api/v1/address/*`
- `/api/v1/mempool/summary`
- `/api/v1/network/stats`
- `/api/v1/network/hashrate`
- `/api/v1/network/difficulty`
- `/api/v1/network/blocktime`
- `/api/v1/inflation`
- `/api/v1/supply`
- `/api/v1/metrics`

Those cover most explorer, exchange, monitoring, and analytics use cases
without needing wallet secrets or pool logic.
