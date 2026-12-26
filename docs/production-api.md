# Atho Production API Guide

## Scope

This guide documents the HTTP API that exists in the current Atho repository. It is intentionally conservative: it describes what is implemented today, what is gated behind config, and what is still missing for a public production deployment.

Base URL by default:

```text
http://127.0.0.1:8080
```

With a local node running, copy this read-only smoke check:

```bash
API_URL='http://127.0.0.1:8080'
curl --fail --silent --show-error "$API_URL/api/v1/health"
curl --fail --silent --show-error "$API_URL/api/v1/status"
curl --fail --silent --show-error "$API_URL/api/v1/fees"
curl --fail --silent --show-error "$API_URL/api/v1/supply"
curl --fail --silent --show-error "$API_URL/api/v1/metrics"
```

## Production Posture

- Default bind: `127.0.0.1`
- Default mode: read-only
- Default wallet/admin/mining HTTP routes: disabled
- Default CORS allowlist: `https://atho.io`, `https://www.atho.io`
- Default rate limit: `180` requests/minute
- Default heavy rate limit: `90` requests/minute
- Default max response size: `1,048,576` bytes

There is **no built-in authentication layer** in the HTTP API. For now, treat it as:

- safe for local use,
- safe for public read-only use only through a TLS front end that forwards to loopback,
- not suitable for exposing privileged write operations directly to the internet.

The in-process HTTP server refuses non-loopback binds because it does not
provide TLS itself. Per-IP rate-limit records expire after 60 seconds and each
map is capped at 4,096 identities. Declared oversized bodies are rejected from
their headers before allocation. The bounded request queue returns `503` when
saturated, and the HTTP accept loop follows clean node shutdown. The current
`tiny_http` transport does not expose accepted sockets for an Atho-enforced
absolute body-delivery deadline, so the required reverse proxy must set
header/body timeouts, connection caps, TLS, authentication where needed, and
public rate limits.

The direct HTTP bind helper also enforces loopback-only resolved addresses;
calling it outside the normal startup path does not bypass this policy. Disabled
POST routes and disallowed origins are rejected before the application reads
their bodies or accepts `Expect: 100-continue`. These checks do not replace the
front end's transport deadlines.

Operator RPC is separate from this HTTP API and must never be forwarded by the
public wallet proxy. Mainnet defaults enable owner-only cookie authentication
without a shared default password. Development-network defaults remain unchanged;
explicit operator configuration can override authentication settings. RPC binds
remain loopback-only regardless. Cookie, node-identity, peer-identity book and
operator-config writes use randomly named, exclusively created temporary files,
with owner-only permissions from creation on Unix, before atomic publication.
This prevents fixed temporary symlinks from redirecting writes, not a compromised
host or writable parent directory from controlling the node.

## Environment Controls

| Variable | Purpose | Default |
| --- | --- | --- |
| `ATHO_API_ENABLED` | Enable or disable HTTP API | `true` |
| `ATHO_API_BIND` | Bind address | `127.0.0.1` |
| `ATHO_API_PORT` | TCP port | `8080` |
| `ATHO_API_PUBLIC_READ_ONLY` | Read-only profile flag | `true` |
| `ATHO_API_ADMIN_ENABLED` | Reserved admin flag | `false` |
| `ATHO_API_WALLET_ENABLED` | Enables raw transaction broadcast routes | `false` |
| `ATHO_API_MINING_ENABLED` | Enables mining/operator template and submission routes | `false` |
| `ATHO_API_ALLOWED_ORIGINS` | Comma-separated CORS allowlist | `atho.io` origins |
| `ATHO_API_RATE_LIMIT_ENABLED` | Enable request throttling | `true` |
| `ATHO_API_RATE_LIMIT_RPM` | Standard request rate | `180` |
| `ATHO_API_HEAVY_RATE_LIMIT_RPM` | Heavy endpoint rate | `90` |
| `ATHO_API_TRUST_LOOPBACK_PROXY` | Use one numeric `X-Forwarded-For` address for rate limits only when the connection is loopback | `false` |
| `ATHO_API_MAX_RESPONSE_BYTES` | Response cap | `1,048,576` |
| `ATHO_EXPLORER_INDEX_ENABLED` | Explorer index maintenance | `true` |
| `ATHO_EXPLORER_SNAPSHOT_ENABLED` | Explorer snapshot persistence | `true` |

## Error Model

Enable proxy-IP trust only when the loopback reverse proxy **overwrites** `X-Forwarded-For` with `$remote_addr` (not `$proxy_add_x_forwarded_for`). Direct/non-loopback peers, malformed/multiple-address values, duplicate headers and disabled trust use the socket identity. Never enable this flag behind a proxy that passes through client-supplied identities. No authentication or write permission is granted by the header; standard/heavy admission limits remain in force per identity.

Common JSON error `code` values:

- `not_found`
- `invalid_input`
- `method_not_allowed`
- `wallet_api_disabled`
- `mining_api_disabled`
- `node_not_synced`
- `stale_block`
- `rejected_transaction`
- `rejected_block`
- `rejected_header`
- `origin_not_allowed`
- `rate_limited`
- `response_too_large`
- `request_too_large`
- `explorer_index_not_ready`
- `block_body_unavailable`
- `transaction_not_canonical`
- `batch_limit_exceeded`
- `duplicate_input`
- `stale_tip`

Consensus-relevant raw transaction submissions may also surface mapped validation/RPC errors such as:

- noncanonical raw transaction rejection
- legacy lock format rejection
- wrong-network or invalid witness/signature rejection

## Authentication and Exposure

| Endpoint class | Auth in repo | Recommended exposure |
| --- | --- | --- |
| Public read endpoints | None | Reverse proxy + rate limit + TLS |
| Transaction broadcast endpoints | None, but disabled unless wallet API enabled | Local only |
| Admin endpoints | Not exposed via HTTP routes in current repo | Keep absent or authenticated externally |
| Wallet secret management | Not exposed via HTTP routes | Do not expose |

## Implemented Read Endpoints

All endpoints below are `GET` unless stated otherwise.

| Path | Purpose | Request parameters | Response summary | Auth | Rate limit class | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `/api/v1/health` | Health/readiness snapshot | none | API online flag, network, sync/readiness labels, timestamp/clock safety | None | Standard | Implemented |
| `/api/v1/status` | Full status overview | none | Node status, timestamp range, clock gate, API flags, sync and peer summaries | None | Standard | Implemented |
| `/api/v1/tip` | Chain tip summary | none | Tip hash, height, timestamp | None | Standard | Implemented |
| `/api/v1/chain/tip` | Verifiable light-client tip | none | Exact header, hash, height, cumulative chainwork, sync context | None | Standard | Implemented |
| `/api/v1/chain/checkpoints` | Informational finalized checkpoint metadata | none | Checkpoint hash/work/ruleset with explicit unpinned warning | None | Standard | Implemented |
| `/api/v1/headers?from=&count=` | Contiguous canonical headers | start height, maximum 512 | Exact header bytes and chainwork at one observed tip | None | Heavy | Implemented |
| `/api/v1/headers/<height>` | Canonical header by height | height path | Exact header bytes and metadata | None | Standard | Implemented |
| `/api/v1/block/{height\|hash}/<value>/header` | Header by immutable reference | height or hash path | Exact header bytes and canonicality flags | None | Heavy | Implemented |
| `/api/v1/block-filters?from=&count=` | Contiguous compact filters | start height, maximum 512 | Pruning-safe GCS bytes, filter hashes, chained headers, and observed tip | None | Heavy | Implemented |
| `/api/v1/block-filter/{height\|hash}/<value>` | Compact filter by immutable reference | height or hash path | `atho-gcs-v1` bytes and header-chain metadata | None | Heavy | Implemented |
| `/api/v1/events` | Resumable live event delivery | WebSocket upgrade; optional durable cursor and known tip | Same gap-aware chain/mempool change contract as `/network/changes` | None | Heavy | Implemented |
| `/api/v1/capabilities` | API feature discovery | none | Light-client, pruning, broadcast, and future-feature flags | None | Standard | Implemented |
| `/api/v1/limits` | API limit discovery | none | Batch, request, response, and raw-chunk caps | None | Standard | Implemented |
| `/api/v1/blocks/latest?limit=N` | Latest block list | `limit` | Recent block summaries | None | Heavy | Implemented |
| `/api/v1/block/height/<height>` | Block by height | height path | Block detail | None | Heavy | Implemented |
| `/api/v1/block/hash/<hash>` | Block by hash | hash path | Block detail | None | Heavy | Implemented |
| `/api/v1/tx/<txid>` | Transaction detail | txid path | Raw tx/detail view | None | Heavy | Implemented |
| `/api/v1/tx/<txid>/proof` | Transaction inclusion proof | txid path | SHA3-384 branch, exact header, raw transaction, observed tip | None | Heavy | Implemented |
| `/api/v1/tx/<txid>/status` | Tip-bound transaction status | txid path | Mempool/confirmed/reorg state and proof path | None | Heavy | Implemented |
| `/api/v1/tx/<txid>/assurance` | Advisory settlement assessment | txid path, optional `exposure_atoms` | Confirmation state, evidence, health gates, and blockers | None | Heavy | Implemented |
| `/api/v1/tx/<txid>/spending/<output_index>` | Locate a known prevout spender | txid and output-index paths | Mempool/canonical spender, replacement policy, and pruned-history completeness | None | Heavy | Implemented |
| `/api/v1/outpoint/<txid>/<output_index>` | Source output and current status | txid and output-index paths | Output value/script, confirmation and spender status bound to a tip | None | Standard | Implemented |
| `/api/v1/address/<address>?limit=&offset=` | Address summary/history | address path, paging | Balance-ish summary and address activity | None | Heavy | Implemented |
| `/api/v1/address/<address>/utxos?limit=&offset=` | Address UTXOs | address path, paging | UTXO list | None | Heavy | Implemented |
| `/api/v1/mempool` | Full mempool listing view | paging-style query when supported | Mempool entries | None | Heavy | Implemented |
| `/api/v1/mempool/summary` | Lightweight mempool summary | none | Counts, totals, first-seen replacement policy, zero-confirmation warning | None | Standard | Implemented |
| `/api/v1/mempool/fee-estimate` | Lightweight fee estimate | optional `tx_vsize` | Required floor plus block-space fee suggestions and pressure stats | None | Standard | Implemented |
| `/api/v1/mempool/tx/<txid>` | Single mempool tx | txid path | Tx summary if present | None | Heavy | Implemented |
| `/api/v1/metrics` | Operator metrics snapshot | none | Node, peer, mempool, chain, mining, emission, and traffic gauges | None | Standard | Implemented |
| `/api/v1/fees` | Policy summary | none | Consensus minimum, extra-tip guidance, dust and size policy | None | Standard | Implemented |
| `/api/v1/network/fees` | Fee-policy compatibility alias | none | Exact same payload as `/api/v1/fees` | None | Standard | Implemented |
| `/api/v1/inflation` | Focused inflation snapshot | none | Soft-cap milestone, annualized issuance, circulating supply, live inflation rate | None | Standard | Implemented |
| `/api/v1/supply` | Supply and emission view | none | Exactly 15.875M ATHO finite-era soft cap, no hard maximum, tail status, current reward, annual issuance, adaptive block-limit state, tip/dust constants | None | Standard | Implemented |
| `/api/v1/mining/info` | Mining readiness view | none | Sync, reward address, template readiness, and blocked reason data | None in repo | Standard | Implemented when `ATHO_API_MINING_ENABLED=1` |
| `/api/v1/mining/template` | Full current block template | none | Candidate block template with header bytes, full block body, and current adaptive limit | None in repo | Heavy | Implemented when `ATHO_API_MINING_ENABLED=1` |
| `/api/v1/mining/template/summary` | Lighter mining template view | none | Height, target, tx count, fees, active block limit, header bytes, coinbase txid | None in repo | Standard | Implemented when `ATHO_API_MINING_ENABLED=1` |
| `/api/v1/peers/summary` | Peer summary | none | Peer counts, roles, anchors, outbound network groups/address families, manual-peer count, quality, failures, limits, and latency | None | Standard | Implemented |
| `/api/v1/network` | Network overview | none | Network name/id, API profile, sync profile | None | Standard | Implemented |
| `/api/v1/network/stats` | Aggregated network stats | none | Stats/difficulty/hashrate-like info | None | Heavy | Implemented |
| `/api/v1/network/reorgs` | Reorg and settlement status | optional `limit` | Durable events, transaction outcomes, settlement guard | None | Standard | Implemented |
| `/api/v1/network/settlement-evidence` | Bounded advisory evidence | optional `limit` | Fork, validated conflict, observer, and partial-work summaries | None | Standard | Implemented |
| `/api/v1/network/changes` | Incremental chain/mempool synchronization | optional `after_sequence`, `limit`, `known_tip_hash` | Durable cursor, canonical tip, gap detection, rescan signal, and sequenced changes | None | Standard | Implemented |
| `/api/v1/network/hashrate` | Hashrate summary | none | Estimated hashrate | None | Standard | Implemented |
| `/api/v1/network/uptime` | Uptime summary | none | Uptime data | None | Standard | Implemented |
| `/api/v1/network/peers` | Peer list view | none | Peer details | None | Heavy | Implemented |
| `/api/v1/network/inflation` | Inflation alias route | none | Same live inflation snapshot as `/api/v1/inflation` | None | Standard | Implemented |
| `/api/v1/network/supply` | Supply alias route | none | Same supply and emission data | None | Standard | Implemented |
| `/api/v1/network/difficulty` | Difficulty summary | none | Difficulty metrics | None | Standard | Implemented |
| `/api/v1/network/blocktime` | Block interval summary | none | Blocktime metrics | None | Standard | Implemented |

Field semantics are documented in [API](api.md); exact monetary and block-limit
rules are documented in [Consensus](consensus.md).

After an initial canonical snapshot, incremental consumers must persist both
`next_after_sequence` and `applied_tip.hash`. A response with
`gap_detected=true`, `feed_continuous_from_known_tip=false`, or
`rescan_required=true` requires a canonical rescan before settlement continues.
Process every page while `has_more=true`; block events carry their previous hash
for continuity checks. A former tip can be noncanonical during a valid
disconnect replay, so `known_tip_is_canonical=false` alone does not require a
rescan. Clear the consumer's projected unconfirmed set on `mempool_reset`; it
marks process startup because the node mempool is not persisted. The feed
retains 4,096 changes. Reorg history, the
corresponding disconnect/connect feed batch, and removal of the fail-closed
reorg marker commit atomically.

Launch V1 mempool admission is first-seen with replacement disabled. API
acceptance of an unconfirmed payment is not settlement; the relevant responses
publish `replacement_policy=disabled_first_seen` and
`zero_confirmation_safe=false`. Wallet activity additionally publishes
confirmation counts, required settlement depth, eligibility, quarantine state,
and a machine-readable quarantine reason.

## Implemented Read-Only POST Endpoints

These bounded POST requests are reads, do not require
`ATHO_API_WALLET_ENABLED`, and use the heavy rate-limit class.

| Path | Purpose | Request body | Hard item limit | Status |
| --- | --- | --- | --- | --- |
| `/api/v1/tx/test-accept` | Run full transaction admission without inserting or relaying | canonical raw transaction hex, plain or JSON | one standard transaction | Implemented |
| `/api/v1/tx/status/batch` | Track transactions under one tip and mempool view | `{"txids":[...]}` | 64 unique txids | Implemented |
| `/api/v1/tx/proofs/batch` | Resolve independent transaction-inclusion proofs at one observed tip | `{"txids":[...],"include_transaction":true}` (raw bytes opt-in) | 64 unique txids; bounded response; halve a batch on HTTP 413 | Implemented |
| `/api/v1/outpoints/status/batch` | Resolve selected-input status under one read snapshot | `{"outpoints":[{"txid":"...","output_index":0}]}` | 64 unique outpoints | Implemented |
| `/api/v1/mempool/conflicts/query` | Find first-seen mempool transactions reserving selected inputs | same outpoint body | 64 unique outpoints | Implemented |
| `/api/v1/blocks/raw/batch` | Fetch chunks for block hashes selected by the wallet | block hash, optional offset/limit and expected tip | 16 items; 256 KiB raw total | Implemented |
| `/api/v1/wallet/sync` | Return one tip/mempool-consistent wallet scan with UTXOs, activity, balances, maturity and verification links | addresses, independent address/result cursors, optional result limit, expected tip and mempool fingerprint | 256 unique addresses (negotiate advertised limit); 1-1,024 results per vector/page (default 64); existing byte/rate/admission limits | Implemented; preferred mobile route |
| `/api/v1/wallet/utxos/query` | Compatibility alias over the wallet scanner | same as wallet sync | same | Implemented |
| `/api/v1/wallet/history/query` | Compatibility alias over the wallet scanner | same as wallet sync | same | Implemented |
| `/api/v1/wallet/balance/query` | Compatibility alias over the wallet scanner | same as wallet sync | same | Implemented |
| `/api/v1/wallet/txs/query` | Compatibility alias over the wallet scanner | same as wallet sync | same | Implemented |

Wallet sync does not depend on per-address explorer queries. It uses the
dedicated wallet index when current, falls back to canonical node state, and
returns `409 stale_wallet_snapshot` if a caller's expected tip or mempool
fingerprint no longer matches.

The request body limit is 128 KiB and the normal configured response cap still
applies. Full proof behavior and client verification are specified in
[Mobile Light-Client API](mobile-light-client-api.md).

## Implemented Write Endpoints

These routes are `POST` and are disabled by default.

| Path | Purpose | Request body | Response | Auth | Recommended exposure | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `/api/v1/tx/broadcast` | Submit raw transaction | JSON with `raw_tx_hex` or accepted alias keys, or plain body hex | Broadcast result / rejection | None in repo | Local only | Implemented when `ATHO_API_WALLET_ENABLED=1` |
| `/api/v1/tx/sendraw` | Alias of broadcast | same | same | None in repo | Local only | Implemented when `ATHO_API_WALLET_ENABLED=1` |
| `/api/v1/sendrawtransaction` | Alias of broadcast | same | same | None in repo | Local only | Implemented when `ATHO_API_WALLET_ENABLED=1` |
| `/api/v1/mining/submitblock` | Submit solved raw block | JSON with `raw_block_hex` or accepted alias keys, or plain body hex | Block acceptance or stale/rejection result | None in repo | Local only | Implemented when `ATHO_API_MINING_ENABLED=1` |
| `/api/v1/submitblock` | Alias of solved block submit | same | same | None in repo | Local only | Implemented when `ATHO_API_MINING_ENABLED=1` |
| `/api/v1/mining/submitheader` | Submit raw block header | JSON with `raw_header_hex` or accepted alias keys, or plain body hex | Header acceptance or rejection result | None in repo | Local only | Implemented when `ATHO_API_MINING_ENABLED=1` |
| `/api/v1/submitheader` | Alias of raw header submit | same | same | None in repo | Local only | Implemented when `ATHO_API_MINING_ENABLED=1` |

Request and response examples are kept in [API](api.md) and
[Mining RPC And Operator Endpoints](mining-rpc.md).

## Security Notes By Endpoint Family

### Health and status

- Safe to expose behind a reverse proxy.
- Avoid leaking internal topology details to untrusted public consumers unless needed.

### Block/tx/address explorer endpoints

- Heavy endpoints should stay paginated.
- Keep `ATHO_API_MAX_RESPONSE_BYTES` enabled.
- Use CDN/cache only for stable block data, not for mempool state.

### Raw transaction submission

- Must remain behind the mempool validation path.
- Never bypass canonical decode or witness validation.
- Keep this local-only unless authentication and abuse controls are added outside the node.

### Mining template and submission routes

- `getblocktemplate`-style routes are intended for local pool daemons, not for unauthenticated public exposure.
- `submitblock` feeds the normal node block-validation path and is the main pool-side write endpoint.
- `submitheader` performs contextual header validation, including branch-derived
  active difficulty rules, the median-time-past lower bound, the separate
  local 30-minute future bound, active version, founder anchors, and SHA3-384 PoW, then updates the
  sync view. It does not replace full block submission.
- Keep all mining write routes local-only unless you add external authentication and transport controls.

Wallet transaction construction is documented in [API](api.md). Address proof
handling is documented in [Message Signing](message-signing.md). Neither path
exposes private keys through HTTP.

## Missing or Incomplete Production APIs

The following areas are implied by product goals but are **not** complete HTTP contracts in the current repo:

| Area | Current status | Note |
| --- | --- | --- |
| Authenticated admin HTTP API | Missing | Current repo intentionally does not expose it |
| Wallet secret-management HTTP API | Missing | Good for safety; keep it that way unless designed carefully |
| Public mining-control HTTP API | Implemented but local-only by posture | Present for operator tooling; expose remotely only through a separate authenticated encrypted gateway |
| Metrics endpoint | Implemented | JSON operator snapshot at `/api/v1/metrics` |
| Formal versioned public API schema | Incomplete | Current routes are stable enough for local use, not yet a polished public contract |

## Recommended Production Deployment Policy

1. Keep the API bound to loopback by default.
2. Put any public read-only exposure behind:
   - same-host TLS termination,
   - request limits,
   - response caching where appropriate,
   - IP and origin policy.
3. Keep transaction broadcast routes local-only unless an explicit public mempool gateway is intentionally built.
4. Keep mining template and submission routes local-only unless an explicit authenticated operator plane is built outside the node.
5. Do not expose wallet, seed, mnemonic, or private-key operations via this HTTP surface.

A production mobile-wallet backend should additionally run in archive mode if
it promises historical block bodies or transaction inclusion proofs, proxy both
HTTPS and WSS, and enable `ATHO_API_WALLET_ENABLED=1` only on the transaction
broadcast service. Compact filters, filter headers, canonical headers, outpoint
status, proof lookup, raw-block batching, durable change polling, and resumable
WebSocket events are node endpoints; TLS, abuse controls, independent-node
diversity, and custody remain deployment responsibilities.

## Tests Covering The HTTP Surface

Representative current tests include:

`python3 scripts/test_mobile_api_batches.py target/release/athod` starts only disposable loopback regnet processes. It checks canonical raw-proof parity, opt-in/default proxy identity behavior, duplicate/malformed header fallback and per-client throttling. It never opens an existing chain/wallet or relaxes production admission limits.

- health route readiness test
- hidden write/admin route reachability tests
- invalid input routing tests
- mempool route behavior tests
- raw transaction submission acceptance/rejection tests
- mining template and solved-block submission route tests
- metrics route snapshot test
- legacy lock rejection via `sendrawtransaction`
- noncanonical raw transaction rejection via `sendrawtransaction`
- pruning-safe compact-filter construction and header chaining
- WebSocket upgrade, initial event delivery, and durable resume cursors

## Production Readiness Verdict

For **local and controlled read-only use**, the API is in good shape.

For **public production exposure**, it is **not yet sufficient by itself** because:

- there is no built-in authentication layer,
- write surfaces rely on external operator discipline,
- and the public contract documentation is only now catching up with the code.

Pair public API deployment with the controls in
[Production Deployment Guide](production-deployment.md) and the
release checks in [Testing](testing.md).

## Exchange Integration Boundary

The implemented API is a node and explorer surface, not an exchange customer
ledger or custody service. It already provides the chain, address, UTXO,
transaction, fee, broadcast, reorg, settlement-status, and incremental-change
primitives normally consumed by exchange software. Exchanges must still own
deposit-to-customer mapping, atomic cursor and ledger storage, idempotent
withdrawals, approvals, hot/cold custody, compliance, and multi-node failover.

Privileged exchange traffic should use authenticated local RPC or a private
mTLS gateway. Do not expose wallet-enabled HTTP routes as a public custody API.
See [Exchange Integration](exchange-integration.md) for the recommended
architecture and testnet acceptance checklist.
