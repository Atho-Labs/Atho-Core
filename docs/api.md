# API

Atho includes a local HTTP API for node status, explorer, network, block, transaction, mempool, fee and optional-tip policy, supply, peer information, mining/operator reads, and a lightweight metrics snapshot.

For the stricter production-facing contract, endpoint classifications, and
deployment caveats, see
[Production API Guide](production-api.md). Exchange and custody
teams should also read [Exchange Integration](exchange-integration.md).
Mobile-wallet integrations should read
[Mobile Light-Client API](mobile-light-client-api.md).

## Start The API

The API starts with `athod` by default.

```bash
cargo run -p atho-node --bin athod -- --network testnet
```

Default base URL:

```text
http://127.0.0.1:8080
```

Health check:

```bash
curl http://127.0.0.1:8080/api/v1/health
```

Quick read-only smoke check:

```bash
API_URL='http://127.0.0.1:8080'
curl "$API_URL/api/v1/status"
curl "$API_URL/api/v1/tip"
curl "$API_URL/api/v1/fees"
curl "$API_URL/api/v1/inflation"
curl "$API_URL/api/v1/supply"
curl "$API_URL/api/v1/metrics"
```

## Configuration

Useful environment variables:

- `ATHO_API_ENABLED`
- `ATHO_API_BIND`
- `ATHO_API_PORT`
- `ATHO_API_PUBLIC_READ_ONLY`
- `ATHO_API_WALLET_ENABLED`
- `ATHO_API_MINING_ENABLED`
- `ATHO_API_ALLOWED_ORIGINS`
- `ATHO_API_RATE_LIMIT_ENABLED`
- `ATHO_API_RATE_LIMIT_RPM`
- `ATHO_API_HEAVY_RATE_LIMIT_RPM`
- `ATHO_API_MAX_RESPONSE_BYTES`

Defaults are local, read-only, rate-limited, and CORS-restricted.

## Read Endpoints

Node metadata advertises both native signature profiles, including exact key
and signature sizes, fee basis, verification work, and common typo-check lengths
(`17` display / `14` URI). `stateless_signing` is true and
`persistent_signing_counter` false for both. The descriptor explicitly reports
`profile_hidden_from_address_decoding: false`; uniform checks are not anonymity.
No secret keys are returned, only their encoded lengths. See
[Signature Profiles](signature-profiles.md) for wallet and offline requirements.

- `GET /api/v1/health`
- `GET /api/v1/status`
- `GET /api/v1/tip`
- `GET /api/v1/chain/tip`
- `GET /api/v1/chain/checkpoints`
- `GET /api/v1/headers?from=0&count=128`
- `GET /api/v1/headers/<height>`
- `GET /api/v1/block-filters?from=0&count=128`
- `GET /api/v1/block-filter/height/<height>` (also `/hash/<hash>`)
- `GET /api/v1/events?after_sequence=<cursor>&known_tip_hash=<hash>` (WebSocket upgrade)
- `GET /api/v1/block/height/<height>/header` (also `/hash/<hash>/header`)
- `GET /api/v1/capabilities`
- `GET /api/v1/limits`
- `GET /api/v1/blocks/latest?limit=10&offset=0`
- `GET /api/v1/block/height/<height>/summary` (also `/hash/<hash>/summary`)
- `GET /api/v1/block/height/<height>/transactions?offset=0&limit=25` (also `/hash/<hash>/transactions`)
- `GET /api/v1/block/height/<height>/raw?offset=0&limit=65536` (also `/hash/<hash>/raw`)
- `GET /api/v1/block/height/<height>`
- `GET /api/v1/block/hash/<hash>`
- `GET /api/v1/tx/<txid>/summary`
- `GET /api/v1/tx/<txid>/inputs?offset=0&limit=25`
- `GET /api/v1/tx/<txid>/outputs?offset=0&limit=25`
- `GET /api/v1/tx/<txid>`
- `GET /api/v1/tx/<txid>/assurance?exposure_atoms=<atoms>`
- `GET /api/v1/tx/<txid>/proof`
- `GET /api/v1/tx/<txid>/status`
- `GET /api/v1/tx/<txid>/spending/<output_index>`
- `GET /api/v1/outpoint/<txid>/<output_index>`
- `GET /api/v1/address-check?input=<address-or-percent-encoded-atho-uri>`
- `GET /api/v1/address/<address>?limit=25&offset=0&min_confirmations=6`
- `GET /api/v1/address/<address>/utxos?limit=25&offset=0&min_confirmations=6`

Transaction lookup must distinguish archival records from the active chain.
A retained transaction in a disconnected block is not confirmed:
`getrawtransaction` refuses a stale chain record and the HTTP explorer lookup
returns `409 transaction_not_canonical`. Canonical indexes are restored when a
block rejoins the active chain. Treat ambiguous broadcast timeouts as unknown
outcomes: retain the transaction ID and query it rather than creating another
payment. Confirmed-spender lookups still have a chain-scan cost (FABLE-080);
keep API resource controls in place.

Address summary and UTXO responses include the derived, display-only
`typo_check` in grouped `XX-XXXX-XXXX-XXXX` form. Canonical transaction output
pages expose `address_typo_check` next to `address_hint` when the locking script
is a standard address payload. See [Address Typo Check](address-typo-check.md).

The address-check endpoint is the search-box integration contract for explorer
frontends. It accepts a native address or an `atho:` payment URI and returns the
derived display and compact checks, the supplied URI check when present,
`check_status` (`absent`, `match`, or `mismatch`), and an `address_path`.
`navigation_allowed` remains `true` for valid same-network addresses even when
the supplied check mismatches; frontends should show a warning, not block the
user. Invalid addresses, malformed checks, and wrong-network inputs return a
400 response.

## Read-Only Batch Endpoints

- `POST /api/v1/tx/test-accept` (non-mutating full consensus and mempool-policy preflight)
- `POST /api/v1/tx/status/batch` (up to 64 unique transaction IDs)
- `POST /api/v1/tx/proofs/batch` (up to 64 unique transaction IDs; optional boolean `include_transaction` includes canonical raw transaction bytes, default false; bounded responses return HTTP 413 rather than partial proofs)
- `POST /api/v1/outpoints/status/batch` (up to 64 unique outpoints)
- `POST /api/v1/mempool/conflicts/query` (up to 64 unique outpoints)
- `POST /api/v1/blocks/raw/batch` (up to 16 block chunks and 256 KiB requested raw bytes)
- `POST /api/v1/wallet/sync` (preferred tip-consistent wallet snapshot; up to 64 unique addresses)
- `POST /api/v1/wallet/utxos/query` (wallet-sync compatibility alias)
- `POST /api/v1/wallet/history/query` (wallet-sync compatibility alias)
- `POST /api/v1/wallet/balance/query` (wallet-sync compatibility alias)
- `POST /api/v1/wallet/txs/query` (wallet-sync compatibility alias)

These POST routes are read-only and remain available without enabling wallet
broadcast. They are bounded by a 128 KiB body cap, the heavy-request rate
limit, and the configured response cap. See the mobile light-client guide for
request bodies, proof verification, pruning behavior, and the trust model.
Wallet pages use independent address and result cursors. Pin follow-up pages to
the first response's tip hash and mempool fingerprint; a mismatch returns 409
and requires restarting the partial scan.

Transaction preflight accepts the broadcast raw-transaction body but never
inserts or relays the transaction. Consensus or policy rejection is returned as
HTTP 200 with `allowed=false`; malformed bytes and node-readiness failures are
request-level errors. Status and outpoint batches return per-item errors under
one observed tip. Conflict queries use the mempool's indexed first-seen input
reservations. Raw-block batches accept hashes selected by the caller and
support optional tip pinning. Clients normally select those hashes through the
pruning-safe compact-filter routes documented in the mobile light-client guide.
- `GET /api/v1/mempool`
- `GET /api/v1/mempool/summary`
- `GET /api/v1/mempool/fee-estimate?tx_vsize=590`
- `GET /api/v1/mempool/tx/<txid>`
- `GET /api/v1/metrics`
- `GET /api/v1/fees`
- `GET /api/v1/network/fees` (compatibility alias of `/api/v1/fees`)
- `GET /api/v1/inflation`
- `GET /api/v1/supply`
- `GET /api/v1/mining/info`
- `GET /api/v1/mining/template`
- `GET /api/v1/mining/template/summary`
- `GET /api/v1/peers/summary`
- `GET /api/v1/network`
- `GET /api/v1/network/inflation`
- `GET /api/v1/network/stats`
- `GET /api/v1/network/reorgs?limit=20`
- `GET /api/v1/network/settlement-evidence?limit=20`
- `GET /api/v1/network/changes?after_sequence=0&limit=100&known_tip_hash=<hash>`
- `GET /api/v1/network/hashrate`
- `GET /api/v1/network/uptime`
- `GET /api/v1/network/peers`
- `GET /api/v1/network/supply`
- `GET /api/v1/network/difficulty`
- `GET /api/v1/network/blocktime`

Use the summary and paged routes for public explorers. Block transaction pages
and transaction input/output pages are capped at 50 items. The existing block
detail URL returns its original full JSON for small blocks. For large blocks it
returns header and size metadata plus the first transaction-summary page,
`detail_mode: "paged"`, `transactions_page`, and `raw_chunks_path` instead of
failing with `response_too_large`. Passing `offset` or `limit` to that URL
requests paged mode explicitly. Request later transactions through the
`/transactions` route. The `/raw` route returns up to 65,536 canonical bytes
per call as `data_hex`, with `offset`, `returned_bytes`, `total_bytes`,
`next_offset`, `has_more`, and `chunk_sha3_384`. Advance `offset` by
`next_offset` until `has_more` is false, then decode the concatenated hex to
recover the full archived block. The chunk limit shrinks automatically if an
operator configures a smaller HTTP response cap. The explorer exposes this as
Download Raw Block. The full transaction URL can still return
`response_too_large` for a large transaction; use its summary and paged
input/output routes. Do not raise the response cap merely to render a large
record in a browser. Large detail reads share a two-request concurrency
budget; excess reads return `server_busy` (503), while status and transaction
broadcast remain available. Pruned nodes may return
`block_body_unavailable` (410) for a body they no longer retain; block summaries
remain available from archive metadata.

The explorer index checkpoint is written after at most 16 rapidly arriving
blocks, after 60 seconds, or on clean shutdown. A restart accepts an older
checkpoint only when its saved tip is still on the canonical chain, then replays
the missing blocks before serving current index and statistics.

`GET /api/v1/peers/summary` includes per-peer transport health: persisted
anchor state, successful sessions, useful block/header/transaction counts,
invalid responses, stalls, resource-limit hits, dropped outbound messages, and
average validation latency. Byte counters remain observability data and do not
increase peer quality.

`GET /api/v1/status` includes `network_privacy`, covering whether default PQC
transport encryption is required, the local public node ID, public node key,
identity file path, rekey thresholds, encrypted feature negotiation, tx relay
batching, authenticated peer count, known peer identity count, status, and
warning. Peer diagnostics include public peer node IDs and continuity status.
Private node identity keys and live session keys are not returned by the API.

`GET /api/v1/status` also includes persistent `pruning` health. The object
reports the frozen `500000`-block depth, indexed retained raw bytes, highest
pruned height, cumulative pruned blocks and reclaimed bytes, pending flat-file
deletions, last attempt and success, and the last error. A pending file can
continue consuming physical disk after its bytes leave `retained_raw_bytes`.
A false `healthy` value does not change block validity, but it means filesystem
cleanup is incomplete and must be investigated. `GET /api/v1/health` exposes
the compact `prune_healthy` signal for alerting.

`GET /api/v1/status` includes `blockchain_size_bytes`, the current logical byte
size of all regular files in the selected network's node-data directory. This
is the complete local blockchain footprint shown by the desktop client and
includes the block archive, chain database/state, side-branch records, and
rebuildable indexes or snapshots. Symlinks are excluded so the measurement
cannot escape the configured data tree.

`GET /api/v1/status` also exposes `timestamp_status`, containing
`local_time_unix`, `local_max_timestamp`, `median_time_past`,
`next_block_min_timestamp`, `next_block_max_timestamp`, and
`clock_safe_to_mine`. The minimum is deterministic `MTP + 1 second` and the
reported next-block maximum is the effective live ceiling. After stalled-chain
activation at block `1` on every network, that ceiling is local wall time plus
30 minutes. Mining is safe only when the applicable bounds overlap;
`/api/v1/health` and `gethealth` surface the same clock gate.

`GET /api/v1/network/reorgs` returns newest-first persistent reorg events,
transaction outcomes, reorg counters, and the automated-settlement guard.
`GET /api/v1/status` and `GET /api/v1/network/stats` include the same summary.
A depth-2-or-greater reorg reports settlement as paused until 20 clean blocks
have extended the winning tip and an operator has acknowledged the retained
event with the confirmed local-write `acknowledgereorg <sequence>` RPC command.
The API reports the guard but cannot pause an external exchange or merchant
system; integrations must enforce it.

For exchange integrations, persist the chain-change cursor and applied tip in
the same database transaction as deposit-ledger changes, and identify a deposit
by `txid` plus output index. The API does not assign deposits to customers or
make withdrawal requests idempotent. Those are exchange-owned accounting
responsibilities described in [Exchange Integration](exchange-integration.md).

`GET /api/v1/tx/<txid>/assurance` returns the optional fail-closed settlement
assessment described in [Settlement Assurance](settlement-assurance.md). It
reports the normal six-confirmation wallet state separately from advisory fast
eligibility. `consensus_finality` is always false. The evidence endpoint omits
observer signatures and public key bytes while exposing bounded operational
summaries and hashed peer-source fingerprints.

`GET /api/v1/network/changes` is the durable incremental-consumer surface. It
returns sequenced block-connect, block-disconnect, mempool-reset, mempool-add,
and mempool-remove events plus `oldest_sequence`, `latest_sequence`,
`next_after_sequence`, `gap_detected`, `cursor_ahead`, `known_tip_is_canonical`,
and
`feed_continuous_from_known_tip`, `applied_tip`, and `rescan_required`. At most
4,096 events are retained. Block events include `previous_block_hash`. After an
initial canonical snapshot, persist `next_after_sequence` and
`applied_tip.hash` together and provide that hash on the next call. Do not move
the consumer tip directly to `canonical_tip` while `has_more=true`; apply each
page first. During a valid reorg replay, `known_tip_is_canonical` can be false
because the supplied tip was just disconnected; continuity is established by
the ordered disconnect/connect events. Rebuild from canonical state whenever
`rescan_required=true`. Clear the consumer's projected mempool when a
`mempool_reset` event appears; the node emits it after restart because its
mempool is deliberately not persisted. The
reorg event, its change batch, and deletion of the fail-closed pending marker
are committed atomically.

`GET /api/v1/tx/<txid>/spending/<output_index>` reports a known mempool or
canonical transaction spending that prevout. `confirmed_lookup_complete=false`
means a pruned node cannot prove the absence of an older canonical spender from
its retained body history. The active Launch V1 policy is
`replacement_policy=disabled_first_seen`; `zero_confirmation_safe` remains
false.

## Confirmation Policy

Normal transactions are consensus-spendable after 1 confirmation. Additional confirmation depth is wallet, merchant, exchange, or application policy. Address summary and UTXO endpoints accept `min_confirmations` or `minconf` so callers can filter balances and spend candidates without changing consensus rules. When omitted, the node uses the official wallet default of 6 confirmations.

`GET /api/v1/tip` reports the current canonical tip only. Competing branches can
exist inside sync state while they are being compared by ancestry and
accumulated work, but they are not reported as the canonical tip until
chainstate actually switches to them.

UTXO responses include `confirmations`, `coinbase`, `required_confirmations`, `remaining_confirmations`, `meets_min_confirmations`, and `spendable`. Coinbase outputs remain unspendable until 200 inclusive confirmations regardless of the caller's selected normal transaction policy.

Non-coinbase `lock_time` is serialized and committed to the transaction ID but
does not currently provide Bitcoin-style absolute or relative timelock
semantics. Coinbase uses the same field for the separately enforced exact
height commitment.

## Uptime Fields

`GET /api/v1/network/stats` and `GET /api/v1/network/uptime` expose actual node-process uptime through `node_uptime_seconds`, `node_uptime`, and `node_started_at_unix`. The legacy-compatible `network_uptime_seconds` and `network_uptime` fields now mirror node uptime for explorer display accuracy. Chain age from the fixed genesis timestamp is still available separately as `genesis_timestamp`, `chain_uptime_seconds`, and `chain_uptime`.

## Supply Fields

`GET /api/v1/supply`, `GET /api/v1/network/supply`, `GET /api/v1/inflation`,
`GET /api/v1/network/inflation`, and `GET /api/v1/network/stats` expose the
current bootstrap-plus-tail emission model through fields such as
`emission_model`, `decimal_places`, `atoms_per_coin`,
`current_block_reward_atoms`, `block_reward_atho`, `blocks_per_day`,
`blocks_per_year`, `annual_base_issuance_atoms`,
`annual_base_issuance_atho`, `annual_tail_issuance_atoms`,
`annual_tail_issuance_atho`, `current_annualized_issuance_atoms`,
`current_annualized_issuance_atho`, `bootstrap_supply_atoms`,
`soft_cap_display`, `soft_cap_exact_atoms`, `soft_cap_exact_atho`,
`soft_cap_height`, `soft_cap_excludes_tail_issuance`,
`has_hard_supply_cap`, `remaining_bootstrap_supply_atoms`, `tail_start_height`,
`tail_reward_atoms`, `tail_reward_atho`, `tail_active`,
`estimated_blocks_to_tail_activation`, and
`estimated_years_to_tail_activation`.

The dedicated inflation routes stay lightweight and focus on the current rate
snapshot. They add `inflation_rate_basis`, `annualized_inflation_defined`,
`annualized_inflation_rate_ratio`, and
`annualized_inflation_rate_percent`. Atho defines the live inflation rate as
annualized new issuance divided by circulating supply. At genesis, before any
matured circulation exists, the rate fields return `null` and
`annualized_inflation_defined` stays `false`.

The soft-cap fields describe the 15.875 million ATHO finite-era milestone.
`soft_cap_exact_atho` is `15875000.00000000`, and
`soft_cap_height` is `7000000`. The soft cap is not a hard maximum:
`soft_cap_excludes_tail_issuance` is `true`, `has_hard_supply_cap` is `false`,
and the permanent tail continues after that height. Legacy `has_supply_cap`
and `maximum_supply_*` fields retain their hard-cap meaning for compatibility.

The supply views also expose adaptive block-limit state through
`active_block_limit_vbytes`, `min_block_limit_vbytes`, `max_block_limit_vbytes`,
`active_block_limit_unit`, `max_block_raw_bytes`, `max_block_vbytes`,
`max_block_weight`, `max_falcon_signature_checks`,
`max_signature_verification_units`, `slh_signature_verification_units`,
`max_slh_signature_checks`,
`previous_epoch_usage_bps`, `current_epoch_usage_bps`, and
`next_epoch_direction_if_closed_now`.

Exact emission, coinbase, and genesis rules are in [Consensus](consensus.md).

## Fee Estimate Fields

`GET /api/v1/fees` and its compatibility alias `GET /api/v1/network/fees`
report `required_fee_atoms: 600`, `zero_tip_allowed: true`,
`minimum_fee_floor_unit: "profile_dependent"`,
`minimum_fee_floor_atoms_per_serialized_byte: 1`, and
`suggested_optional_tip_rate_atoms_per_vbyte: 1`. The vbyte-oriented estimate
fields remain for compatibility and priority guidance, but the consensus floor
is explicit: every non-coinbase transaction must pay at least
`max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)`.

`/api/v1/capabilities` and the fee response expose `signature_profiles` with
algorithm ID/name, exact key/signature lengths, 33-byte locks, 53-character
addresses, fee basis and deterministic verification work. IDs 1 and 2 are
Lattice and Hash; ID 3 is reserved, not spendable. A `required_fee_atoms: 600`
field is the flat floor, not the final fee for an arbitrary transaction.

`GET /api/v1/mempool/fee-estimate?tx_vsize=590` returns lightweight block-space-aware fee guidance for wallets and applications. The `tx_vsize` request parameter and response fields with `vbyte` in their names are retained for API compatibility and priority guidance. Consensus now requires the fee floor above, and wallets may add a positive tip on top when they want stronger inclusion priority. Atho still uses integer-only atoms with a 100-atom dust threshold.

In the live implementation, the miner-claimable tip is the positive remainder
above the required fee floor after subtracting total output atoms from total
input atoms. A transaction paying only the required minimum fee and no extra
tip remains consensus-valid.

The endpoint reads cached mempool metadata, walks transactions by fee rate, uses cumulative vbytes, and stops after 50 blocks of back pressure. It does not return transaction bodies. When the mempool is below one block of pressure, the baseline wallet suggestion stays at the minimum valid fee floor rather than dropping to zero.

The response includes `min_fee_rate_atoms_per_vbyte`, `block_vbytes`, `max_lookahead_blocks`, `max_scanned_vbytes`, `mempool_tx_count`, `mempool_vbytes_total`, `mempool_blocks_estimated`, `scanned_tx_count`, `scanned_vbytes`, `network_pressure`, `fee_rate_by_depth`, `suggestions`, `minimum_total_fee_atoms_for_vsize`, `suggested_total_fee_atoms_for_vsize`, and `tx_vsize_used_for_estimate`. Wallet-facing `suggestions` include `minimum`, `economy`, `normal`, `priority`, and `fast`; these are total fee targets, with any amount above the consensus minimum functioning as an inclusion-priority tip.

`block_vbytes` is the fee estimator's conservative next-block vbyte budget:
the active adaptive vbyte limit, clamped to the 3,000,000-vbyte hard ceiling.
The consensus response labels that adaptive value as `virtual_bytes`. RPC and
P2P transport ceilings stay above the hard block
serialization cap and are operational safety limits, not extra consensus rules.

The desktop wallet uses the read-only `GetWalletScanSnapshot` RPC internally.
It sends derived payment digests and receives only matching unspent outputs,
mempool-consistent reservations, snapshot height, tip identity, and wallet
activity from one node read view. The paged response also includes
`used_payment_digests` for confirmed addresses that have ever received an
output, even if every output has since been spent. This lets rotating mining
reward wallets extend discovery without downloading the global UTXO set or
losing older reward addresses. Wallet activity entries include `pending`,
`status`, `confirmations`, `settlement_confirmations_required`,
`settlement_eligible`, `settlement_quarantined`, and
`settlement_quarantine_reason`, plus `fast_settlement_eligible` and
`fast_settlement_status`. Pending entries are derived from the validated mempool so a wallet can
show received or sent payments as soon as they are admitted, while spendable
balances still come only from confirmed UTXOs. This prevents a large global UTXO
set or a tip that advances during mining from turning wallet refresh into
repeated full-set downloads. Pruned nodes mark historical activity incomplete
while still returning complete current UTXO balances.

The mempool uses a first-seen, no-replacement policy in Launch V1. Mempool
summaries expose `replacement_policy=disabled_first_seen` and
`zero_confirmation_safe=false`. A different miner or partition can still see a
conflicting transaction first, so applications must not treat local mempool
acceptance as settlement.

## Mining And Metrics

`GET /api/v1/metrics` returns a compact operator snapshot for monitoring and
third-party observability. It includes:

- node sync state
- peer counts
- mempool counts and sizes
- chain hashrate, difficulty, and blocktime gauges
- emission snapshot
- adaptive block-limit snapshot
- total bytes sent and received
- mining reward address and next target

The dedicated mining read routes require `ATHO_API_MINING_ENABLED=1`:

- `GET /api/v1/mining/info`
- `GET /api/v1/mining/template`
- `GET /api/v1/mining/template/summary`

`/api/v1/mining/info` is the best operator read for mining readiness. It
surfaces whether mining is allowed, whether the node is safe to mine, and why
template generation may be paused.

`/api/v1/mining/template` returns the full current candidate block template and
is intended for local operator tooling or pool-side daemons.

`/api/v1/mining/template/summary` returns the lighter summary form and is
better for dashboards or health checks.

## Wallet Transaction Building

The node HTTP API does not expose private-key wallet signing routes. Wallets and applications should build and sign transactions locally, use `/api/v1/mempool/fee-estimate` for required-floor and priority-fee guidance, and submit the final raw transaction through the broadcast routes below.

This separation is also the intended exchange boundary. Atho supplies
validated data, transaction construction/signing tools, and broadcast; an
exchange supplies its customer ledger, approval state machine, UTXO
reservations, hot/cold key policy, and operational controls.

Desktop and headless wallet examples are in [Commands](commands.md).

Atho uses the required serialized-byte fee floor, dust/output caps, transaction-size limits and bounded mempool policy as its transaction anti-spam controls. Wallets sign and broadcast the final canonical transaction directly; there is no transaction-level proof-of-work field or nonce.

## Message Signing

The desktop client supports local address message signing and verification in
Settings. Message proofs use the `ATHO_MESSAGE_SIGN_V1` domain and are not valid
transaction signatures.

The HTTP API does not expose private-key message signing. See
[Message Signing](message-signing.md) for the copy/paste proof format.

## Write Endpoints

The API has transaction broadcast routes, but they are disabled by default unless `ATHO_API_WALLET_ENABLED=1`.

- `POST /api/v1/tx/broadcast`
- `POST /api/v1/tx/sendraw`
- `POST /api/v1/sendrawtransaction`

The mining submission routes are disabled by default unless
`ATHO_API_MINING_ENABLED=1`.

- `POST /api/v1/mining/submitblock`
- `POST /api/v1/submitblock`
- `POST /api/v1/mining/submitheader`
- `POST /api/v1/submitheader`

Example:

```bash
RAW_TX_HEX='paste-canonical-transaction-hex-here'
curl -X POST http://127.0.0.1:8080/api/v1/tx/broadcast \
  -H 'Content-Type: application/json' \
  -d "{\"raw_tx_hex\":\"$RAW_TX_HEX\"}"
```

Solved-block submission example:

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

Accepted headers must connect to known history and satisfy the active version,
network, founder anchors, median-time-past, live future-drift bound, exact
branch-derived next target, and SHA3-384 proof-of-work. Header acceptance never
advances UTXO state without the corresponding fully validated block body.

For the full operator contract, common error meanings, and pool-facing usage
notes, see [Mining RPC And Operator Endpoints](mining-rpc.md).

## Example Response

```json
{
  "success": true,
  "network": "testnet",
  "network_id": "atho-testnet",
  "api_version": "v1",
  "data": {}
}
```

## Common Errors

- `origin_not_allowed`: request origin is not in the CORS allowlist
- `method_not_allowed`: unsupported HTTP method or disabled write route
- `wallet_api_disabled`: transaction broadcast API is disabled
- `mining_api_disabled`: mining template and submit routes are disabled
- `node_not_synced`: write operation is paused until the node is ready
- `stale_block`: the submitted solved block no longer extends the active tip
- `rejected_transaction`: transaction validation rejected the submission
- `rejected_block`: full block validation rejected the block
- `rejected_header`: header-level validation rejected the submitted header
- `request_too_large`: request body exceeded the endpoint limit
- `rate_limited`: request rate exceeded
- `server_busy`: expensive explorer request budget is full; retry later
- `response_too_large`: response exceeded `ATHO_API_MAX_RESPONSE_BYTES`
- `stale_tip`: a tip-pinned block batch must be retried against the new tip
- `explorer_index_not_ready`: address/index endpoint was requested before the index was ready
- `invalid_input`: invalid hash, height, address, query, or request body
- `not_found`: route or object was not found

## Authentication

The HTTP API has no authentication layer in this repo and the in-process server
refuses non-loopback binds. Keep Atho bound to loopback; expose read-only public
endpoints only through a TLS front end that forwards to `127.0.0.1`.
