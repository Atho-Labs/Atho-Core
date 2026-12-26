# Atho Mobile Light-Client API

Status: implemented node contract for the first independently verifiable mobile-wallet phase.

This API reduces HTTP fanout and lets a wallet verify that a confirmed transaction is committed by a canonical Atho block header. It does not turn an HTTP server into a trust anchor. A light wallet must obtain and validate a contiguous header chain, compare tips from independent nodes, verify proof hashes locally, and wait for its configured confirmation depth.

The repository consensus implementation is authoritative. Atho headers and transaction Merkle trees use SHA3-384 and 48-byte hashes. Header bytes must be parsed with `BlockHeader::from_canonical_bytes`; wallets must not recreate the layout from JSON fields.

## Capability discovery

### Transport lifecycle

The mobile bridge and node share bounded socket I/O without importing a node
runtime into the wallet. The bridge's optional `peerIoDeadline: 1` capability
accepts `operationId` (24–96 URL-safe ASCII characters) and `timeoutMs`
(1,000–90,000 ms, default 18,000) on `atho_p2p_connect_json`. A caller may cancel
that operation through `atho_p2p_cancel_json`. Use unpredictable per-operation
identifiers, never wallet secrets. Cancellation does not undo an already
broadcast transaction; retain the exact signed bytes/txid and reconcile status
before retrying. Never rebuild a payment automatically because an ack was lost.

The mobile relay pool holds at most three idle authenticated encrypted sessions.
Only a matching transaction inventory acknowledgement makes a session eligible
for reuse; eligibility expires after 30 seconds. Ownership moves out of the pool
for each request, preventing concurrent cipher-counter use. A fresh random
Ping/Pong challenge precedes reuse; stale connections fall back to fresh
authentication within the same deadline. Wallet signing keys are not cached.
Cancellation ownership is detached before caching a completed connection, so
a late cancellation from its previous operation cannot shut down its successor.
Discovery and header verification still authenticate afresh, so stale cached
version metadata cannot become current chain evidence. `sessionReused` is
informational and does not assert payment acceptance or confirmation.

This is a limited relay pool, not a replacement for the node's persistent peer
manager. The wallet's existing polling/proof verification remains in use.
WebSocket event integration and broader connection-manager sharing are separate
work: events are untrusted refresh hints, never confirmation evidence. Keep
polling fallback, cursor-gap/reorg recovery and independent header/proof checks.
Operators must still enforce reverse-proxy stream timeouts and connection caps;
the embedded WebSocket path does not itself guarantee a stalled-writer deadline.

### Public wallet access is not operator RPC access

Expose a fixed route allowlist through a TLS reverse proxy to the loopback HTTP
listener, not the operator RPC port. Header/proof/filter queries, bounded wallet
queries and transaction preflight do not require access to node-control methods.
Raw transaction broadcast is separately opt-in (`ATHO_API_WALLET_ENABLED=1`) and
still runs normal node admission; it neither signs transactions nor unlocks a
wallet. Keep mining/admin operations private. CORS is a browser policy, not
authentication; operators must configure proxy authentication where needed.

Disabled write routes, unsupported POST routes and forbidden browser origins are
rejected before reading their request bodies or acknowledging a continue request.
This does not add an absolute body-delivery timeout to the embedded HTTP parser:
proxy header/body deadlines, connection limits and public rate limits remain
required. See [Production API](production-api.md).

`GET /api/v1/capabilities` reports supported light-client features and whether the node is archival or has pruned history. `GET /api/v1/limits` reports all batch, body, and response limits. Clients should discover these values instead of hard-coding operator response limits.

The capability response reports pruning-safe `atho-gcs-v1` compact filters and
resumable WebSocket events as supported. It continues to report
`authenticated_checkpoints=false`: the checkpoint route is node-asserted
metadata, not a signed release artifact or compiled wallet trust anchor.

## Canonical headers

- `GET /api/v1/chain/tip`
- `GET /api/v1/chain/checkpoints`
- `GET /api/v1/headers?from=<height>&count=<1..512>`
- `GET /api/v1/headers/<height>`
- `GET /api/v1/block/height/<height>/header`
- `GET /api/v1/block/hash/<hash>/header`
- `GET /api/v1/blocks/<hash>/header` (compatibility form)

Header batches are ascending and contiguous. Every entry contains the exact `raw_header_hex`, its independently calculated hash, previous hash, transaction and witness roots, target, timestamp, nonce, validation flags, and cumulative `chainwork_hex`. The response also binds pagination to the observed tip.

A wallet should:

1. Decode the fixed canonical header bytes.
2. Require the expected network identifier and founders hashes.
3. Recalculate the SHA3-384 block hash.
4. Require `previous_block_hash` to equal the locally accepted predecessor.
5. Validate proof of work, target transitions, timestamp rules, and accumulated chainwork using the consensus rules.
6. Prefer the valid chain with the greatest work, not the greatest reported height.
7. Cross-check the tip with at least one independently operated node before presenting a high-assurance balance.

Header metadata remains available after block-body pruning. A header looked up by hash may describe a known side-chain block; clients must use `main_chain` and their own validated chain selection. Height lookups are canonical at the node's observed tip.

Checkpoint metadata is informational. A wallet must authenticate or compile an
approved checkpoint before treating it as trusted; downloading it from the
same node being checked adds no independent security.

## Compact block filters

- `GET /api/v1/block-filters?from=<height>&count=<1..512>`
- `GET /api/v1/block-filter/height/<height>`
- `GET /api/v1/block-filter/hash/<block-hash>`

`atho-gcs-v1` is a Golomb-coded set with `P=19` and `M=784931`. Its SipHash-2-4
key is the first sixteen bytes of the Atho block hash interpreted as two
little-endian `u64` values. The set contains every nonempty output locking
script and every nonempty input unlocking script in the validated block;
duplicate byte strings are removed. Hashes are mapped into `N*M`, sorted, delta
encoded, and written as unary quotient plus a 19-bit remainder after the
CompactSize element count.

The filter hash is
`SHA3-384("ATHO_COMPACT_FILTER_V1" || byte_length_le64 || filter_bytes)`. The
filter header is
`SHA3-384("ATHO_COMPACT_FILTER_HEADER_V1" || filter_hash || previous_filter_header)`;
genesis uses 48 zero bytes as its previous filter header. Clients must validate
the complete header chain and treat a positive match only as a request hint.
False positives are possible. A matched transaction or block still requires
normal header, Merkle, witness, and transaction validation.

Filter bytes, hashes, and headers are persisted in `ASW1` storage schema 1 with block
metadata and survive body pruning. An old `ATH1` database, even if its numeric
schema says 1, requires the documented rebuild into `ASW1`: the node never invents missing
historical filters after bodies have already been deleted.

## Transaction inclusion proofs

`GET /api/v1/tx/<txid>/proof` returns a canonical block reference, transaction index and count, transaction and witness Merkle branches, the exact header, confirmation context, and the raw transaction. The endpoint returns:

- `404 not_found` when the transaction is not in the confirmed transaction index;
- `409 transaction_not_canonical` when its archived record does not belong to the active chain;
- `410 block_body_unavailable` when a pruned node retained the header but not the body needed to build a proof;
- `500 archive_read_failed` when archive data disagrees with the header commitment.

`POST /api/v1/tx/proofs/batch` accepts:

```json
{"txids":["<96 hex characters>"],"include_transaction":true}
```

The batch is limited to 64 unique transaction IDs. Per-item absence, pruning, or canonicality errors are returned in that item's `error` field. The optional boolean `include_transaction` defaults to false for compatibility; true includes the canonical raw bytes needed for independent body/witness verification. A route-level 2 MiB budget and the operator's (possibly smaller) response limit both apply. HTTP 413 returns no partial batch: halve the requested group and retry. Missing/error rows must not be treated as verified inputs. Existing rate/admission limits remain enforced; mobile clients should batch queries instead of raising those limits or issuing a request per coinbase.

### Merkle verification

Transaction leaves are 48-byte Atho transaction IDs. For each branch item, concatenate the sibling and current hash according to `sibling_position`, then calculate SHA3-384 over the 96 bytes. When a layer has an odd number of nodes, the final node is duplicated. Continue until one hash remains and require it to equal both `merkle_root` and the root in the locally validated header.

The wallet must independently calculate the transaction ID from canonical transaction bytes. Trusting the returned `txid` and returned proof together only proves that the server is internally consistent.

The parallel `witness_branch` authenticates the transaction's
`witness_commitment_hash` against the header's consensus `witness_root`. A
wallet validating Lattice or Hash witness bytes must calculate that commitment locally
and verify this second branch; txid inclusion alone does not authenticate bytes
excluded from the txid.

`GET /api/v1/tx/<txid>/status` supplies a tip-bound confirmed, unconfirmed, or
reorg/conflict observation and points confirmed results to the proof route.

`POST /api/v1/tx/status/batch` accepts up to 64 unique transaction IDs and
returns the same status objects under one tip and mempool fingerprint. Unknown
transactions are per-item errors, so one missing ID does not discard the rest.

## Transaction preflight

`POST /api/v1/tx/test-accept` accepts the same JSON or plain canonical raw
transaction hex as broadcast. It runs the real next-block admission path,
including canonical decoding, profile-specific witness verification, fee validation,
UTXO and maturity checks, fee policy, package limits, and first-seen input
conflicts. It performs that work through the same read-only validation phase as
real admission: it does not broadcast, reserve inputs, advance relay cursors,
or record conflict evidence.

A valid query returns HTTP 200. `allowed=true` includes the exact fee and
feerate; a consensus or policy rejection returns `allowed=false` plus structured
`reject_*` fields. Malformed bytes are a request error, and an unsynchronized
node returns `503 node_not_synced`. Acceptance is only a statement about that
node's current tip and mempool fingerprint. Conditions can change before
broadcast, and another node may have a different mempool.

## Outpoint status

`GET /api/v1/outpoint/<txid>/<output_index>` returns the source output, value, standard address when available, confirmation context, and the existing reorg-aware spender status. Status values distinguish unspent, mempool-spent, canonical-chain-spent, incomplete pruned-history lookup, and unknown output states. The response is explicitly bound to `observed_tip_height` and `observed_tip_hash`.

An outpoint response is a fast status observation, not a cryptographic non-spend proof. Before spending, the wallet must refresh it from more than one node, evaluate mempool conflicts, and tolerate a status reversal during a reorg.

`POST /api/v1/outpoints/status/batch` accepts up to 64 unique objects of the
form `{"txid":"<96 hex>","output_index":0}` and returns the full outpoint
status for each under one read snapshot. `POST /api/v1/mempool/conflicts/query`
accepts the same body and performs indexed lookups for the first-seen mempool
transaction currently reserving each outpoint. It does not claim to prove the
absence of a transaction elsewhere on the network.

## Matched raw-block batching

`POST /api/v1/blocks/raw/batch` downloads bounded chunks for up to 16 block
hashes already selected by the wallet. Each request item contains `hash` and
optional `offset` and `limit`; a chunk is at most 64 KiB and the batch requests
at most 256 KiB of raw bytes, further constrained by the operator's configured
response cap. `expected_tip_hash` is optional and returns `409 stale_tip` when
the node has advanced or reorganized. Per-block pruning and absence errors do
not discard successful chunks.

This route is filter-aware in the narrow sense that a future compact-filter
client can submit its matched block hashes efficiently. It is not a compact
filter endpoint and does not discover matches itself. Hashes learned from an
untrusted node must still be checked against the wallet's validated header
chain, and returned blocks must be validated against their header commitments.

## Dedicated wallet synchronization

- `POST /api/v1/wallet/sync` (primary mobile contract)
- `POST /api/v1/wallet/utxos/query`
- `POST /api/v1/wallet/history/query`
- `POST /api/v1/wallet/balance/query`
- `POST /api/v1/wallet/txs/query`

Request body:

```json
{
  "addresses": ["<Atho address>"],
  "min_confirmations": 6,
  "address_cursor": 0,
  "address_limit": 64,
  "result_cursor": 0,
  "result_limit": 64,
  "expected_tip_hash": "<optional 48-byte hex>",
  "expected_mempool_fingerprint": "<optional 32-byte hex>"
}
```

Each request accepts 1 to 256 unique, same-network addresses. Clients should
negotiate `limits.max_wallet_query_addresses` (older nodes advertise 64),
retain the same expected tip/mempool checks, and keep result pages bounded.
The larger public address set reduces unused-address round trips; it does not
raise request-body, response-byte, rate or concurrent-heavy-work limits. `result_limit`
selects 1 to 1,024 UTXOs plus activity rows per page and defaults to 64, keeping
Falcon/Hash responses within mobile memory and transport budgets. Address and
result pagination are independent, so a heavily used address cannot starve gap
limit recovery. Unused valid addresses remain present with `used_on_chain=false`
instead of producing a 404. Address-usage flags are carried on the first result
page (`used_addresses_included=true`) and should be retained while paging that
address batch.

The response is one wallet-scan snapshot, not a loop over explorer pages. It
uses the node's current wallet index when available and falls back to canonical
UTXO/block data. It filters outputs already spent by the mempool, returns
pending, confirmed, reorged and conflicted activity, exposes coinbase maturity
and policy spendability, and supplies transaction-proof and outpoint-status
references. Whole-address-page counts and balance totals are computed before
result pagination. Decimal strings are supplied where JavaScript integer
precision could be unsafe.

Every response contains a tip hash, height, mempool fingerprint, and consistency
token. Send the tip hash and fingerprint back as the `expected_*` fields while
paging. A chain or mempool change returns `409 stale_wallet_snapshot`; discard
the partial scan and restart it. This prevents a wallet from combining pages
from different chain or mempool states.

The four purpose-named routes are aliases over the same wallet-scan machinery.
They remain for client migration, but new mobile clients should use
`/api/v1/wallet/sync`. Explorer address routes remain separate compatibility
and UI endpoints and are not the primary wallet synchronization path.

Read-only batches use POST because address lists and transaction lists do not fit safely in URLs. They are available when the public read API is enabled and do not require the transaction-broadcast feature flag. They use the heavy-request rate limit and a 128 KiB request-body cap. Transaction and mining writes remain separately gated.

## Resumable WebSocket events

`GET /api/v1/events?after_sequence=<cursor>&known_tip_hash=<hash>` upgrades to a
WebSocket and emits the same bounded, reorg-aware payload used by
`/api/v1/network/changes`. The server advances `after_sequence` and the applied
tip after each message. A reconnecting client supplies its last durably stored
cursor and tip, then applies the normal gap, continuity, and `rescan_required`
rules. The stream is an acceleration layer; the durable cursor remains the
recovery mechanism. Servers cap concurrent streams and apply the heavy request
rate limit. Use `wss://` through the production TLS front end.

## Suggested mobile synchronization flow

1. Read capabilities and limits from two nodes.
2. Load the wallet's last locally verified header and hash.
3. Fetch header batches from that height, validate every header, and persist only after validation.
4. Compare valid accumulated-work tips between independent nodes.
5. Download compact-filter batches, validate the filter-header chain, and fetch only matched blocks without revealing wallet addresses; use `/wallet/sync` only when accepting address disclosure or as a recovery cross-check.
6. For every confirmed wallet transaction that affects spendable state, fetch or batch-fetch its inclusion proof and verify it against the local header chain.
7. Batch-query outpoint status and mempool conflicts for selected inputs immediately before signing.
8. Run `/tx/test-accept` on the final signed bytes, then broadcast the unchanged bytes.
9. Batch-track the transaction through another node; keep it pending until it receives a locally verified inclusion proof and the required confirmations.
10. If a stored header is displaced, roll wallet effects back to the common ancestor and replay proofs on the winning chain.

## Security boundary

The new contract detects a node inventing transaction inclusion, changing a transaction after mining, or reporting headers that do not connect to the wallet's accepted chain. It also makes equivocation easier to detect by comparing independent nodes.

Compact-filter synchronization avoids sending wallet addresses to the node.
The address-indexed `/wallet/sync` route still reveals every queried address.
Neither route proves that an output remains unspent without consulting current
chain state, replaces full consensus validation, or protects a wallet that uses
only one malicious node for both headers and data.

TLS remains required across untrusted networks. Operators should expose the API through an authenticated reverse proxy, retain rate and response limits, and run archival nodes when serving old proof requests.

## Coverage of the proposed mobile API

The node already provided network identity, health/status, block summaries and
raw chunks, decoded transactions, per-address history and UTXOs, mempool
lookup/summary, fee policy and estimates, raw transaction broadcast, peer
telemetry, reorg records, and a durable cursor-based `/api/v1/network/changes`
feed. This work adds the verification and batching layer around that existing
surface.

| Proposed capability | Current node contract |
| --- | --- |
| Header sync and immutable lookup | Implemented by `/chain/tip`, `/headers`, and header-by-hash routes |
| Transaction and witness inclusion | Implemented by single and batch proof routes |
| Transaction status and known spends | Implemented by single and batch transaction/outpoint status plus indexed mempool conflict lookup |
| Tip-consistent wallet UTXOs, activity, balance, recovery usage and spendability | Implemented by `/wallet/sync`; four purpose-named aliases use the same scanner |
| Raw transaction/block access | Existing transaction detail, paged raw-block routes, and bounded matched-block batching; single proof also carries raw transaction bytes |
| Fee, mempool, broadcast | Existing fee-estimate, policy, mempool, and gated broadcast routes |
| Reorg/live synchronization | Durable `/network/changes` polling plus resumable `/events` WebSocket delivery with the same gap and rescan rules |
| Capability and limit discovery | Implemented |
| WebSocket subscriptions | Implemented by `/events`; the durable change cursor remains the reconnect authority |
| Compact filters | Implemented by pruning-safe `atho-gcs-v1` single and batch routes with chained filter headers |
| Mempool test-accept and conflict search | Implemented by non-mutating full admission simulation and batched indexed conflict lookup |
| Authenticated checkpoint distribution | Deferred; current checkpoint response explicitly says `authenticated=false` and cannot bootstrap trust |
| Authenticated UTXO proofs | Not possible without a consensus-committed authenticated UTXO structure |

Authenticated checkpoint artifacts and authenticated UTXO non-membership proofs
remain separate trust/consensus designs. Bitcoin-style `gettxout` status is
also a node-state answer, not a cryptographic non-spend proof. Atho does not
mislabel these responses as stronger guarantees.

## Node-side failure fixes found during this work

Two test failures preceded the light-client work:

- A persisted-header reload fixture wrote 41 coinbase-bearing blocks but an empty UTXO snapshot. Reload reconstructs undo journals from the stored blocks and correctly rejected the impossible state as `CorruptData`. The fixture now persists the outputs created by its blocks.
- Historical sync treated a fresh outstanding request as evidence that a peer was productive, allowing an unproven source to reserve a contiguous download window. Preference now requires returned block bodies; unproven ready archives can fill bounded parallel pipelines.

These failures were visible locally. Hosted GitHub Actions had not executed the jobs because the repository account's billing or spending limit prevented runners from starting; that infrastructure failure was not a test assertion from Atho code.
