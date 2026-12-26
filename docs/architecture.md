# Architecture

This is the current high-level map of the Atho repo and the runtime boundaries
that matter for consensus, sync, relay, and wallet behavior.

## Top-Level Layout

- `crates/`: Rust workspace crates
- `tests/`: Python launcher and release-manifest tests
- `scripts/`: launcher helpers plus smoke and regression scripts
- `fuzz/`: cargo-fuzz targets for decode, validation, relay, and wallet flows
- `docs/`: current operator and protocol documentation
- `run/`: simple desktop launch entrypoints
- `vendor/fn-dsa/`: vendored Falcon implementation and its license; do not
  conflate this upstream code with Atho's consensus wrapper
- `vendor/fips205/`: pinned native Rust SLH-DSA backend, SHAKE-128s only;
  provenance, licenses and NIST ACVP vectors are included; no FFI is built
- `config/`: tracked error registry and consensus-freeze data, not node runtime
  configuration
- `crates/assets/`: editable source artwork; `crates/atho-qt/assets/` contains
  the desktop client's included raster assets
- `ATHO_WHITE_PAPER.pdf` and `ATHO_TECHNICAL_SPECIFICATION.pdf`: public artifacts
  generated from their tracked Markdown sources by
  `scripts/render_public_documents.py`; the technical specification includes
  the complete SLH-DSA-SHAKE-128s Hash profile
- `docs/signature-profile-migration.md`: future FN-DSA evaluation, versioned
  profile coexistence, V1 retirement, historical verification, and emergency
  migration policy; it does not declare an active successor ruleset

## Core Crates

- `atho-core`: blocks, transactions, network identity, consensus constants, fee policy, and adaptive block-limit math
- `atho-crypto`: Falcon, SLH-DSA and secret-handling primitives
- `atho-storage`: chainstate, block storage, UTXO state, pruning, recovery, and authoritative block validation
- `atho-p2p`: wire codec, PQC-hybrid encrypted transport, protocol messages, handshakes, peer management, headers-first sync, compact-block relay, and block download scheduling
- `atho-rpc`: local RPC request/response types and command registry
- `atho-wallet`: wallet model, mnemonic handling, address derivation, transaction planning, and PSAT offline signing
- `atho-node`: node service, mempool, mining, HTTP API, CLI, and daemon binaries
- `atho-qt`: desktop wallet UI and managed local-node experience
- `atho-gpu-native`: optional native GPU mining backend
- `atho-installer`: installer UI and packaging support

## Consensus Boundaries

- `crates/atho-core/src/consensus/block_size.rs` defines the deterministic adaptive block-limit state machine. The launch limit is `1,000,000` vbytes, the adaptive ceiling is `3,000,000` vbytes, the epoch length is `864` blocks (8 target-cadence hours 24 minutes), growth spans `4,171` epochs or about 4 years under sustained high usage, and shrink spans `1,043` epochs or about 1 year under sustained low usage using deterministic integer bucket math.
- `crates/atho-storage/src/validation.rs` is the authoritative block-resource gate. It checks 12,000,000 raw bytes, 3,000,000 vbytes, 12,000,000 weight units, and ASWB signature work units (31,000–93,000) (Lattice 1, Hash 64), then enforces the branch-derived adaptive vbyte limit. Cache hits still consume work units. Because `weight = raw + 3 * base`, the equal weight boundary binds before the raw-byte ceiling; the raw check remains defense in depth.
- `crates/atho-node/src/mining.rs` computes candidate block base and raw bytes from the fixed header/count/coinbase envelope plus each four-byte transaction wrapper, then performs one aggregate weight-to-vsize ceiling division. It uses the same shared integer helpers as block metrics and validation, so summing independently rounded transaction vsize cannot create a second miner-only limit.
- `crates/atho-storage/src/chainstate.rs` persists the adaptive-limit state and derives the next-block active limit only from canonical block vsize. No mempool state, votes, timestamps, raw witness volume, or local operator settings participate.
- `crates/atho-node/src/sync.rs` performs an early envelope check on received blocks before full validation. Every received block must pass network/version/merkle/witness, mutation/duplicate, and hard size checks. The smaller active adaptive vbyte limit is only applied immediately to blocks that directly extend the local tip. Competing branches are buffered and re-evaluated later under full chainstate rules instead of being judged only by the local tip limit.
- `crates/atho-p2p/src/config.rs`, `crates/atho-p2p/src/codec.rs`, and `crates/atho-p2p/src/encrypted_transport.rs` keep transport limits and transport privacy separate from consensus. P2P framing allows the 12 MB canonical raw cap plus 1 MiB of bincode/wire headroom, so transport does not become a second consensus rule. TCP peers negotiate X25519 + ML-KEM-768 and then encrypt the existing wire frames with ChaCha20-Poly1305 by default; decoded messages still pass through the same protocol and validation gates. Block relay announces each new tip to six peers by default to reduce propagation delay at the 35-second cadence without flooding every connection.
- `crates/atho-storage/src/db.rs` maintains a rebuildable flat-file manifest and membership index. It prunes whole files without crossing the frozen 500,000-block rollback horizon and atomically journals pending physical deletions. Startup re-proves that every journaled file contains only pruned records before retrying an unlink, and incomplete cleanup remains visible through RPC/API health. Archive mode bypasses body pruning for full-history serving and snapshot production.

The current consensus-facing control flow is:

```text
canonical blocks close 864-block epochs
    -> chainstate updates the next active vbyte limit
    -> miners build only on the canonical tip with that limit
    -> sync applies that limit early only to direct tip extensions
    -> competing branches keep hard-cap checks but stay bufferable
       until ancestry and work can be compared
```

## Runtime Flow

`run/runmainnet.py`, `run/runtestnet.py`, and `run/runregnet.py` call `scripts/runtime_launcher.py`, which builds if needed and then replaces itself with `atho-qt --local-node`.

`athod` loads configuration, opens storage, starts the node service, starts P2P, starts local RPC, and starts the HTTP API when enabled.

`atho-qt --local-node` starts or connects to a managed local `athod` process over RPC.

`atho-qt --offline` creates a socket-free backend. It performs no node startup
or RPC status polling and exposes wallet loading plus PSAT review/signing while
disabling sync, mining, preparation, and broadcast.

`atho-mine` connects to `athod`, asks for a block template, solves block PoW, and submits the solved block.

`atho-cli` sends command invocations to the local RPC endpoint.

The PSAT transaction flow is deliberately split across trust boundaries:

```text
online coordinator: discover UTXOs and construct unsigned transaction
    -> read-only .psat on removable media
offline signer: validate network/ruleset/body, review outputs and fee, sign
    -> new read-only signed .psat
online coordinator: validate signatures and fees, submit to node
```

`crates/atho-wallet/src/psat.rs` owns the portable format and validation.
`atho-qt` and the `atho-wallet` binary are user interfaces over that shared
implementation, so desktop and headless signing use the same rules.

The desktop advanced wallet path can also reserve batches from the HD receive
branch for offline distribution. It persists the advanced index, warns when the
range exceeds the configured recovery window, and emits a read-only public list
with numbered boundaries and a checksum. This is an address-management tool,
not a secret backup; mnemonic recovery must scan through the reserved range.

The automatic spend path uses deterministic bounded coin selection. It checks
single coins, same-address groups, separate regular and coinbase pools, and a
capped subset of candidates near the payment target before its largest-first
fallback. Plans prefer fewer inputs and avoid fund-type and address clustering
when an equally compact alternative exists. Manual coin control continues to
use exactly the outpoints selected by the user.

Transaction previews account for canonical base and profile-specific witness sizes
directly instead of constructing dummy transactions. The shared wallet builder
resolves signer ownership and change scripts once, converges the fee against
the selected shape, and allocates the final transaction only after the plan is
stable. This changes wallet runtime cost, not canonical bytes or consensus.
See [Wallet Operation And Coin Selection](wallet.md).

## External Integration Boundary

Explorers, merchants, and exchanges consume validated node state; they do not
become additional consensus engines. An exchange may use block and transaction
queries, address/UTXO indexes, the persistent chain-change feed, reorg state,
fee estimates, PSAT artifacts, and raw-transaction broadcast. Its customer
ledger, deposit ownership mapping, withdrawal idempotency, approvals, and HSM
policy remain outside `athod`. This is the same broad division used by Bitcoin
Core and Litecoin Core integrations. See
[Exchange Integration](exchange-integration.md).

## Sync And Relay Path

The current network path is headers-first:

1. TCP peers first negotiate the default encrypted transport: X25519 + ML-KEM-768 feeds HKDF-SHA3-256, then ChaCha20-Poly1305 protects existing Atho frames with masked encrypted-record lengths and bounded small-record padding. Only regnet protocol tooling can disable this with `ATHO_P2P_TRANSPORT_ENCRYPTION=off`; mainnet, testnet, and prunetest keep encryption required.
2. Peers exchange encrypted `peerauth` node identity and privacy feature messages. The Falcon-512 node identity is separate from wallet and consensus keys, records continuity, and enables directional rekeying and tx-inventory batching defaults.
3. Peers exchange `version` and `verack` inside that transport. A sync peer must advertise full-block, witness, and `NODE_PQC_TRANSPORT` service capability; peers missing required capability fail the handshake. Optional service bits negotiate salted mempool reconciliation and bounded Zstandard compression without disconnecting older peers.
4. New chain tips are announced through inventory, direct headers, and compact-block relay.
5. Header batches are bounded and validated atomically for continuity, active version, network, founder anchors, timestamp, median-time-past, exact next difficulty, and header proof-of-work before their bodies are requested.
6. Compact short IDs are keyed by the announced block header and use the full witness commitment identity. Duplicate short IDs and mempool collisions are treated as missing transactions, never as an arbitrary match.
7. Compact recovery accepts an exact, ordered response to the requested indexes only from the peer that supplied the compact block. Per-peer reconstruction metrics bypass compact recovery after repeated poor mempool overlap; malformed, incomplete, cross-peer, or still-ambiguous reconstruction falls back to a full block request.
8. The downloader maintains per-peer latency and throughput EWMAs. Request windows contract for slow or penalized peers, while low-latency high-throughput peers receive proportionally more bounded work.
9. Network download, envelope checks, contextual validation, buffered branch processing, and persistence use separate bounded stages. Fast body download can run ahead only to its configured limit while historical validation catches up, preserving backpressure and crash-safe chainstate commits.
10. Full blocks pass the sync envelope checks in `atho-node` and then the authoritative contextual validation in `atho-storage`.
11. Direct tip extensions that validate become canonical immediately. Recoverable or competing branches are buffered in the side-branch pool until enough context exists to compare them by work and ancestry.

Mempool reconciliation sends sorted salted 64-bit transaction fingerprints instead of a full 48-byte txid inventory when both peers advertise support. A new salt is generated for each round, local short-ID collisions are omitted, and ordinary inventory remains the compatibility fallback. Zstandard is limited to negotiated encrypted records containing headers, addresses, inventory, or reconciliation data. The receiver enforces both the declared output limit and a 128:1 maximum ratio before allocation. Whole blocks are not compressed by default because Falcon-heavy payloads must first demonstrate a worthwhile benchmark gain.

These mechanisms provide transport confidentiality and modest transaction-origin resistance; they do not make public transactions private. Addresses, amounts, balances, and transaction graphs remain visible on the blockchain. Tor or a trusted proxy is still required to hide a node's IP path from its direct peers.

Snapshot bundles carry a versioned SHA3-384 commitment over network, ruleset, height, tip, adaptive block-limit state, and canonically ordered UTXOs. The fast activation gate accepts only height/tip/UTXO tuples compiled into `audited_snapshot_commitments`; the list intentionally has no nonzero entry until independent archive nodes reproduce a release checkpoint. Existing bundle import therefore continues replaying genesis-to-tip history and never trusts a snapshot merely because a bootstrap peer supplied it.

This split is deliberate. Transport and sync can reject malformed or obviously oversized traffic quickly, but they do not replace chainstate validation.

```text
peer block
  -> hard-cap envelope and self-PoW checks
  -> recompute merkle and witness roots
       mismatch -> reject peer payload without poisoning the committed header
       duplicate/mutated tree -> reject peer payload; retry an active download from another peer
  -> direct canonical tip extension?
       yes -> apply active adaptive vbyte limit now
       no  -> buffer as competing branch candidate
  -> authoritative chainstate validation decides acceptance
```

The distinction between a bad header and a bad body is security-critical. A
peer that sends invalid transaction data beside a previously valid header can
be penalized, but that body cannot mark the header hash or its descendants
permanently invalid. Root equality alone is insufficient because odd Merkle
layers duplicate their final hash. Sync requires matching roots, no equal real
siblings at any tree layer, and unique base txids before a body is considered
an unambiguous commitment. Ambiguous bodies clear compact state and stale
completion state, exclude the source for that hash, and trigger another peer
request. Only an unambiguous body that then fails contextual consensus
validation can poison that block hash.

Compact blocks are a relay optimization, not an alternate acceptance path.
Every reconstructed block must match its merkle and witness roots and then pass
the same chainstate validator as a full block received through inventory relay.

Runtime admission is bounded before work enters node-state validation. Each
peer has independent byte, message, transaction, header, and expensive-request
budgets. Outbound messages use a bounded priority queue so handshake, keepalive,
headers, and block recovery take precedence over transaction announcements.
Decoded messages enter a bounded validation dispatcher; authoritative
chainstate mutation remains serialized and deterministic.

Outbound selection persists healthy anchors, rotates one temporary feeler
connection beyond the regular outbound slots, and prefers IPv4, IPv6, DNS, and
subnet diversity. Peer quality records useful delivery, invalid responses,
stalls, resource violations, and validation latency separately. Traffic volume
alone is never rewarded. See [P2P Runtime Hardening](p2p-hardening.md).

## Storage, Reorgs, And Pruning

Chainstate applies UTXO changes atomically and records undo data before a block
becomes durable canonical state. Duplicate outpoint insertion fails before any
live UTXO is overwritten. Block-scoped transaction archive recovery uses the
block index rather than a txid-only alias, so a historical duplicate identifier
cannot make a block reconstruct with another block's transaction.

Fee summary fields carried beside a block are reporting metadata, not header
commitments. On connection, chainstate derives and persists those summaries
from the validated coinbase claim minus the active subsidy. Peer-supplied values
therefore cannot corrupt API or explorer accounting.

Pruning removes finalized raw block files, transaction bodies, witnesses,
block-membership indexes, txid aliases, and expired undo records only after the
configured reorg safety depth. The optional byte target selects among already
height-eligible files and never crosses that depth. Canonical headers, height
indexes, chainwork, the current UTXO set, adaptive-limit state, and undo records
inside the permitted reorg horizon remain. Archive mode preserves every body
for historical serving and full snapshot production.

Before a branch switch, chainstate persists a fail-closed intent marker.
Accepted reorg completion atomically appends the bounded LMDB reorg journal and
its sequenced chain/mempool-change batch while deleting that marker. The journal
records fork/tip chainwork, block IDs, package-aware transaction outcomes, and
settlement recovery height. The feed replays former tips through explicit
disconnect/connect links and emits a mempool reset when a new process starts.
An interrupted switch remains unsafe and rescan-required after restart. Wallet
RPC overlays the journal on canonical and mempool history to
distinguish pending, confirmed, reorged, and conflicted payments and to expose
explicit settlement quarantine. See [Reorg Safety And
Confirmations](reorg-safety.md).

## Wallet, RPC, And API Path

Wallet and CLI actions go through local RPC. HTTP API reads go through the node
service and explorer index views instead of reading database files directly.

The desktop status bar's mempool inspector uses a dedicated bounded RPC page.
Each page carries at most 100 lightweight rows in the client (the node enforces
an absolute 200-row ceiling) containing only transaction ID, total output
amount, fee, virtual size, and first-seen time. It never transfers transaction
bodies or profile-specific witnesses merely to render the list, and the full 96-character
transaction ID is copied only on user request.

Wallets build transactions locally, sign them, and submit the
final raw transaction through RPC or the HTTP broadcast routes when enabled.
The node enforces the consensus fee floor of `max(600 atoms, 1 atom per
serialized byte)`, 100-atom dust rules, structural limits, valid witnesses,
dust, size, conflict and fee policy during mempool and relay admission.

The desktop wallet refresh path sends its derived payment digests through one
read-only `GetWalletScanSnapshot` RPC. While the node service holds one
consistent read view, it filters the global UTXO set to wallet-owned outputs,
removes mempool-reserved inputs, captures height and activity, overlays
validated mempool activity as pending rows, and returns only the bounded wallet
result. Pending rows improve payment feedback without making unconfirmed outputs
spendable. This avoids serializing millions of unrelated UTXOs and prevents a
fast-moving tip from invalidating every multi-call scan. Pruned nodes return
complete current balances and retained recent activity; archive nodes can return
complete historical activity.

## Runtime Data

Runtime data is local and should not be committed:

- `db/`
- `chain/`
- `wallet/`
- `logs/`
- `audit/`
- `quarantine/`

Use separate data directories for mainnet, public testnet, and local regnet work.
