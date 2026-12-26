# Reorg Safety And Confirmations

This guide describes the Launch V1 behavior implemented by the current Atho
node, wallet, RPC, and HTTP API. A reorganization is normal proof-of-work fork
resolution: the node replaces its canonical suffix when a valid competing
branch has strictly more accumulated chainwork. Equal-work branches compare
equal, so a node keeps the branch it accepted first until one side proves more
work.

## Confirmation Policy

Confirmation depth is policy above the one-confirmation consensus floor:

| Use | Launch V1 policy |
| --- | --- |
| Normal transaction consensus spendability | 1 confirmation |
| Default wallet availability | 6 confirmations |
| High-value display and settlement recovery | 20 confirmations |
| Coinbase maturity | 200 inclusive confirmations |

Changing the wallet default does not change block or transaction validity.
Merchants and exchanges may require more confirmations based on value, observed
hash distribution, peer topology, and their own risk tolerance.

## Accepted-Reorg Processing

For a valid higher-work branch, the node:

1. persists a fail-closed reorg intent marker before changing canonical state
2. disconnects the old canonical suffix using block undo records
3. restores the exact pre-suffix UTXO image
4. validates and connects the winning suffix in order
5. removes winning-branch transactions from the mempool
6. revalidates existing mempool entries and restores disconnected packages in
   parent-before-child order against the winning chain plus mempool view
7. recursively marks descendants of a conflicted transaction as conflicted
8. classifies every retained disconnected transaction as confirmed on the
   winning branch, restored to the mempool, conflicted, inactive, or removed
   coinbase
9. atomically persists the detailed reorg event and sequenced change-feed batch
   while deleting the intent marker, then emits an operator event

Undo records store the net block transition. An output created and spent by a
later transaction in the same block is removed from the creation journal and is
not resurrected during disconnection.

The event includes depth, fork height, observation time, old and new tips,
old and new chainwork, connected and disconnected block IDs, transaction
outcomes, replacement transaction IDs when known, and settlement state. The
node retains up to 128 events, always keeps the newest event, and prefers to
evict older events whose settlement gates have cleared before an unresolved
guard. One event retains up to 4,096 block records, 4,096 transaction records,
and 16,384 input/output details; explicit truncation fields identify an event
that exceeded a diagnostic bound.

If the process or database fails after the marker is written but before the
atomic completion, the marker survives restart. RPC and HTTP then report
`journal_complete=false`, `rescan_required=true`, and unsafe automated
settlement. A partially described reorg is never silently reported as a clean
state.

## Wallet States

Wallet activity exposes four states:

- `Pending`: an ordinary unconfirmed mempool transaction
- `Confirmed`: present on the current canonical chain
- `Reorged`: previously confirmed, then disconnected; this includes a valid
  transaction restored to the mempool and an inactive transaction with no
  known replacement
- `Conflicted`: displaced by a winning-chain or mempool transaction spending
  one of the same inputs

Canonical history always supersedes older reorg metadata. Reorg metadata is
retained across node restarts so a disappeared payment does not silently look
like an unrelated pending transaction.

Every wallet activity row also reports `confirmations`,
`settlement_confirmations_required`, `settlement_eligible`,
`settlement_quarantined`, and `settlement_quarantine_reason`. Ordinary activity
requires 6 canonical confirmations for default settlement eligibility;
coinbase activity requires its 200-confirmation maturity. Pending, reorged, and
conflicted rows are quarantined. A reorg-touched transaction that appears again
on the winning chain remains quarantined until it earns the required canonical
confirmations again.

Received rows additionally expose `fast_settlement_eligible` and
`fast_settlement_status`. This is a separate optional advisory policy; it does
not lower `settlement_confirmations_required` or turn one confirmation into
consensus finality. See [Settlement Assurance](settlement-assurance.md).

## RPC And HTTP Monitoring

```bash
cargo run -p atho-node --bin atho-cli -- --network mainnet getreorginfo
cargo run -p atho-node --bin atho-cli -- --network mainnet getreorghistory 20
TIP_HASH='paste-the-last-canonical-tip-hash-here'
cargo run -p atho-node --bin atho-cli -- \
  --network mainnet getchainchanges 0 100 "$TIP_HASH"
TXID='paste-a-transaction-id-here'
cargo run -p atho-node --bin atho-cli -- \
  --network mainnet gettxspendingprevout "$TXID" 0
curl 'http://127.0.0.1:8080/api/v1/network/reorgs?limit=20'
curl "http://127.0.0.1:8080/api/v1/network/changes?after_sequence=0&limit=100&known_tip_hash=$TIP_HASH"
curl "http://127.0.0.1:8080/api/v1/tx/$TXID/spending/0"
curl "http://127.0.0.1:8080/api/v1/tx/$TXID/assurance"
curl 'http://127.0.0.1:8080/api/v1/network/settlement-evidence?limit=20'
```

`getsettlementassurance <txid> [exposure_atoms]` combines canonical
confirmations with the bounded competing-fork and validated-conflict ledger,
signed independent observers, measured convergence, peer diversity, hashrate,
mining concentration, and reorg guards. It starts disabled and fails closed.
`getsettlementevidence [limit]` exposes the underlying bounded summaries.

`getblockchaininfo` and `/api/v1/status` include both the reorg status and
persistent pruning health; `/api/v1/network/stats` includes reorg status. Every
accepted reorg enters the bounded operator event
journal. Desktop delivery remains optional; unattended operators must poll or
export the RPC/API status into supervised monitoring.

`getchainchanges` and `/api/v1/network/changes` return a persistent monotonic
cursor over block connects, block disconnects, mempool resets, mempool
additions, and mempool removals. The feed retains 4,096 events. Consumers must
persist both
`next_after_sequence` and `applied_tip.hash`, send the latter back as
`known_tip_hash`, and perform a canonical rescan whenever `gap_detected`,
`feed_continuous_from_known_tip=false`, or `rescan_required=true`. Block events
include their previous hash so each page can be replayed from the supplied tip.
The supplied tip can correctly report `known_tip_is_canonical=false` while its
disconnect event is being replayed; that field alone is not a rescan trigger.
Clear any projected unconfirmed set when `mempool_reset` appears. Atho emits
that event at node startup because the local first-seen mempool is not persisted
across processes.
An ahead-of-node cursor sets `cursor_ahead=true` and is treated as a gap.
On the initial call, start from a tip obtained by a canonical snapshot. Reorg
history, its feed batch, and marker deletion are one durable LMDB commit.

## Automated Settlement Guard

A depth-1 reorg generates an alert but does not pause settlement. A reorg of
depth 2 or greater reports `automated_settlement_safe=false` and
remains paused until the winning tip gains 20 additional blocks **and** an
operator persistently acknowledges review of the triggering event. Either gate
can remain outstanding; any later depth-2-or-greater reorg creates another
review requirement and resets the clean-confirmation recovery height.

After reviewing the disconnected transaction outcomes, acknowledge the event's
sequence through the confirmed local-write RPC path:

```bash
cargo run -p atho-node --bin atho-cli -- \
  --network mainnet --confirm acknowledgereorg 4
```

Acknowledging early does not bypass the 20-block recovery window. Reaching the
recovery height without acknowledgement leaves `status=paused_for_review`.

The node exposes this guard; it does not control an exchange's deposit system.
Custodians, merchants, bridges, and exchange software must refuse automated
credit or withdrawal finalization while the field is false and require an
operator review of the transaction outcomes.

Exchange deposit ledgers should identify credit by `(txid, output_index)` and
commit their ledger mutations, `next_after_sequence`, and `applied_tip.hash`
atomically. This prevents duplicate credit after retries and ensures a restart
cannot advance the cursor without applying the corresponding block changes.
The full integration workflow is in
[Exchange Integration](exchange-integration.md).

## Network And Mining Diversity

A confirmation number cannot prevent a majority-hashpower attack. Atho's P2P
runtime uses persisted anchors, temporary feeler connections, address-family
selection, compact block relay, and IPv4 `/16` or IPv6 `/32` network groups.
`getnetworkinfo` and `/api/v1/peers/summary` expose outbound group counts and
groups, outbound address families, and configured manual-peer count; topology
warnings report weak outbound subnet diversity. Operators can add IP, IPv6, or
DNS peers with `addnode <host:port>` for the current process or set an explicit
restart startup list through `ATHO_P2P_PEERS`. `addnode ... onetry` does not
retain the peer. Several names that resolve to one host or several addresses in
one network group are not independent peers. Atho does not infer remote ASN ownership locally, so ASN,
hosting-provider, geography, and operator independence require external
inventory and monitoring.

`getmininginfo` reports a rolling one-day coinbase-destination concentration
heuristic. An observed largest share of 35% is elevated and 50% is critical.
This is a lower-bound signal only: one miner can rotate destinations, and one
pool can pay multiple destinations. Operational response still requires pool,
peer, and independent hashrate evidence.

## Reorg Boundary

Atho accepts valid higher-work reorganizations up to the retained 500,000-block
undo/pruning boundary. It does not reject every reorg deeper than 6 or 20
blocks. A shallow hard cutoff can leave honest nodes permanently split after a
network partition. The existing boundary protects storage recoverability; it
is not a promise that a six-confirmation payment can never be reversed.

At the 35-second target cadence, this is about 434 days and spans many normal
difficulty adjustments. A private branch must still satisfy every historical
target and exceed canonical accumulated work. The depth itself does not add a
new cryptographic finality mechanism, and it cannot defeat sustained majority
hashpower. A partition or incompatible node that diverges for more than 500,000
blocks can be left on a chain the other side refuses to reorganize onto. Recovery
then requires explicit operator coordination, which is why independently
operated archive nodes, diverse peers, checkpoints derived from observed
post-launch history, and conservative settlement policy remain necessary.

## Bitcoin And Litecoin Parallels

Atho follows several established defensive patterns while retaining its own
wire format and consensus rules:

- Bitcoin Core persists confirmed, mempool, conflicted, and inactive wallet
  transaction states. Litecoin Core likewise tracks confirmed, unconfirmed,
  conflicted, and abandoned states and moves disconnected transactions back to
  unconfirmed processing.
- Bitcoin and Litecoin implement compact block relay to reduce block
  propagation latency; Atho uses collision-checked compact block recovery with
  full-block fallback.
- Bitcoin Core uses anchors, feelers, and ASN/network-group diversity to reduce
  eclipse risk; Atho implements anchors, feelers, address-family preference,
  and network-group diversity.
- Established chains can ship minimum-chainwork anchors for bootstrap safety.
  Atho cannot honestly freeze a meaningful mainnet minimum before launch; any
  future value requires observed mainnet history and a coordinated release.

## Double-Spend And Replacement Policy

Launch V1 uses a first-seen mempool policy. A later transaction spending an
input already reserved by the mempool is rejected; replace-by-fee is disabled.
Local package policy also caps a transaction at 25 ancestors, each ancestor at
25 descendants, and each ancestor/descendant package at 101,000 vbytes. The
same checks run during ordinary admission, reorg restoration, and mempool
revalidation so a branch switch cannot bypass dependency limits.
`getmempoolinfo`, mempool HTTP summaries, and prevout-spender lookup report
`replacement_policy=disabled_first_seen` and `zero_confirmation_safe=false`.
First-seen policy reduces local replacement ambiguity but is not consensus and
does not make an unconfirmed payment safe: another miner or partition can see a
different spend first. Settlement should rely on canonical confirmations and
the reorg guard, not mempool arrival order.

`gettxspendingprevout <txid> <output_index>` and
`/api/v1/tx/<txid>/spending/<output_index>` identify a known mempool or
canonical spender. Pruned nodes explicitly report when confirmed-history lookup
is incomplete.

Non-coinbase `lock_time` is committed to the Atho V1 transaction ID but does
not currently implement Bitcoin-style absolute or relative timelocks. The
coinbase `lock_time` has the separate consensus role of committing the exact
block height. Reorg revalidation therefore covers active version, fee,
signature, fee and size policy, UTXO, conflict, and maturity rules; there is no additional
non-coinbase timelock state to reevaluate in Launch V1.

Primary implementation references:

- [Bitcoin Core wallet state](https://github.com/bitcoin/bitcoin/blob/master/src/wallet/wallet.h)
- [Bitcoin BIP 152 compact blocks](https://github.com/bitcoin/bips/blob/master/bip-0152.mediawiki)
- [Bitcoin Core peer selection](https://github.com/bitcoin/bitcoin/blob/master/src/net.cpp)
- [Litecoin Core wallet state](https://github.com/litecoin-project/litecoin/blob/master/src/wallet/wallet.h)
- [Litecoin Core chain parameters](https://github.com/litecoin-project/litecoin/blob/master/src/chainparams.cpp)

## Release Tests

The automated suite covers forced depth-1, depth-2, depth-6, and depth-20
reorganizations with exact chainwork and UTXO equivalence, package-aware
parent/child replay, coinbase maturity reversal, recursive winning-branch
double-spend classification, atomic guard/event/feed persistence across
restart, wallet quarantine, settlement review/confirmation gates, sandbox peer
convergence, and retained-boundary pruning behavior. Release review must still
run sustained multi-host partitions and archive/pruned convergence on the
public testnet.
