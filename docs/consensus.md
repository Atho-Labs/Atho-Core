# Consensus

This document summarizes the current consensus and policy rules visible in the
repository. It is a guide to the frozen implementation, not a replacement for
the Rust validation code.

The [ASWB-01 implementation](adaptive-signature-work-budget.md) applies to the
reset pre-mainnet namespace. Validation, mining and replay share parent-derived
work limits and exact byte-or-work epoch demand. Mainnet qualification remains open.

## Network Modes

Atho defines four isolated network identities:

- `mainnet`
- `testnet`
- `regnet`
- `prunetest`

Each network has its own consensus ID, address prefix, bootstrap set, ports,
and genesis block.

## Genesis And Founder Hash Anchors

Mainnet's genesis coinbase includes the full Genull quotation in a second,
zero-value data output. The exact UTF-8 bytes (including punctuation and LF
paragraph breaks) are committed by its txid, Merkle/witness roots and header
proof of work. This output is never inserted into the UTXO set. Only the exact
hard-coded mainnet genesis block may carry this exception; ordinary coinbases
and transactions retain their existing payment-lock rules. Other networks are
unchanged. See [Mainnet genesis inscription](mainnet-genesis.md) for the wording
and reproducibility details.

The founder-hash header fields are fixed consensus constants and are shared by
every network:

- Founder hash SHA3-384:
  `3582d92eff98ba5e575ae721ced2b32bf7bea4628971d339dc189fde10716a40b91a67f8eb300894eaebb921754cdd86`
- Founder hash SHA3-512:
  `c93086ce58c4a64ef15672b00836eca94d14ea3810a584360fb11e11f065d5949aa1307f9315bce31316c820e6f58f0dace98f48111e6538a3d7a231e58e51bf`

The frozen Launch V1 genesis anchors identify each network. Consensus resets
require fresh chain data even when those zero-reward anchors are retained:

| Network | Genesis hash | Coinbase txid / merkle root | Nonce |
| --- | --- | --- | ---: |
| mainnet | `000049dbe2985cfffd77f44f96633536f97b2c7a8b125664dd2be4a9e96dfe21651222880fe5d5c45402084c066072a7` | `92ed27be9c4c28c99aff9ba520cee93ca2cbb54c8596785cc42de8309fbdad6c0dddaafd60267fa05525ab2126f13a91` | 208,198 |
| testnet | `00006f7abea3c676bff95b632e00dc0c4a4a2d1ba9339e54b288b650ffcd4cbec7ea46c09ec3331c35070eede5750786` | `f23371783690707630edd50d3f87be1a26b7c7a198e8250cf30f381bc56716310bac2e7169c59dc2602fd5064fced60e` | 118,174 |
| regnet | `0000f3cc3368e2413e8428680d352a6809787afeea952b07c631c6cd6e3049ca64b873918e2a6d3324a8a15f724b5823` | `f23371783690707630edd50d3f87be1a26b7c7a198e8250cf30f381bc56716310bac2e7169c59dc2602fd5064fced60e` | 82,319 |
| prunetest | `0000098d6a6791a96a2506fc09c8cc7eb7c53583a00430f9af3a606174c7c225455ffb94b14f5c3c41d3f9b67d5c9317` | `f23371783690707630edd50d3f87be1a26b7c7a198e8250cf30f381bc56716310bac2e7169c59dc2602fd5064fced60e` | 4,116 |

The associated header timestamps are mainnet `2026-12-26T03:41:44Z`, testnet
`2026-11-30T04:26:10Z`, regnet `2026-09-21T05:53:51Z`, and prunetest
`2026-09-21T05:53:52Z`.

Genesis is a zero-emission anchor. The genesis coinbase output value is `0`
atoms, and spendable subsidy begins at height `1`. Changing any anchor creates
a different network; earlier chain databases must be wiped and rebuilt.
The mainnet and reset-testnet launch target is `00007fff...ffff`, exactly half
the minimum target, so each genesis and first mineable block requires
approximately twice the expected work of the former public-network profile.

## Proof Of Work

- Block hash profile: SHA3-384
- Target block time: 35 seconds
- Retarget interval: every block
- Averaging window: 24 non-genesis target entries
- Full-window observation span: 24 target intervals, or 840 seconds
- Median-time-past window: 11 blocks
- Retarget damping factor: 2
- Maximum target decrease per retarget: 32 percent (difficulty becomes at most about 1.47 times harder)
- Maximum target increase per retarget: 48 percent (difficulty becomes at most about 32.4 percent easier)

At full history, the target calculation averages the targets committed by the
latest 24 non-genesis blocks. Its elapsed-time input is the median time past of
the current tip minus the median time past of the block immediately before
that target window, so it measures exactly 24 target spacings. Each endpoint
uses up to 11 timestamps. Nodes therefore retain 35 recent blocks for identical
retarget calculations across live operation, restart, reorg, header sync, and
snapshot validation. Before both median windows are fully populated, launch
bootstrap uses the direct first-to-last span of the available target entries.

The elapsed span is damped by `2`, then bounded to 68 through 148 percent of
the expected span before it scales the mean target. That window candidate is
then clamped to 68 through 148 percent of the immediately preceding target.
The second envelope is consensus-critical: it makes the advertised 32-percent
hardening and 48-percent easing limits true for every pair of consecutive
headers even while the 24-target mean differs materially from the tip. The
window still smooths sustained changes; a four-times hashrate step reaches the
new operating range within 60 blocks in the deterministic model. Under the
stalled-chain hardening rule, nodes also inspect the individual MTP intervals
inside that same 24-interval span. One or two isolated intervals longer than a
complete 840-second retarget window are treated as outage gaps and contribute
one target interval each. Three or more such intervals remain real sustained
slow production and are retained. This prevents a single shutdown from being
reused by overlapping windows while preserving downward adjustment after a
genuine hashrate loss.

The hardening rule is active from height `1` on mainnet, testnet, regnet, and
prunetest. There is no legacy-height exception and no direct
stall-to-minimum-difficulty reset. Each testnet reset begins from its configured
genesis and therefore uses the hardened calculation from its first mineable
block. Testnet keeps separate network identity, genesis, address, port, storage,
and peer-discovery domains without weakening mainnet consensus behavior.

## Blocks

- Block version: 1
- Active launch virtual-block limit: 1,000,000 vbytes
- Adaptive virtual-block limit range: 1,000,000 to 3,000,000 vbytes
- Adaptive epoch length: 864 blocks, or 8 target-cadence hours 24 minutes
- Adaptive expand threshold: 85 percent of prior-epoch usage
- Adaptive shrink threshold: 35 percent of prior-epoch usage
- Max raw serialized block size: 12,000,000 bytes
- Max virtual block size: 3,000,000 vbytes
- Max block weight: 12,000,000 weight units
- Max signature verification budget: 31,000–93,000 units per block (Lattice 1, Hash 64 per signer group)

Blocks must:

- match the selected network
- contain exactly one coinbase transaction at index `0`
- encode the exact block height in the coinbase transaction's `lock_time`
- contain no duplicate transaction IDs or duplicate spent outpoints
- contain no mutated Merkle or witness tree formed from equal real siblings
- satisfy proof of work
- connect to known history
- pass full contextual validation before becoming canonical

Every non-genesis block must have a timestamp at least one second greater than
the parent chain's 11-block median time past. This rule applies from height `1`
on every network and is enforced during full block connection, branch
validation, header sync, restart replay, and fast audited snapshot import.

Live nodes separately enforce a wall-clock admission policy: a block or
announced header more than 30 minutes ahead of the local clock is rejected or
deferred at node/P2P ingress. This local check limits how far an otherwise
consensus-valid chain can pull synchronized nodes into the future; it is not a
deterministic historical replay rule. Mining chooses local wall time or the MTP
minimum, whichever is greater, while respecting that live future limit. A node
refuses to create a template when its local clock is too far behind the chain.

The median lower bound prevents miners from moving chain time backward, while
the live wall-clock rule limits forward timestamp pressure. Removing the former
MTP-relative ceiling at activation prevents a stopped chain from catching up at
only 300 seconds of chain time per block and falsely holding difficulty down for
hundreds of blocks. Timestamps are not precise wall-clock records, and a
majority-work attacker retains latitude within the accepted range. Operators
must keep clocks synchronized and treat timestamp health warnings as mining and
admission failures, not cosmetic diagnostics.

The coinbase height commitment is part of the canonical transaction bytes and
therefore part of its txid. Replaying a prior coinbase at another height is
invalid even after the earlier output has been spent. This closes the
BIP30-style duplicate-coinbase ambiguity without depending on the current UTXO
set. The current transaction encoding represents the commitment as `u32`, so
the highest representable block height is `4,294,967,295`; miners and validators
both fail closed above that boundary.

The adaptive block limit is deterministic and chain-derived. Nodes compute it
only from completed canonical epochs using each accepted block's consensus
vsize. Local mempool state, timestamps, raw witness volume, votes, and operator
preferences are not inputs to the rule. A block may be smaller than the active
limit; the limit is a maximum, not a target or minimum fill requirement.

The active 1-to-3-million-vbyte range prices txid/base bytes at full weight and
discounts bytes present only in the full transaction encoding. Those discounted
extension bytes include the witness marker and length and profile-specific witness payload.
A representative 1-input/2-output Falcon payment measured at 1,800 raw bytes
and 595 vbytes can fill nearly all of the
3-million-vbyte ceiling while remaining below 12 MB raw.

The validator also checks a 12,000,000-byte raw ceiling. Under the current
constants, that check is defense in depth rather than a separately reachable
packing boundary: `weight = 3 * base + raw`, every block has nonzero base bytes,
and the 12,000,000-weight ceiling is exactly four times the 3,000,000-vbyte
ceiling. Consequently, a block that satisfies the hard weight ceiling is
strictly smaller than 12,000,000 raw bytes. The explicit raw check still protects
decode, propagation, and storage paths against accounting drift or a future
parameter change. ASWB also checks `floor(31,000 * active_vbytes / 1,000,000)`
signature work units. For current canonical shapes this is not an independent CPU bound.

Exact packing includes the 331-byte header, transaction count, typed coinbase
and a four-byte length wrapper around every transaction. The fixed envelope is
398 base bytes, 404 raw bytes and 1,598 weight units.

A one-input/two-output Lattice transaction is 1,800 raw bytes / 595 vbytes;
Hash is 8,125 raw bytes / 2,176 vbytes. Both use 33-byte locks.

| Mix | Active limit | Payments | Exact block vsize | Exact raw bytes | Target-cadence TPS |
|---|---:|---:|---:|---:|---:|
| Lattice | 1,000,000 vbytes | 1,669 | 999,714 | 3,011,280 | 47.69 |
| Lattice | 3,000,000 vbytes | 5,009 | 2,999,539 | 9,036,640 | 143.11 |
| Hash | 1,000,000 vbytes | 458 | 998,840 | 3,723,486 | 13.09 |
| Hash | 3,000,000 vbytes | 1,375 | 2,997,900 | 11,177,779 | 39.29 |
| Equal-count Lattice/Hash | 1,000,000 vbytes | 718 | 997,971 | 3,566,351 | 20.51 |
| Equal-count Lattice/Hash | 3,000,000 vbytes | 2,158 | 2,998,671 | 10,718,111 | 61.66 |

A block has at most 31,000–93,000 verification units according to its parent
limit: Falcon costs one per group and SLH costs 64. Groups count even if cached.
The modeled rows are byte-limited; they are not measured throughput or CPU
qualification. See technical specification Section 11.3.

All boundary cases remain below the 12,000,000-byte raw check. Transaction
granularity can leave a small remainder, so a
"full" block means no remaining eligible transaction fits; it does not require
the displayed vsize to equal the limit exactly. The miner continues scanning
after a transaction does not fit, allowing a smaller later transaction to use
the remainder.

Current one-input/one-output Lattice packing is 1,805 payments at 999,919
vbytes; one more reaches 1,000,472. The table above uses payments with change.
These are deterministic serializer/work-budget vectors, not throughput
measurements. Both pure-profile and mixed-profile full-node production
workloads remain required before release. [Benchmarking](benchmarking.md)
records the current short primitive measurements and their limitations.

Adaptive block-limit flow:

```text
current canonical limit L
        |
        v
track N += max(vbytes * B, work * L) over 864 blocks
        |
        v
epoch closed?
  |
  +-- no  -> keep L for the next direct tip extension
  |
  +-- yes
        |
        v
100*N >= 85*(L * B * 864)? -> advance one deterministic growth bucket
100*N <= 35*(L * B * 864)? -> retreat one deterministic shrink bucket
otherwise                   -> hold L
        |
        v
clamp result to 1,000,000..3,000,000 vbytes
and still enforce raw, weight, and signature-work caps on every block
```

Tip-extension versus competing-branch flow:

```text
received block
    |
    v
hard size caps / decode / network checks
    |
    v
extends local canonical tip?
  |
  +-- yes -> apply active adaptive vbyte limit early
  |          -> full validation -> canonical tip update
  |
  +-- no  -> keep hard caps only, buffer the branch,
             then re-evaluate later by ancestry and work
```

## Transactions

Consensus-enforced transaction limits:

- Max transaction raw size: 250,000 bytes
- Max transaction virtual size: 250,000 vbytes
- Max outputs: 64
- Minimum output amount: 100 atoms
- Required fee floor: `max(600, raw bytes)` for Lattice; `max(600, vbytes)` for Hash

Additional mempool and wallet policy limits standard transactions to 1,024
inputs. A block transaction can use more inputs if it satisfies the consensus
size limits, witness rules, signature-check budget, and all other validation
rules. The 100-atom minimum output amount applies in both mempool and block
validation; it is not only a relay preference.

Every non-coinbase transaction must:

- decode canonically
- satisfy the fee floor
- use the canonical lock-digest ownership model
- provide a valid, canonical Falcon-512 or Hash SLH-DSA-SHAKE-128s witness

Falcon public keys and signatures have exact consensus lengths of `897` and
`666` bytes. Verification first applies the backend's canonical encoding check,
then verifies the signature over the node-reconstructed network- and
genesis-domain-separated signing digest. Trailing bytes, alternate encodings,
missing signer groups, duplicate or noncanonical input references, uncovered
inputs, and stripped or modified witness data fail closed.

Validators count one unit per Falcon group and 64 per SLH group, rejecting a block
above the parent-derived ASWB budget while preparing transactions, before parallel signature
verification begins. The work count is separately checked, but at ASWB's
allowance current canonical shapes reach byte/weight limits first. It is not
an independent CPU-time bound; worst-case full-block qualification is required.

The base txid excludes witness data. The full witness commitment
identity includes the witness, and the ordered witness root is committed in the block
header. This preserves a stable base identifier without allowing witness
changes to pass block commitment validation.

### Signature-profile evolution

Launch V1 freezes the exact Standard Falcon-512 and Hash SLH-DSA-SHAKE-128s behavior
into Atho consensus. Publication of final FN-DSA/FIPS 206 does not modify those
rules automatically. Any successor requires a distinct profile and lock type,
independent vectors, complete ecosystem support, public-testnet rehearsal, and
a deterministic fixed-height consensus activation. V1 key and address bytes
must never be reinterpreted as successor material.

A normal migration adds the successor beside V1, moves value through ordinary
V1-authorized transactions into successor outputs, and may later prohibit new
V1 outputs. Full nodes retain frozen V1 verification for historical blocks even
if wallets retire V1 key generation. A practical forgery vulnerability requires
a separately specified freeze and recovery process because an ordinary V1
signature would no longer prove which claimant is the owner. See
[Signature Profile Evolution and Migration](signature-profile-migration.md).

Odd commitment-tree layers duplicate their final hash as part of the frozen
root algorithm. Validators separately track whether equal real siblings occur
at any layer and reject that mutated body, while ordinary odd-leaf padding does
not set the mutation flag. Sync also checks base-txid uniqueness before caching
an invalid header. A duplicate-last body or same-txid witness/fee and size policy variant is
therefore attributed to its peer; an active download is retried from another
source instead of poisoning the valid header hash. Bodies already stored locally
are not downloaded again. This detection does not change existing roots, block
hashes, genesis anchors, or canonical bytes. The serialized-byte fee floor,
dust rules, shape limits and mempool capacity controls provide transaction
anti-spam policy; only blocks perform proof of work.

## Coinbase, Fees, Tips, And Supply

Monetary and confirmation constants:

- Display precision: 8 decimals
- 1 ATHO: 100,000,000 atoms
- Coinbase maturity: 200 inclusive confirmations
- Normal transaction consensus spendability: 1 confirmation
- Wallet default confirmation filter: 6 confirmations
- Dust threshold: 100 atoms
- Premine: none
- Soft cap: `15.875 million ATHO` (`15,875,000 ATHO` exactly)
- Hard maximum supply: none
- Tail emission: yes
- Emission model: `model_8_to_0_0625_seven_era_halving_with_permanent_tail`

Coinbase maturity uses an inclusive count at the candidate spending height:
an output created at height `H` has `S - H + 1` confirmations in a candidate
block at height `S`. It first becomes spendable at `S = H + 199`, where that
count reaches 200. Earlier candidate blocks reject the spend.

Frozen subsidy schedule:

| Reward height | Subsidy |
| --- | --- |
| `0` | `0 ATHO` |
| `1 ..= 1,000,000` | `8 ATHO` |
| `1,000,001 ..= 2,000,000` | `4 ATHO` |
| `2,000,001 ..= 3,000,000` | `2 ATHO` |
| `3,000,001 ..= 4,000,000` | `1 ATHO` |
| `4,000,001 ..= 5,000,000` | `0.5 ATHO` |
| `5,000,001 ..= 6,000,000` | `0.25 ATHO` |
| `6,000,001 ..= 7,000,000` | `0.125 ATHO` |
| `>= 7,000,001` | `0.0625 ATHO` permanent tail |

Derived issuance facts at the 35-second target cadence:

- Protocol blocks per day: 2,468 whole blocks
- Protocol blocks per 365-day year: 900,820
- Soft cap through height `7,000,000`: exactly `15,875,000 ATHO`
- First-era protocol-year issuance: `7,206,560 ATHO`
- Permanent-tail protocol-year issuance: `56,301.25 ATHO`
- Tail start: height `7,000,001`, approximately `7.77` target-cadence years
- No final subsidy height and no hard maximum supply. The soft cap is a
  finite-era milestone, not a consensus ceiling; permanent tail issuance makes
  supply grow while annual percentage inflation declines toward zero forever.

Coinbase claim flow:

```text
block height h
    |
    v
look up scheduled subsidy for h
    |
    v
sum required fees and optional tips from included transactions
    |
    v
coinbase may claim exactly:
scheduled subsidy + included transaction fees
    |
    v
overclaim by 1 atom? -> reject block
underclaim?          -> still invalid for coinbase reward mismatch
```

The tip structure is straightforward:

- the fee floor is mandatory consensus policy
- any positive remainder above that floor is an optional miner tip
- miners are free to prefer higher-tip transactions when block space is scarce

Launch V1 mempool admission is first-seen and does not implement
replace-by-fee. A second mempool transaction reserving the same outpoint is
rejected locally, but this is node policy rather than consensus: another peer,
partition, or miner can receive a different spend first. Zero-confirmation
payments are therefore never described as safe. Mempool validation and mining
selection understand unconfirmed parent/child packages, keep parents ahead of
children, and recursively remove descendants when an ancestor becomes invalid.
The default mempool package-size budget is 250,000 vbytes, matching the
maximum standard transaction vsize. A single standard-size transaction can
therefore enter an empty mempool, while larger unconfirmed parent/child
packages still face the same bounded budget. Wallets may split a full-balance
spend across independent transactions when the inputs do not fit in one.

For non-coinbase transactions, `lock_time` is serialized into the transaction
ID but has no Bitcoin-style absolute or relative timelock semantics in Launch
V1. Coinbase uses the same field for the separately enforced exact-height
commitment.

## Reorgs And Forks

Chainstate supports competing branches, work-based fork choice, pruning, and
bounded reorg handling.

Current fork-handling constants:

- Prune depth: 500,000 blocks
- Max reorg depth: 500,000 blocks
- Finalization depth: 500,000 blocks

Raw block-file pruning never crosses the same 500,000-block safety horizon,
including when a byte target is configured. Finalized body files, witness-bearing
transaction records, block-membership indexes, and obsolete rollback records
are deleted together. Header metadata, canonical height indexes, chainwork, the
current UTXO set, and witness-free undo records inside the reorg horizon remain.
The policy therefore retains the data required for an exact 500,000-block reorg
after pruning and restart; a deeper reorg fails before mutation. A literal
boundary-sized branch switch has not been demonstrated by unit tests and must
pass release-class memory, disk, and restart benchmarks before launch. Archive
mode (`athod --archive` or `archive=1`) retains every body and is required for
full-history serving and snapshot export. Pruned nodes still fully validate the
chain and can import a validated full snapshot.

The 500,000-block reorg cutoff is enforced by chain selection on both archive
and pruned nodes; it is not a user-adjustable mainnet pruning setting. Deleting
older bodies is local storage behavior, while refusing a deeper competing
branch is a network-critical finality *policy*. This is not cryptographic
finality: independently initialized or partitioned nodes can still retain
different histories if the disagreement outlives the cutoff. Test-only
`prunetest` overrides do not apply to mainnet or testnet.

At the 35-second target cadence, 500,000 blocks is about 203 days. The byte
target is not a disk cap because it can never override this protected window.
At sustained full blocks, operators should plan for roughly 1.6 TB of raw body
files near the 1,000,000-vbyte launch limit, roughly 3.2 TB near the eventual
3,000,000-vbyte limit for representative Falcon payments, and up to about 6 TB
at the explicit 12 MB raw ceiling, plus LMDB, indexes, logs, and headroom.

Pruning uses a rebuildable per-file LMDB index rather than scanning every block
record on every tip extension. The metadata transition that marks a whole file
pruned also persists a pending-deletion journal. File deletion is idempotently
retried after transient errors and on restart. `getblockchaininfo` and
`/api/v1/status` expose indexed retained bytes, cumulative pruning, pending
files, last success, and the last error. Files awaiting deletion can still
consume physical disk after their records leave the retained-byte counter. A
node with `pruning.healthy=false` remains able to validate blocks, but operators
must correct the storage problem before disk pressure becomes an outage.

Before canonical mutation, the node durably records a fail-closed reorg intent.
It disconnects through undo, connects the higher-work branch, restores eligible
disconnected parent/child packages in dependency order, and recursively marks
transactions displaced by a winning-branch double spend. Completion atomically
persists the detailed reorg event and its sequenced disconnect/connect change
batch while deleting the intent. An interrupted operation therefore remains
visible after restart as an incomplete journal requiring a rescan.

Every accepted event contains depth, fork height, old/new tips and chainwork,
connected/disconnected blocks, and a disposition for each retained
disconnected transaction. Wallet activity uses `Pending`, `Confirmed`,
`Reorged`, and `Conflicted` states and publishes explicit settlement eligibility
and quarantine fields. A depth-2-or-greater event pauses the exposed automated
settlement guard until the winning tip gains 20 blocks and an operator
persistently acknowledges review; integrations must honor that guard
themselves. The persistent change feed retains 4,096 block and mempool events
and reports cursor gaps or broken tip paths as rescan requirements. A startup
mempool-reset event prevents consumers from retaining stale unconfirmed state
across processes. Atho
intentionally does not use a shallow 6- or 20-block hard reorg cutoff because
that can preserve an honest partition as a permanent chain split. See [Reorg
Safety And Confirmations](reorg-safety.md).

## Upgrade Activation

Atho currently uses a deterministic fixed-height ruleset schedule. Because no
mainnet has launched, the consensus ruleset, block, and transaction versions
remain Launch V1 (`1`) from height `0`; storage schema is `1`. The current and
minimum P2P protocol versions are `1`; mandatory genesis/ruleset binding
separately isolates earlier prelaunch histories. Distinct `ASW1` database and
authenticated `ATHOWLV1` wallet namespaces prevent old version-1 file aliasing.
No future ruleset version is
declared in the launch schedule.
Schedule validation requires a
baseline entry at zero, unique names and versions, strictly increasing active
heights, and no active entry after a dormant one. The applicable rules are
therefore derived only from the candidate branch height and the compiled
schedule, including across reorganizations.

The pre-mainnet hardening is active from height `1` on every network. A testnet
reset starts a new chain identity and applies the same rules from its first
mineable block. Any later activation requires a reviewed release that assigns
an explicit height and freezes all affected versions. Miner signaling alone
does not activate dormant code in the current protocol.

## Bitcoin-Inspired Protections

These are Atho-native equivalents, not copies of Bitcoin serialization or
script rules:

| Design principle | Atho rule |
| --- | --- |
| BIP 30 duplicate protection | A block cannot repeat a txid; chainstate cannot replace a live outpoint; block-scoped archive recovery is not txid-alias based. |
| BIP 34 coinbase uniqueness | Coinbase `lock_time` must equal the exact `u32` block height. |
| BIP 66 canonical signatures | Falcon key/signature lengths and backend canonical encodings are mandatory before verification. |
| BIP 147 malleability closure | Atho has no Bitcoin script dummy element; canonical witness groups and complete input coverage are enforced, and witness/fee and size policy changes alter the header-committed witness identity. |
| BIP 9 upgrade safety | Atho uses validated fixed-height activation; no miner-signaled deployment is currently active. |
| BIP 130 header relay | Bounded direct header batches receive full contextual header validation before body download. |
| BIP 144 witness relay | Full-witness service capability is mandatory and stripped witness bodies cannot satisfy the header witness root. |
| BIP 152 compact relay | Header-keyed short IDs, collision-safe lookup, exact missing-index recovery, commitment checks, and full-block fallback. |

## Validation Source

The authoritative implementation is in:

- `crates/atho-core/src/consensus/`
- `crates/atho-core/src/genesis.rs`
- `crates/atho-storage/src/validation.rs`
