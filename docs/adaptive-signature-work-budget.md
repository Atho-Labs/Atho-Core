# Adaptive signature work budget

## Status and activation boundary

ASWB-01 revision 2 is wired into the **reset pre-mainnet network namespace**.
Checked primitives in `atho_core::consensus::signature_work` are used by block
acceptance, mining, replay and persisted chainstate. Mempool accounting includes
raw-byte and work limits. Atho is experimental software. Software and paper version headers stay
unchanged; P2P magic is A9-53-57-01/02/03/04 and storage identity is ASW1.

The earlier ATV1 chain namespace is rejected rather than migrated or silently
reinterpreted. All source networks apply ASWB from genesis in this namespace;
there is no historical 5,000-unit validation schedule within it. Address/key
derivation and wallet framing are unchanged. Back up and reset chain data only.
The amendment's arithmetic model is not proof of worst-case network performance.

This is a coordinated development reset, not a new genesis commitment. Magic
separates ordinary old peers and files; it does not cryptographically invalidate
an otherwise ASWB-valid old canonical block if someone deliberately re-encodes
and rebroadcasts it. Use coordinated upgraded/reset bootstrap peers. A final
real-value launch still needs its reviewed genesis/ruleset manifest and recovery
vectors; changing genesis can change domain-bound addresses and must not be
silently substituted into existing wallets.

Input reviewed: `Atho_Adaptive_Signature_Work_Budget_Amendment_v2.pdf`, SHA-256
`780f8470306402096c6738be24c0021aee6bff7572bf2ef0d635d988ade9850c`.

## Purpose and unchanged rules

ASWB replaces the fixed work ceiling with capacity-proportional work
so Hash payments can use the adaptive block space. It retains 35-second proof
of work, the 1–3 million active vbyte range, 12 million raw bytes and weight
units, 75% witness discount, current signatures, typed addresses, grouped
witnesses, transaction size, fees, maturity, issuance and UTXO rules. It does
not mix signature schemes inside a transaction, change keys or require wallet
migration. Both payment profiles share one resource framework, not a guaranteed
equal transaction rate or inclusion priority.

## Candidate resource equations

For the candidate block's own validated parent context, let `V` be its active
limit and `B = floor(31_000 * V / 1_000_000)`. Require
`1_000_000 <= V <= 3_000_000`; therefore `31_000 <= B <= 93_000`.

Canonical block resources satisfy all of:

```text
raw <= 12_000_000
W = 3 * canonical_base_bytes + canonical_raw_bytes
VB = ceil(W / 4)
W <= 12_000_000; VB <= V
S = sum(1 per Lattice group, 64 per Hash group)
S <= B; S <= 93_000
```

`work_budget` rejects invalid context, rather than clamping it. `ResourceUsage`
reads real canonical block size metrics and decodes witnesses; it does not
accept a claimed peer work total. Work is charged for every signer group even
when a successful verification cache could skip the cryptographic operation.
Repeated keys in separate transactions do not erase their charges. Coinbase
has no spend-signature work. Checked arithmetic rejects overflow. Unknown or
malformed key/signature shapes cannot become zero work.

These resource helpers are **not a block validator**. Contextual validation must
still establish coinbase shape, input uniqueness, UTXO membership, typed-lock
profile, canonical signer ordering and exact coverage, commitments, signatures,
fees, subsidy, header ancestry, target and proof of work. A malformed block can
pass a resource-only check and must still be rejected by that validator.

For missing ancestry, an absolute resource prefilter can reject excess raw,
weight, virtual size or 93,000 work; it cannot accept/connect the block. The
old namespace is not accepted by this release. Existing bounded orphan, peer
and verification queues remain necessary before expensive validation.

## Exact serialized capacity, not network throughput

For the current one-input/two-output canonical shapes, the typed reward/header
envelope is 404 raw bytes and 1,598 WU. Each length-wrapped Lattice transaction
adds 1,804 raw bytes / 2,395 WU / 1 work. Hash adds
8,129 raw bytes / 8,720 WU / 64 work.

| Active vbytes | Candidate work | Lattice payments | Equal-count mixed payments | Hash payments |
| ---: | ---: | ---: | ---: | ---: |
| 1,000,000 | 31,000 | 1,669 | 718 | 458 |
| 1,500,000 | 46,500 | 2,504 | 1,078 | 687 |
| 2,000,000 | 62,000 | 3,339 | 1,438 | 917 |
| 2,500,000 | 77,500 | 4,174 | 1,798 | 1,146 |
| 3,000,000 | 93,000 | 5,009 | 2,158 | 1,375 |

Mixed counts include both profiles (half each), exclude coinbase, and use whole
ratio batches. Divide by the 35-second target only for a modeled TPS ceiling.
This is not measured throughput or a delay guarantee. Serializer fixtures pin
the envelope, wrapped increments, exact fits and next-shape overflow. They use
canonical shape witnesses, not funded valid signed network blocks.

For modeled `n` inputs, `o` outputs and `g` groups, the incremental weight is
`82 + 378*n + 180*o + k*g`, with `k=1_575` or `7_900`. The requirement `n>=g`
makes the upper modeled Hash work density `64/8_278` per WU, below 31,000 per
million vbytes. Thus the proposed cap is a guardrail and **not independent CPU
protection for current valid shapes**. Full canonical-shape and malformed-input
validation must confirm the density premise for mainnet qualification. Larger groups,
more outputs and fees change actual packing and incentives.

## Work-aware epoch reducer

For each fully validated block in a constant-limit 864-block epoch:

```text
n_i = max(block_vbytes_i * B, signature_work_i * V)
N = checked_sum(n_i)
D = 864 * V * B
if 100*N >= 85*D: grow one existing bucket
else if 100*N <= 35*D: shrink one existing bucket
else: hold
```

Use `u128` products and comparisons; do not round each block into percent or
equivalent vbytes. Take the maximum before summing, so alternating byte-heavy
and work-heavy blocks do not cancel. Preserve the existing 4,171 growth / 1,043
shrink bucket functions and clamps. Empty blocks contribute their actual
envelope and zero work. Invalid blocks, mempool entries and disconnected
orphans contribute nothing. Genesis occupies height 0 in the existing epoch
alignment; the first close is height 863.

`EpochState` carries active limit, next expected height, completed-block count
and numerator. It rejects nonsequential heights, malformed counters, impossible
numerators and overflow. The pure reducer returns a new state; errors do not
mutate the parent. Copying parent state supports independent branch evaluation
and deterministic replay. It is persisted atomically with UTXOs and restored
from undo; missing or invalid epoch fields fail closed rather than defaulting.

## Integrated surfaces and remaining release qualification

| Surface | Implementation / qualification boundary |
| --- | --- |
| Consensus | Parent-derived dynamic budget in contextual acceptance; absolute-only orphan prefilter; authenticated groups charged before signature verification, including cache hits. |
| Chainstate | Exact numerator/height/count/limit persisted with UTXOs, checked snapshot replay and undo; ASW1 rejects old databases. |
| Mempool / P2P | Cached work updated on insert/remove/rebuild, bounded raw/work admission; peer and response costs use the maximum of structural cost and decoded signer work before crypto, without cache waivers. Existing queue/orphan limits retained. Saturation and multi-node fairness require further qualification. |
| Miner / pool | Shared parent-context budget; scan continues past non-fitting transactions; submissions receive full contextual validation. |
| API / desktop | Stats/supply expose rule and active/maximum budget; mining RPC adds used work and exact epoch numerator. Console exposes these without changing fee rules. |
| Release identity | Distinct ASWB P2P/storage namespaces; development chain reset required. |

Do not reserve consensus quotas by profile. Check inclusion latency and fee
policy under mixed load; local work-aware scoring is a policy decision, not a
silent change to the current minimum fee. No guarantee prevents a miner from
preferring one valid mix.

## Qualification and rollback

The amendment proposes cold full-block validation on an agreed low-cost host
at p95 <=3.5 seconds, p99 <=5 seconds, investigating any >7 seconds. Suggested
validated-relay targets are p95 <=5 seconds and p99 <=7 seconds, measured in a
minimum eight-node, three-network-class topology. Require 72-hour sustained
pressure, bounded queues/memory, no acceptance disagreement, reorg/restart/
replay equality, wallet recovery and independent review. Do not substitute
primitive medians or same-host arithmetic tests for these gates.

Cover 1/2/3M vbytes and 0/1/5/10/25/50/75/100% Hash mixes; unique cold and warm
signatures, malformed inputs, one-output, dense-input/group shapes, dependency
packages, saturation, exact limits +/-1, stale templates, competing-parent
limits, overflow and crash points. Record build, commit, host, seeds, samples,
p50/p95/p99/max, relay, RSS, CPU, disk, stale rate and inclusion latency.

If 31,000 fails qualification, optimize and
retest, or review an explicitly lower capacity target and publish its limits.
For development activation, reset only validated development-chain paths with recoverable
backups, preserving wallets, mnemonic/key material, configuration and operator
credentials. Upgrade all participating nodes coherently. Old-rule binary
rollback after new-rule blocks exist is unsafe; restoration requires an
appropriate pre-activation chain backup or another deterministic upgrade.

## Development activation evidence

The focused qualification run passed 121 core tests, 177 storage tests,
22 mempool tests, eight peer-resource tests and 70 Python checks. Storage
coverage includes an actual 864-block epoch boundary, persistence/restart,
rollback, corruption rejection, missing-undo replay and signed Hash blocks.
The 200 non-ignored desktop tests passed across the full run and isolated
rerun with explicit freshly built node/miner and absolute Cargo paths. The
single ignored real-PoW lifecycle soak was not run. Desktop coverage includes
six mnemonic interaction tests, three combined-send tests, automatic combined
Max, partial-broadcast failure handling and background mining/reopen. These
are regression checks, not exhaustive proof or the sustained-load gates above.

With the re-mined launch-candidate anchor, the pinned compatibility probe uses SHA3-384
`7775761c554bd57c491b6bd4d4d4875d05d78ee0bafc4283c840b0eb4b44050a37e9b3a326f01b53ebf15320d0a9898f`.
The fingerprint includes the mainnet genesis inscription anchor. The probe also
reconstructs the pre-inscription fingerprint with only that anchor substituted,
so unrelated resource, monetary, difficulty and transaction behaviour within
the frozen probe vectors cannot silently change alongside the anchor update.
The monetary/cadence freeze check passed; the work-budget change is deliberate,
not a claim of compatibility with the earlier chain namespace.
The 64-transaction end-to-end benchmark smoke also passed after explicitly
aligning its invented funding prefix with ASWB fixture counters. That synthetic
benchmark is not canonical-history replay or a full-capacity performance result.
The independent pinned C oracle verified all 16 active Falcon network/domain
vectors, including negative checks, and matched the retained frozen corpus
byte-for-byte. Its adapter preserves historical seed positions and rejects
missing/duplicate vectors; the crypto vendor and expected vectors are unchanged.
The final complete node library run passed all 437 tests, including the local
25-node real-socket convergence/restart test. All eight independent consensus
model tests and strict workspace/all-target Clippy passed on pinned Rust 1.95.0.
The socket test is not the multi-host, multi-network-class 72-hour campaign.

The coordinated local/AWS development reset preserves existing genesis,
wallet/key derivation, configuration and node identities. Old chain data is
recoverable from operator-managed backups. Record backup locations privately;
machine-specific directories are not part of the public deployment guide.

Both nodes completed an authenticated peer handshake, and a newly mined
testnet block propagated from the local node to AWS. The replay smoke check
also exposed and prompted correction of a pre-existing diagnostic assumption:
height zero must use each network's frozen genesis target, not the generic
difficulty-profile target. No consensus target or genesis was changed.
After the corrected production rebuild and restart, `verifychain 3 0` passed
on both nodes: genesis-to-tip contextual replay, live UTXO equality and exact
adaptive epoch state equality. Both report ASWB-01-R2 with 31,000 active and
93,000 maximum work units. The deployed `athod` SHA-256 is
`84e2ac860e130bfd43ef78230d12b2148f92ed4ceea6ea496ba623497bce2ac2`.

All saved recovery/backup files and wallet key files were preserved. Client
traffic logs and wallet-selection registry metadata can change normally on
reopening the client; those are not a key migration.

## Running the focused checks

```sh
cargo test --release --locked --offline -p atho-core aswb
cargo test --release --locked --offline -p atho-qt mnemonic_ui --lib
```

The first runs ASWB arithmetic/replay and real-serializer shape tests;
the second includes recovery suggestion press/release behavior. Neither command
constitutes the long-running benchmark or multi-node release gates above.
