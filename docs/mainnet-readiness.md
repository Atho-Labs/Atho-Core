# Launch V1 mainnet readiness

Software version: **1.0.0**. Historical validation record: **25 December 2026 (Pacific)**.

**Experimental software.** This checklist tracks completed tests, unresolved
implementation findings, signed artifacts and operational preparation.

## Integrated security and reliability work

The integrated hardening patches remain in `main` at
`f148c59ccba913e0087f31a86a7dfd599a1e0494` and subsequent commits.
The transfer covered chain-selection poisoning, canonical transaction reporting
after reorgs, rollback and crash recovery, bounded peer state and admission,
mempool eviction, RPC authentication, desktop broadcast ambiguity and amount
parsing, pool/seeder resilience, and measured revalidation/reorg/compact-block
optimizations. Integration also closed the hashed-default RPC password bypass
and added persisted deep-reorg rollback coverage.

Monetary constants, signature algorithms, wallet derivation and address formats
were not changed by this integration. Existing version-one software and format
numbers do not establish universal data compatibility.

Historical reports and agent handoff files are no longer shipped in the source
tree; earlier Git commits retain them. The fixes and regression tests remain.
The local multi-node test tool lives at `scripts/regnet_stress.py`.

## Mainnet v1.0.0 identity

The [mainnet genesis record](mainnet-genesis.md) pins the full Genull quote and
the re-mined timestamp `2026-12-26T03:41:44Z` (25 December, 7:41:44 PM PST).
All mainnet nodes and clients must agree on this identity. Existing testnet,
regnet and prunetest identities are unchanged. No server migration or data
reset is performed by this repository update.

The [historical validation record](mainnet-genesis.md#historical-candidate-checks--25-december-2026-pacific)
distinguishes completed checks from the extended storage/wallet campaign stopped
at the maintainer's request. The interrupted campaign is recorded separately
from completed checks.

Build and sign only after choosing the final source commit and completing the
qualification checklist below. Repository cleanup and passing local regressions
do not replace operator preparation or cross-platform qualification.

## Remaining engineering and operational work

Removing historical reports does not resolve their open items. The following
release follow-ups remain relevant; the earlier reports in Git history retain
their original scope and qualifications. This is not a new security assessment
or an exhaustive list of possible defects.

| Area | Remaining work / operational boundary |
| --- | --- |
| Confirmed-spender indexing | Confirmed-spender lookup still scans the chain; add a spent-output index and resource tests. Keep RPC/API protected. |
| CLI UTXO paging | Migrate the legacy CLI whole-UTXO response to the existing paged scan and test large datasets. |
| Authenticated decoding | Pre-auth frame limits are fixed; authenticated block/transaction decoding still needs safe element/allocation bounds and adversarial memory tests. Authentication is not a scarce identity. |
| Endpoint advertisement | Auto advertisement needs independently verifiable endpoint reachability. Use off or operator-verified explicit mode meanwhile. |
| HTTP and RPC boundaries | Embedded HTTP slow-body deadlines and Host validation, plus off-mainnet RPC-auth defaults, require review. Keep binds loopback and use an authenticated, deadline-enforcing proxy where needed. |
| Wallet secret handling | Review debug plaintext-wallet allowance, residual secret copies and secret CLI arguments. Require encrypted operator wallets; do not put secrets in shell arguments. |
| Sync and reorg bounds | Review unverified sync-height influence, conflict-evidence eviction and capped reorg transaction restoration. |
| Pruned-state provenance | Local fingerprints detect corruption but cannot independently authenticate history if both data and metadata are rewritten. Missing historical bodies or unchecked old undo records require archival resync or independently verified recovery; preserve old data before resync. |
| Recovery resources | Full contextual replay needs scratch disk. Dirty archival recovery can hold multiple UTXO images in memory; qualify large datasets and low-memory hosts. |
| Dependencies and other follow-ups | Review dependency maintenance, storage, peer, seeder and release/installer follow-ups against the exact candidate. Removing their historical reports does not close them. |

Every unresolved item needs a tracked fix with regression evidence, or an explicit
documented release decision with a tested mitigation. Do not silently relabel
an accepted risk as fixed. Do not change consensus limits as a documentation edit.

## Release qualification checklist

- [ ] Resolve or explicitly disposition the outstanding work above and review
  historical open items against the exact candidate commit.
- [ ] Repeat isolated Rust/Python, consensus-compatibility, vendor and lint gates
  after functional changes; run dependency advisory review and retain output.
- [ ] Run longer multi-host hostile-network, resource-pressure, fuzz/sanitizer,
  recovery and deep-reorg campaigns, including the previously ignored long tests.
- [ ] Qualify Windows/macOS and supported GPU paths separately; Linux passing
  does not establish those platforms passed. Validate mobile clients separately.
- [ ] Measure release-build sync, block fsync overhead, both-profile large sends
  and mixed workloads on representative hardware without weakening safeguards.
- [ ] Verify independent seed infrastructure, endpoint ownership, authenticated
  operator interfaces, disk capacity, encrypted backups and restore drills.
- [ ] Build from the approved commit; generate checksums from those exact
  binaries, sign the manifest offline, verify provenance and rehearse rollback.
  Historical lab checksums must not be reused for a new release.
- [ ] Publish the approved network identity, artifact fingerprints, operator
  handoff and activation plan.

Follow [Testing](testing.md), [Release](release.md),
[Production Deployment](production-deployment.md) and
[Signature Profile Migration](signature-profile-migration.md).
