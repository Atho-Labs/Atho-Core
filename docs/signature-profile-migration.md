# Signature Profile Evolution and Migration

This document is the operational companion to Sections 8.3 and 27 of the
[Atho Technical Specification](whitepaper/ATHO_TECHNICAL_SPECIFICATION.md).
It describes how Atho can evaluate a future final FN-DSA/FIPS 206 standard,
introduce a successor to Atho Falcon V1, retire V1 from new activity when
justified, and respond to a material vulnerability. It does not declare a V2
ruleset or activation height.

## Current policy

Atho Falcon V1 is the consensus-frozen Falcon-512 Lattice profile implemented
by the pinned `vendor/fn-dsa` dependency and Atho-specific domains, prehash,
encodings and network binding. The independent Hash profile is Pure FIPS 205
SLH-DSA-SHAKE-128s from `vendor/fips205`, not Falcon V1 or prospective FN-DSA.
Both have typed addresses, locks and witness rules. Upstream releases do not
change either profile automatically. ID 3 is reserved and currently invalid.

Final FN-DSA publication will trigger a formal comparison, not an automatic
upgrade. A migration proposal proceeds only when its measured benefits exceed
its consensus, implementation, ecosystem, and user-migration risks. Relevant
reasons may include a demonstrated security improvement, final-standard or
hardware interoperability, materially better verification or memory behavior,
or a weakness in V1. Novelty or a higher dependency version is not sufficient.

## Required successor design

A successor profile must define and freeze:

- a new stable profile identifier distinct from active IDs 1 and 2;
- distinct network-bound address and lock types;
- canonical public-key, private-key, signature, and witness encodings;
- new transaction, message, package, node-identity, and release-signing domains;
- wallet derivation, backup, QR, contact, PSAT, and hardware-signer formats;
- verifier work accounting, byte/weight limits, and malformed-input budgets;
- valid and invalid vectors for every profile, domain, and network;
- deterministic activation and reorganization behavior; and
- precise behavior for V1 outputs before and after activation.

Consensus chooses the verifier from the spent UTXO's canonical lock type. A
transaction cannot select an arbitrary algorithm by name. V1 and a successor
remain different authorization types; neither decoder accepts the other's
material.

## Normal migration sequence

### Stage 0: research only

Pin the final specification and candidate implementations outside active
consensus. Compare them with V1, reproduce independent vectors, audit signing
and verification, and benchmark every supported architecture. No production
wallet should generate successor addresses during this stage.

### Stage 1: dormant implementation

Implement the successor behind an inactive, named ruleset. Complete node,
miner, wallet, mobile, API, explorer, exchange, pool, offline-signing, backup,
and recovery support. Test mixed-profile blocks, reorgs, pruning, snapshots,
rescans, and low-resource nodes.

### Stage 2: public-testnet rehearsal

Activate on a fresh or explicitly scheduled testnet height. Rehearse upgrades,
downgrades before activation, service outages, reorgs across the boundary,
wallet restoration, and mass V1-to-successor migration. Freeze the resulting
formats and vector corpus before a mainnet proposal.

### Stage 3: additive mainnet activation

At a predetermined height, upgraded nodes begin accepting the successor while
V1 remains valid. Wallets may offer both profiles initially, then default new
receiving addresses, change, and mining rewards to the successor after the
ecosystem is ready.

### Stage 4: stop creating new V1 outputs

A later, separately announced activation may reject transactions that create
new V1 outputs. Existing V1 inputs remain spendable, but migration transactions
must create successor outputs, including change. This makes the remaining V1
UTXO set decrease monotonically.

### Stage 5: long-term V1 treatment

If V1 remains secure, the least disruptive policy is to permit remaining V1
outputs to migrate indefinitely. Wallets can stop generating V1 keys while
archival nodes retain the frozen verifier for history. A deadline that freezes
or destroys unmigrated value requires exceptional justification and a separate
consensus review.

## Wallet behavior

V1 key bytes are not successor key bytes. Wallets generate or derive new keys
under the successor's reviewed rules and transfer value on-chain:

```text
V1 UTXO
  -> transaction authorized by the existing V1 key
  -> successor recipient output
  -> successor change output
```

The wallet must scan for every V1 receive and change output before reporting
migration complete. It must retain the old encrypted backup while any V1
output, immature reward, unconfirmed transaction, or recoverable history still
depends on it. Migration interfaces must show fees, destination profile,
network, remaining V1 balance, and confirmation state without implying that a
private key was converted in place.

## Historical compatibility

Retiring V1 from new use does not erase it from consensus history. A full node
validating from genesis must retain enough frozen V1 verification code to check
historical blocks. Removing that verifier would require trusting a checkpoint
or state snapshot and would no longer provide the same independent-validation
property. Historical V1 verification should therefore remain isolated,
reproducible, and covered by its permanent vector corpus.

## Vulnerability response matrix

| Finding | Default response |
|---|---|
| Implementation bug with unchanged accepted signatures | Patch and release without changing consensus; rotate exposed keys when appropriate. |
| Side channel, weak RNG, or secret-memory exposure | Patch signers immediately, identify affected builds, and migrate potentially exposed funds. |
| Credible but not yet practical cryptanalytic weakness | Stop new V1 address use, accelerate successor testing, and schedule prohibition of new V1 outputs. |
| Private-key recovery from observed V1 signatures | Prioritize previously used addresses, release emergency migration tooling, and shorten the transition window. |
| Practical V1 signature forgery | Freeze ordinary V1 spending at an explicit height and activate only a separately specified ownership-recovery path. |
| Cross-implementation consensus disagreement | Stop rollout or activation, publish deterministic vectors, and coordinate a corrected consensus release. |

Practical forgery is qualitatively different from an ordinary deprecation. If
an attacker can forge V1 signatures, a V1 signature no longer distinguishes
the owner from the attacker. A normal sweep transaction is then a race rather
than a secure migration.

An emergency freeze must identify the V1 UTXO set deterministically at a block
height. Recovery must use independent ownership evidence committed before the
break or a separately reviewed consensus process. There is no administrative
key, runtime flag, or off-chain database that can safely invent ownership. If
no independent recovery evidence exists, a completely trustless forced
migration may be impossible; documentation and wallet design must state this
limit honestly.

## Release evidence

Every successor or retirement proposal must publish:

- the exact specification and implementation commits;
- source and binary reproducibility evidence;
- independent cross-implementation vectors;
- architecture, sanitizer, fuzz, timing, and mutation results;
- before/at/after activation and reorg vectors;
- testnet rehearsal dates and observed failures;
- wallet and service compatibility matrices;
- resource and block-capacity measurements;
- migration, backup, downgrade, and emergency instructions; and
- signed releases and the deterministic activation manifest.

Until those successor gates are satisfied, the active profiles from genesis
remain Lattice/Falcon V1 (ID 1) and independent Hash/SLH-DSA (ID 2).
