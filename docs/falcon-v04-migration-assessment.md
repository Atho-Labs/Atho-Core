# `rust-fn-dsa` v0.4 Migration Assessment

## Decision

Atho must not replace its frozen v0.3 Falcon dependency with v0.4 as an ordinary
library update. Version 0.4 is wire- and consensus-incompatible. The current
mainnet candidate therefore remains on the explicitly named Atho Falcon V1
profile while v0.4 is evaluated as a future protocol version.

The canonical production transition and vulnerability-response policy is
[Signature Profile Evolution and Migration](signature-profile-migration.md).
This document assesses one pre-standard upstream release; it does not designate
v0.4 as Atho's eventual successor profile.

NIST still lists Falcon-derived FIPS 206 as in development. Upstream describes
v0.4 as alignment with a *guessed* future FN-DSA standard, not a final FIPS 206
implementation. Atho must not claim final FIPS 206 compatibility for either
profile.

## Material v0.4 changes

This assessment concerns Falcon only. The independent FIPS 205 Hash profile
uses `vendor/fips205` and is unaffected by `rust-fn-dsa` version changes. The
1024-parameter comparisons below are historical upstream facts, not an active
Atho address or spend profile.

| Area | Atho V1 / upstream v0.3 | Upstream v0.4 impact |
|---|---|---|
| Public key | Existing encoded polynomial form | NTT representation; public-key bytes and address commitments change. |
| Signing key | 1,281 bytes (512), 2,305 bytes (1024) | Adds a 64-byte public-key hash: 1,345 and 2,369 bytes. Existing wallet records do not decode directly. |
| Message processing | Context, hash identifier, and supplied prehash are processed by the v0.3 profile | Introduces a 64-byte `mu` construction that includes context, prehash identifier, and hashed public key. Existing signatures do not verify. |
| Encoding | v0.3 mixed historical conventions | Internal and external encodings harmonized to little-endian. Consensus byte strings change. |
| Signing randomness | v0.3 internal seed behavior | 40-byte internal seeds and a fresh signing seed on each attempt. Deterministic vectors change. |
| Signature bound | Historical Falcon bound | Enforces maximum infinity norm 840. Acceptance behavior changes. |
| Compatibility | Original Falcon support remains available upstream | Original Falcon support and SHAKE256x4 are removed. |
| Key generation | v0.3 key generator | Imports a newer, faster, lower-memory generator. Seed-to-key vectors change. |

## What a direct dependency swap would break

- Existing serialized private keys and wallet datafiles.
- Public-key bytes and therefore any address or lock derived from those bytes.
- Existing transaction, message, package, node-identity, and observer signatures.
- Frozen KATs and cross-implementation vectors.
- Witness-size constants and fee/weight calculations for secret-key containers
  and tools that serialize them.
- Hardware signer, offline PSAT, backup, recovery, and import/export formats.
- Consensus between upgraded and non-upgraded nodes.

## Required migration design

Before v0.4 can be proposed, the project must define:

1. A new profile identifier distinct from Lattice ID 1 and Hash ID 2.
2. New canonical key, signature, witness, wallet-file, backup, QR, and PSAT encodings.
3. Whether activation occurs at a height on the existing chain or in a new
   genesis network; a silent in-place replacement is forbidden.
4. Dual-profile validation and replay separation during any transition period.
5. A wallet procedure that derives or imports new keys without pretending old
   private-key bytes are v0.4 keys.
6. Updated size, fee, block-capacity, recovery-time, and low-end hardware
   benchmarks.
7. Independent C/Rust valid and invalid vectors for every Atho domain and
   network.
8. AVX2, scalar x86-64, 32-bit x86/SSE2, AArch64/NEON, sanitizer, fuzz, and
   side-channel release evidence.
9. A deterministic activation schedule and explicit old-node behavior.
10. Operator, miner, exchange, hardware-wallet, mobile-wallet, and explorer
    rollout documentation.

Until those requirements are satisfied and reviewed, v0.4 may be fetched into
an isolated research branch or temporary comparison directory only. It must not
replace the consensus dependency on the production branch.

When final FIPS 206 is published, Atho should repeat this assessment against
the actual standard and mature candidate implementations. Publication triggers
review, not activation. Adoption proceeds only as a distinct, independently
tested consensus profile when its security, interoperability, maturity, or
operational benefits justify the migration risk.
