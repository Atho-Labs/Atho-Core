# Signature Performance and Capacity — Launch V1

Atho supports Lattice (Falcon-512) and Hash (FIPS 205 SLH-DSA-SHAKE-128s)
as peer payment profiles. This page separates measured primitive costs,
deterministic packing calculations and unmeasured production performance.
Neither a shorter signature nor a faster timing is a security ranking.

The [ASWB-01 implementation and qualification plan](adaptive-signature-work-budget.md)
define 31,000–93,000 work units in the reset pre-mainnet namespace. Activation
does not turn modeled packing counts into measured network performance.

## Integrated runtime optimizations

The implementation includes incremental disconnect, bounded mempool
revalidation and compact-block processing optimizations. Measure the exact
release candidate on representative hardware before publishing performance
claims; historical report timings are not current release measurements.
Full admission and block verification remain intact. Default block-file fsync
improves crash durability but its initial-sync cost still needs measurement.
See [Mainnet Readiness](mainnet-readiness.md) before presenting any throughput
estimate as a qualified release capacity.

## Current short measurement — 10 December 2026

| Environment | Recorded value |
| --- | --- |
| CPU | Intel Core i3-2100 at 3.10 GHz, 2 cores / 4 threads |
| Architecture | x86-64; AVX available, no AVX2 |
| RAM | 7.7 GiB usable; 2 GiB swap |
| OS / compiler | Linux 6.8.0-51-generic / rustc 1.95.0 |
| Software | Atho v1.0.0, pre-mainnet dual-profile candidate |
| Build | Development profile; optimized vendored crypto/SHA3 packages, unoptimized Atho adapter |
| Workload | 48-byte digest; 1 keygen, median of 3 signs and 32 uncached verifies per profile |
| Conditions | Short development smoke measurement; other validation/build activity may contend |

| Profile | Key generation, ms | Median sign, ms | Median verify, ms |
| --- | ---: | ---: | ---: |
| Lattice | 12.883301 | 4.635958 | 0.119752 |
| Hash | 786.162375 | 4280.085883 | 3.358333 |

These are primitive timings, not release benchmarks, wallet latency guarantees,
network TPS, confidence intervals, worst-case bounds or constant-time evidence.
Signing includes adapter/key-decoding work and fresh OS entropy. Verification
calls the backend directly, without the node's successful-signature cache.
Fixed seeds are public test inputs, never production wallet entropy.

Reproduce the short workload with:

```bash
cargo run -p atho-crypto --example signature_profiles_benchmark --offline -j 2
```

For release evidence, repeat the same example with `--release` on a quiet host,
record the exact commit and compiler/options, collect many independent samples,
and publish dispersion and worst cases. Keep development and release results
separate. The same command tests both profiles; do not compare a cached Falcon
result with an uncached SLH result.

## Exact sizes, fees and packing

Both profiles use a 33-byte lock and 53-character address. For a one-input,
two-output transaction with one owner group:

| Property | Lattice | Hash |
| --- | ---: | ---: |
| Public / secret key bytes | 897 / 1,281 | 32 / 64 |
| Signature bytes | 666 | 7,856 |
| Raw transaction bytes | 1,800 | 8,125 |
| Virtual bytes | 595 | 2,176 |
| Minimum fee, atoms | 1,800 | 2,176 |
| Signature work units | 1 | 64 |

Base bytes are `14 + 89*N + 45*O`; witness bytes are
`4 + group_bytes*G + 22*N`, with group bytes 1,575 / 7,900.
Raw bytes add the six-byte marker/length envelope; weight is
`3*base + raw` and vbytes round up `weight/4`. Lattice pays the raw-byte
floor and Hash the vbyte floor, each with a 600-atom minimum.

| One-input/two-output mix | At 1M vbytes | At 3M vbytes | Target-cadence TPS ceiling |
| --- | ---: | ---: | --- |
| All Lattice | 1,669 payments | 5,009 payments | 47.69 / 143.11 |
| All Hash | 458 payments | 1,375 payments | 13.09 / 39.29 |
| Equal Lattice/Hash count | 359 + 359 | 1,079 + 1,079 | 20.51 / 61.66 combined |

These are serialization/work-budget ceilings at a 35-second target, **not
measured sustained TPS**. The ASWB budget scales from 31,000 to 93,000 units;
current modeled shapes reach byte limits first. A different mix or shape changes
the result. Several inputs from one owner use one signer group. More owners
consume more work and signature bytes. The budget remains deliberately bounded
pending release-class worst-case calibration; it does not guarantee equal TPS.
Fee/shape vectors and serializer boundary tests pin the math.

The current one-output Lattice boundary is 1,805 payments at 999,919 vbytes;
the next reaches 1,000,472. Old untyped-lock byte counts and old throughput
figures are not current candidate measurements and are not presented as such.

## Modern-hardware comparisons

No matched current-candidate modern-host measurement has been supplied.
Modern-system improvement percentages are **N/A**, not inferred from generic
CPU scores. Run the same commit, profile, sample counts, cache mode, transaction
mix and hardware/power settings on each machine.

```text
throughput increase (%) = ((new rate / reference rate) - 1) * 100
elapsed-time reduction (%) = ((reference time - new time) / reference time) * 100
```

Record CPU/system model, cores, RAM, disk, OS, Rust version, commit,
thermal/power mode, background load, sample counts, median and dispersion.
The older reference hardware influenced bounded memory, queues, pruning and
background work; it is not a promise that every small device can serve an
adversarial public network.

## Remaining production measurements

Primitive tests do not establish full-block validation latency, mempool
throughput, relay convergence, long-state synchronization, deep reorg behavior,
or mobile power consumption. Run both pure-profile and mixed-profile full-node
workloads in release mode, without the positive cache as well as with it.
Validate fees, conflict handling, commitments and durable UTXO results before
reporting timing. Native AVX2, AArch64/NEON, 32-bit x86, side-channel review,
mutation fuzzing and sustained multi-host testing remain release gates.
See [Testing](testing.md) and [Signature Profiles](signature-profiles.md).
