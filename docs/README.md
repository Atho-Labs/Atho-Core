# Atho Documentation

This directory is the authoritative documentation for the current Atho Launch
V1 implementation. It contains implemented prelaunch behavior, operator instructions,
protocol references, and release requirements. The explicitly labeled Cloak
papers are a future design, not implemented behavior. Retained audit and reset
records identify their historical scope and tested revision.

Current software version: `v1.0.0`

The monetary schedule reaches a 15.875 million ATHO soft cap
(`15,875,000 ATHO`) through height 7,000,000, then continues with permanent
tail issuance. Because that tail never ends, the protocol has no hard maximum
supply.

**Experimental software.** Testing, signed artifacts and operational procedures
are documented below.

Use the [complete documentation index](index.md) to look up a guide by task or
area.

The [ASWB-01 capacity/work implementation](adaptive-signature-work-budget.md)
uses a reset P2P/storage namespace, with checked consensus, template and durable
epoch accounting. Development activation does not complete mainnet performance
qualification. Preserve wallet material when rebuilding old chain data.

## Mainnet Readiness

Use the release checklist to track implementation findings and validation work.

The implementation has defined consensus rules, network separation, bounded
resource policies, encrypted P2P transport, authenticated loopback RPC,
wallet encryption, release checks, and substantial automated coverage. The
remaining blockers include unresolved implementation findings listed in the
[current mainnet readiness checklist](mainnet-readiness.md), plus a sustained
multi-host public testnet soak, working independently operated mainnet seed
infrastructure, cross-platform artifact testing, release signing and
provenance, and long-duration hostile-network and deep-reorganization evidence.

Exchange-facing node primitives are present, including address/UTXO indexing,
raw transaction broadcast, offline signing, reorg outcomes, and a persistent
change feed. This does not make `athod` a custodial exchange: customer ledgers,
idempotent withdrawals, approval policy, compliance, and hot/cold key
operations remain external responsibilities. See
[Exchange Integration](exchange-integration.md).

See [Production Deployment](production-deployment.md),
[Testing](testing.md), and [Release](release.md) for the required evidence.
Current candidate checks and remaining engineering work are tracked in
[Mainnet Readiness](mainnet-readiness.md).

## Choose Your Starting Point

| Goal | Start here | Then read |
| --- | --- | --- |
| Build and run Atho | [Setup](setup.md) | [Configuration](configuration.md), [Commands](commands.md) |
| Run a production candidate | [Production Deployment](production-deployment.md) | [Testing](testing.md), [Release](release.md), [Troubleshooting](troubleshooting.md) |
| Use the desktop wallet | [Wallet](wallet.md) | [Offline Transactions](offline-transactions.md), [Message Signing](message-signing.md) |
| Operate mining | [Mining](mining.md) | [Mining RPC](mining-rpc.md), [Mining Pools](mining-pools.md) |
| Integrate an application | [API](api.md) | [Production API](production-api.md), [Mobile Light-Client API](mobile-light-client-api.md), [Commands](commands.md) |
| Integrate an exchange or custodian | [Exchange Integration](exchange-integration.md) | [Reorg Safety](reorg-safety.md), [Offline Transactions](offline-transactions.md) |
| Understand the protocol | [White Paper](whitepaper/ATHO_WHITE_PAPER.md) | [Technical Specification](whitepaper/ATHO_TECHNICAL_SPECIFICATION.md), [Consensus](consensus.md), [Architecture](architecture.md) |
| Review network behavior | [Network Connectivity](network-connectivity.md) | [P2P Hardening](p2p-hardening.md), [Reorg Safety](reorg-safety.md) |
| Prepare a release | [Testing](testing.md) | [Release](release.md), [Snapshot Release](snapshot-release.md) |

## Current Launch V1 Parameters

| Area | Current value |
| --- | --- |
| Unit precision | 8 decimals; `100,000,000` atoms per ATHO |
| Genesis reward / premine | `0` ATHO / none |
| Target block time | 35 seconds |
| Emission | Seven 1,000,000-block eras from 8 to 0.125 ATHO, then 0.0625 ATHO forever |
| Soft cap | Exactly `15,875,000 ATHO` through height `7,000,000` |
| Post-soft-cap issuance | Permanent `0.0625 ATHO` tail; `56,301.25 ATHO` per 900,820-block protocol year |
| Hard maximum supply | None; fixed tail issuance means percentage inflation declines forever |
| Block proof-of-work | SHA3-384 |
| Transaction signatures | Lattice Falcon-512 and Hash FIPS 205 SLH-DSA-SHAKE-128s |
| Transaction anti-spam | Serialized-byte fee floor, dust/shape/size and bounded mempool policy |
| Required transaction fee | `max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)` |
| Standard transaction limits | 1,024 inputs; 64 outputs; 250,000 raw bytes and vbytes |
| Coinbase maturity | 200 inclusive confirmations |
| Default wallet confirmation policy | 6 confirmations |
| P2P / storage / ruleset versions | `1` / `1` / Launch V1 (`1`) |
| Prune and maximum-reorg horizon | 500,000 blocks |
| Mainnet P2P / RPC ports | `56000` / `9010` |
| Mainnet visible address prefix | `A` |

The authoritative constants remain in source. See
`crates/atho-core/src/constants.rs`, `crates/atho-core/src/network.rs`,
`crates/atho-core/src/consensus/`, and `crates/atho-p2p/src/config.rs`.

## User and Wallet Guides

- [Signature Profiles](signature-profiles.md): equal wallet features, one-phrase
  recovery, algorithm mechanisms, costs, and security boundaries for both.
- [Wallet Operation and Coin Selection](wallet.md): automatic and manual coin
  selection, large transactions, batching, fees, and privacy boundaries.
- [Offline Transactions and PSAT](offline-transactions.md): offline and
  hardware signing, authenticated prevouts, and file transport.
- [Message Signing](message-signing.md): address-ownership proofs.
- [Troubleshooting](troubleshooting.md): common node, wallet, build, peer, API,
  and mining failures.

## Node and Operator Guides

- [Setup](setup.md): prerequisites, build, first launch, and status checks.
- [Configuration](configuration.md): configuration file, environment variables,
  paths, ports, peers, storage, API, wallet, and mining options.
- [Commands](commands.md): copyable CLI workflows.
- [Network Connectivity](network-connectivity.md): inbound reachability, port
  mapping, advertised addresses, and public-peer checks.
- [Production Deployment](production-deployment.md): controlled
  deployment, service management, monitoring, backups, and launch gates.
- [Production Sync](production-sync.md): release-build sync metrics, profiling,
  and constrained-hardware build guidance.
- [Release](release.md): release artifacts, checksums, signatures, and upgrade
  requirements.
- [Snapshot Release](snapshot-release.md): independently reproduced archive
  snapshots and fail-closed activation.
- [Testing](testing.md): local gates, adversarial tests, fuzzing, scale tests,
  and release evidence.
- [Performance Baseline](benchmarking.md): measured legacy-hardware results,
  modern-system comparison rules, and the boundary between local throughput
  and network capacity.

## Protocol and Network References

- [Consensus](consensus.md): monetary policy, proof-of-work, timestamps,
  difficulty, transaction validity, coinbase rules, limits, and versioning.
- [Architecture](architecture.md): crate boundaries, runtime flow, sync,
  storage, wallet, API, and validation responsibilities.
- [P2P Hardening](p2p-hardening.md): encrypted transport, admission budgets,
  relay, peer selection, compact blocks, and synchronization controls.
- [Reorg Safety](reorg-safety.md): rollback, confirmation policy, conflict
  outcomes, and wallet behavior.
- [Settlement Assurance](settlement-assurance.md): optional risk gates and
  independent observer evidence.
- [Monetary Supply Model](monetary-supply-150-years.md): source-
  derived issuance checkpoints and long-range supply calculations.
- [White Paper Source](whitepaper/ATHO_WHITE_PAPER.md) and
  [public PDF](../ATHO_WHITE_PAPER.pdf): concise project overview.
- [Technical Specification Source](whitepaper/ATHO_TECHNICAL_SPECIFICATION.md)
  and [public PDF](../ATHO_TECHNICAL_SPECIFICATION.pdf): complete design,
  rules, implementation references, operational boundaries, and the complete
  additive SLH-DSA-SHAKE-128s Hash profile, including exact sizing, mixed-profile
  capacity, and wallet behavior.
- [Signature Profile Evolution and Migration](signature-profile-migration.md):
  production policy for evaluating final FN-DSA, introducing a versioned
  successor, preserving V1 history, migrating wallets, and handling a material
  signature vulnerability.

## Mining and Integration

- [Mining](mining.md): CPU/GPU mining, reward addresses, and maturity.
- [Mining RPC](mining-rpc.md): templates, submissions, status, and metrics.
- [Mining Pools](mining-pools.md): pool gateway, credentials, shares, and
  failover behavior.
- [API](api.md): status, explorer, block, transaction, mempool, fee, peer, and
  metrics endpoints.
- [Mobile Light-Client API](mobile-light-client-api.md): header synchronization,
  transaction proofs, batched wallet reads, pruning behavior, and trust model.
- [Production API](production-api.md): authentication, write gating,
  CORS, response limits, and exposure policy.
- [Exchange Integration](exchange-integration.md): the exact boundary between
  Atho node/wallet primitives and exchange-owned custody, accounting, and
  withdrawal services.

## Documentation Rules

- Operational guides describe current behavior; the explicitly labeled Cloak
  papers describe a proposed future feature and must not be read as active rules.
- Source code remains authoritative when prose and implementation disagree.
- Update documentation and tests in the same change as behavior.
- Do not commit superseded proposal history, archived reports, legacy
  documentation, abandoned plans, generated audit reports, or duplicate PDFs.
  Keep any future design paper clearly labeled and separate from live rules.
- Run the documentation gate in [Testing](testing.md) before merging.
