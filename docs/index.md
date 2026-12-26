# Atho Documentation Index

Use this page to find the current guide for a task. Operational guides describe
the software in this repository. The Cloak papers are explicitly marked as
future design proposals, not implemented features; archived or superseded plans
are not kept in this index.

Return to the [documentation home](README.md).

## Find an Answer Quickly

| I need to... | Read this |
| --- | --- |
| Install Atho and start a node | [Setup](setup.md) |
| Find a command or command-line example | [Command Reference](commands.md) |
| Change ports, peers, storage, wallet, or API settings | [Configuration](configuration.md) |
| Fix a build, sync, wallet, peer, or mining problem | [Troubleshooting](troubleshooting.md) |
| Use the desktop or headless wallet | [Wallet](wallet.md) |
| Choose or restore either signature profile | [Signature Profiles](signature-profiles.md) |
| Verify a shared address by its short check | [Address Typo Check](address-typo-check.md) |
| Build and sign a transaction offline | [Offline Transactions](offline-transactions.md) |
| Sign or verify a message | [Message Signing](message-signing.md) |
| Understand consensus rules and chain parameters | [Consensus](consensus.md) |
| Review ASWB implementation and remaining qualification gates | [Adaptive Signature Work Budget](adaptive-signature-work-budget.md) |
| Read the pre-mainnet v1.0 handoff | [Pre-mainnet release notes](releases/v1.0.0-pre-mainnet.md) |
| Understand the code and runtime design | [Architecture](architecture.md) |
| Configure inbound peers or advertise a node | [Network Connectivity](network-connectivity.md) |
| Operate an independent endpoint crawler and DNS seed | [DNS Seeder Crawler](dns-seeder.md) |
| Review P2P limits and attack resistance | [P2P Hardening](p2p-hardening.md) |
| Understand confirmations and reorganizations | [Reorg Safety](reorg-safety.md) |
| Operate a miner | [Mining](mining.md) |
| Integrate mining software | [Mining RPC](mining-rpc.md) |
| Operate the pool gateway | [Mining Pools](mining-pools.md) |
| Integrate through RPC or HTTP | [API](api.md) |
| Integrate an exchange or custodian | [Exchange Integration](exchange-integration.md) |
| Secure a production API deployment | [Production API](production-api.md) |
| Measure and tune production synchronization | [Production Sync](production-sync.md) |
| Prepare production infrastructure | [Production Deployment](production-deployment.md) |
| Run validation and release gates | [Testing](testing.md) |
| Check current mainnet blockers and integration evidence | [Mainnet Readiness](mainnet-readiness.md) |
| Review measured performance and hardware comparisons | [Performance Baseline](benchmarking.md) |
| Package and verify a release | [Release](release.md) |
| Produce or validate a chain snapshot | [Snapshot Release](snapshot-release.md) |
| Review issuance calculations | [Monetary Supply Model](monetary-supply-150-years.md) |
| Read the project overview | [White Paper](whitepaper/ATHO_WHITE_PAPER.md) |
| Read the complete technical design | [Technical Specification](whitepaper/ATHO_TECHNICAL_SPECIFICATION.md) |
| Review the additive SLH-DSA-SHAKE-128s wallet profile | [Technical Specification: Hash Profile](whitepaper/ATHO_TECHNICAL_SPECIFICATION.md#29-dual-signature-launch-profiles) |
| Plan future FN-DSA adoption or V1 retirement | [Signature Profile Evolution and Migration](signature-profile-migration.md) |

## Browse by Area

### Install, Configure, and Diagnose

- [Setup](setup.md)
- [Command Reference](commands.md)
- [Configuration](configuration.md)
- [Troubleshooting](troubleshooting.md)
- [Earlier dual-profile testnet reset record](testnet-reset-2026-12-10.md)

### Wallet and Payments

- [Wallet Operation and Coin Selection](wallet.md)
- [Address Typo Check](address-typo-check.md)
- [Offline Transactions and PSAT](offline-transactions.md)
- [Message Signing](message-signing.md)

### Node, Consensus, and Network

- [Architecture](architecture.md)
- [Consensus](consensus.md)
- [Mainnet Genesis Inscription](mainnet-genesis.md)
- [Mainnet Readiness and Release Gates](mainnet-readiness.md)
- [P2P Hardening](p2p-hardening.md)
- [Network Connectivity](network-connectivity.md)
- [DNS Seeder Crawler](dns-seeder.md)
- [Reorg Safety](reorg-safety.md)
- [Settlement Assurance](settlement-assurance.md)
- [Snapshot Release](snapshot-release.md)

### Mining

- [Mining](mining.md)
- [Mining RPC](mining-rpc.md)
- [Mining Pools](mining-pools.md)

### APIs, Production, and Release

- [API Reference](api.md)
- [Exchange Integration](exchange-integration.md)
- [Production API Guide](production-api.md)
- [Production Deployment Guide](production-deployment.md)
- [Production Sync](production-sync.md)
- [Testing](testing.md)
- [Performance Baseline and Hardware Comparison](benchmarking.md)
- [Dual-Profile Signed Releases](release.md)
- [Version 1.0.0 Release Preparation](releases/v1.0.0-draft.md)

### Technical References

- [Monetary Supply Model](monetary-supply-150-years.md)
- [White Paper](whitepaper/ATHO_WHITE_PAPER.md)
- [Technical Specification](whitepaper/ATHO_TECHNICAL_SPECIFICATION.md)
- [Signature Profile Evolution and Migration](signature-profile-migration.md)
- [`rust-fn-dsa` v0.4 Migration Assessment](falcon-v04-migration-assessment.md)
- [SLH-DSA-SHAKE-128s Hash Profile](whitepaper/ATHO_TECHNICAL_SPECIFICATION.md#29-dual-signature-launch-profiles)
- [Mobile Light-Client API](mobile-light-client-api.md)
- [Dual-Signature Candidate Validation and Release Gates](testing.md#december-10-dual-signature-candidate)

## Documentation Scope

- [Documentation Home](README.md) states the current release identity and key
  protocol parameters.
- Source code is authoritative if a guide and implementation disagree.
- Retained audit evidence must identify its tested revision and historical
  scope. Superseded instructions are removed.
  Active future-design papers stay clearly labeled and separate from operational guides.
- Update the appropriate guide and this index whenever a public workflow or
  interface changes.
