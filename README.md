# Atho

[![Website](https://img.shields.io/badge/Website-atho.io-0065ff?style=for-the-badge)](https://atho.io)
[![Download Atho Core](https://img.shields.io/badge/Download-Atho_Core-0065ff?style=for-the-badge&logo=github)](https://github.com/Atho-Labs/Atho-Core)

## Quick Start

### 1. Clone or download the repository

Clone the official Atho-Core repository and open its folder in your terminal:

```bash
git clone https://github.com/Atho-Labs/Atho-Core.git
cd Atho-Core
```

Or [download the source ZIP](https://github.com/Atho-Labs/Atho-Core/archive/HEAD.zip),
extract it, and open the extracted folder in your terminal.

Official versioned releases will be published on
[Atho-Core Releases](https://github.com/Atho-Labs/Atho-Core/releases).
[Atho-Alpha](https://github.com/Atho-Labs/Atho-Alpha) is the development repository.

### 2. Install Rust

Follow the installer prompts, then load Cargo into your shell:

```bash
curl https://sh.rustup.rs -sSf | sh
source "$HOME/.cargo/env"
```

Already use Rust through rustup? Skip this step—the repository selects the
required compiler with `rust-toolchain.toml`.

### 3. Run mainnet

From the repository folder:

```bash
python3 run/runmainnet.py
```

The launcher builds the required client, node and miner binaries, opens the
desktop wallet, and starts your local full node. With reachable peers, it joins
the network and synchronizes automatically—no separate build or manual node
launch is needed. Leave the client open while it syncs. The first build and
initial sync take time; later launches reuse the build unless changes require
a rebuild.

Public testnet is currently offline. For a private testnet, use
`python3 run/runtestnet.py` with your own explicitly configured peers; see
[Setup](docs/setup.md). Testnet coins have no monetary value.

The examples above use a Bash shell. Python 3 and native build tools are also
required; see [OS-specific prerequisites](docs/setup.md#requirements) for Linux,
macOS and Windows.

- **Power users and node operators:** [Setup and launcher options](docs/setup.md),
  [Commands](docs/commands.md), and [Configuration](docs/configuration.md).
- **GPU miners:** [GPU mining setup](docs/mining.md#build-a-gpu-enabled-miner)
  covers the OpenCL drivers, build options and miner configuration.

## About Atho

Atho is a proof-of-work digital payment network implemented as a Rust
workspace. It uses local full-node validation, UTXO accounting, SHA3-384 block
proof-of-work, Falcon-512 Lattice and SLH-DSA-SHAKE-128s Hash transaction
authorization, typed Base56 addresses, profile-aware fee anti-spam policy,
encrypted P2P transport, local RPC, an HTTP API, a
desktop wallet, and headless operator tools.

Current software version: `v1.0.0`

Release verification: [public release keys](config/release-public-v1.json),
[source-tag public key](config/release-tag-ssh.pub), and
[verification instructions](docs/release.md). Public release-key fingerprint:

```text
f6ce65773fce2acfa02c6579e6f8600502636ed4afdfcbeae7d7e5a8c4c21e2172f7337fc89d136f8942cae5f7457394
```

These are public verification materials, not private signing keys. Compare the
fingerprint with an independently authenticated maintainer announcement before
enrolling trust; downloading a key beside a binary is not independent authentication.

**Experimental software.**

Release preparation: see the [current mainnet readiness checklist](docs/mainnet-readiness.md)
for integrated security fixes, remaining engineering work and release
checks.

Mainnet launch anchor: see the [frozen genesis identity](docs/mainnet-genesis.md)
for the complete Genull inscription, timestamp and reproducible block hash.
Mainnet operators and clients must use that same identity before activation;
testnet retains its existing genesis. Follow the [signed-release workflow](docs/release.md)
only after qualifying the exact candidate commit.

Both signature schemes have the same wallet workflows and one-mnemonic
recovery, with different size and performance costs. See
[Signature Profiles](docs/signature-profiles.md) and the current
[measured benchmark](docs/benchmarking.md) for the mechanisms and boundaries.

[ASWB-01](docs/adaptive-signature-work-budget.md) is wired into the reset
pre-mainnet network: validation, mining, mempool accounting and durable epoch
state use 31,000–93,000 work units according to the parent-derived byte limit.
New P2P magic and ASW1 storage reject the incompatible earlier namespace.
Multi-node performance qualification is tracked in the release checklist.

This repository contains the Launch V1 implementation, desktop wallet and
operator tools. See the release guide for signed artifacts and deployment checks.

## Protocol Highlights

- 8 decimal places and `100,000,000` atoms per ATHO.
- No premine and a zero-reward genesis identity block.
- `15.875 million ATHO` soft cap: seven finite `1,000,000`-block
  eras issue exactly `15,875,000 ATHO` through height `7,000,000`, then a
  permanent `0.0625 ATHO` subsidy begins at height `7,000,001`. This is a soft
  cap, not a hard maximum; the tail adds `56,301.25 ATHO` per protocol year
  while its percentage inflation declines forever as the supply base grows.
- 35-second target block time; protocol annualization uses `2,468` whole
  blocks per day and `900,820` blocks per 365-day year.
- SHA3-384 block proof-of-work with per-block difficulty retargeting over a
  bounded 24-block target window spanning 24 target intervals (14 minutes),
  with isolated outage gaps neutralized after the stalled-chain activation.
- Deterministic block timestamps greater than 11-block median time past, plus
  a 30-minute local future-time limit at live block and header ingress. The
  hardened timestamp and DAA rules apply from block `1` on every network.
- Falcon-512 Lattice and SLH-DSA-SHAKE-128s Hash signatures with grouped witnesses.
  Both locks are 33 bytes: profile ID `0x01` or `0x02`, then a SHA3-256 commitment.
- Both profiles use 53-character `A/T/R/P` addresses. A common master seed restores
  independent receiving/change branches. Normal Send can cover one reviewed
  payment from either or both profiles using separate valid transactions;
  Advanced Send and Receive retain explicit profile controls.
- Non-coinbase fee floor: `max(600 atoms, raw bytes)` for Lattice and
  `max(600 atoms, virtual bytes)` for Hash. A typical 1-in/2-out payment costs
  1,800 or 2,176 atoms respectively at the floor.
- Adaptive virtual block limit starting at `1,000,000` vbytes and bounded at
  `3,000,000` vbytes, with explicit hard checks at `12,000,000` raw bytes,
  `12,000,000` weight units, and `floor(31,000 * active_vbytes / 1,000,000)`
  verification units per block (absolute maximum 93,000). Each Falcon
  signer group costs one unit and each SLH signer group costs 64. The
  equal weight and vbyte boundaries bind before the raw-byte check under the
  current weight formula.
- P2P current/minimum protocol version `1`, storage schema `1`, and Launch V1
  consensus ruleset, block, and transaction versions (`1`). The network/genesis
  handshake and explicit storage identity separate incompatible prelaunch data;
  a format number alone is not a complete compatibility boundary.
- A frozen `500,000`-block prune and maximum-reorg horizon, with exact-boundary
  data retention and persistent pruning health exposed to operators.
- Mainnet, testnet, regnet, and prunetest have separate consensus IDs, address
  prefixes, ports, magic bytes, and genesis anchors.
- Public endpoint advertisement is private by default, with explicit static
  mode or opt-in multi-peer-observed, Falcon-signed dynamic migration.
  Auto mode does not yet independently establish endpoint reachability;
  use off or an operator-verified explicit endpoint for production preparation.

## Repository Layout

- `crates/atho-core`: consensus constants, blocks, transactions, addresses,
  network identity, proof-of-work, signatures, and policy math.
- `crates/atho-storage`: chainstate, UTXO storage, block archive, validation,
  pruning, snapshots, rollback, and reorg handling.
- `crates/atho-p2p`: wire protocol, peer management, encrypted transport,
  sync, compact blocks, relay, and peer-quality logic.
- `crates/atho-node`: node service, runtime, mining, RPC/API, CLI binaries, and
  operator tools.
- `crates/atho-wallet`: wallet model, mnemonic recovery, address derivation,
  transaction planning, PSAT, message signing, and hardware-signer artifacts.
- `crates/atho-qt`: desktop wallet and managed local-node UI.
- `crates/assets` and `crates/atho-qt/assets`: editable artwork sources and
  the desktop client's packaged assets.
- `vendor/fn-dsa/`: vendored upstream Falcon implementation; keep its license
  and [pinned provenance](vendor/fn-dsa/UPSTREAM.md) intact. It implements the
  consensus-frozen Atho Falcon V1 profile; do not replace it as a routine
  dependency update.
- `crates/atho-crypto`, `crates/atho-rpc`, `crates/atho-gpu-native`,
  `crates/atho-errors`, `crates/atho-installer`, and `crates/atho-release`:
  shared crypto, RPC, optional GPU bridge, error registry, installer support,
  and dual-profile release-manifest signing.
- `config/`: tracked machine-readable registries and consensus freeze data;
  this is not a runtime-data directory.
- `vendor/`: pinned third-party source dependencies and their licenses.
- `docs/`: current implementation and operator documentation.
- `tests/`, `fuzz/`, and `scripts/`: documentation checks, release tooling,
  fuzz targets, and reproducible local validation helpers.
- `run/` and `.github/workflows/`: local launchers and automated checks.

## Documentation

Start at the [documentation home](docs/README.md), or use the
[complete documentation index](docs/index.md) to look up a guide by task.
Contributors should start with [Contributing](CONTRIBUTING.md).

Choose the guide for your task:

- Build or run a node: [Setup](docs/setup.md), then
  [Configuration](docs/configuration.md).
- Use the wallet: [Wallet Operation](docs/wallet.md), then
  [Offline Transactions](docs/offline-transactions.md) when needed.
- Review the dual-signature design, byte sizes, address rules, migration,
  and release gates in the
  [dual-signature section of the technical specification](docs/whitepaper/ATHO_TECHNICAL_SPECIFICATION.md#29-dual-signature-launch-profiles)
  or [technical-specification PDF](ATHO_TECHNICAL_SPECIFICATION.pdf). The headless
  wallet accepts `--profile lattice|hash`. Both accept the existing 12-, 24-,
  and 48-word recovery formats. The new typed-genesis chains require fresh chain data;
  see the [current testnet reset record](docs/testnet-reset-2026-12-10.md) for
  the deployed identity, preservation checks and live verification.
- Review the [`rust-fn-dsa` v0.4 migration assessment](docs/falcon-v04-migration-assessment.md)
  before changing the frozen Falcon dependency. Version 0.4 changes keys,
  signatures, address commitments, wallet formats, and consensus behavior and
  therefore requires a named protocol upgrade rather than a direct pull.
- Use the [Signature Profile Evolution and Migration](docs/signature-profile-migration.md)
  policy when evaluating a future final FN-DSA standard, planning V1-to-successor
  wallet migration, retiring new V1 activity, or responding to a vulnerability.
- Mine: [Mining](docs/mining.md).
- Integrate software: [API](docs/api.md) and
  [Mobile Light-Client API](docs/mobile-light-client-api.md). Exchange and
  custody teams should also read
  [Exchange Integration](docs/exchange-integration.md).
- Understand protocol rules: [Consensus](docs/consensus.md) and
  [Architecture](docs/architecture.md), with the
  [150-Year Monetary Supply Model](docs/monetary-supply-150-years.md)
  as the issuance reference.
- Prepare a production candidate: [Deployment](docs/production-deployment.md),
  [Testing](docs/testing.md), [Performance Baseline](docs/benchmarking.md), and
  [Release](docs/release.md).
- Create encrypted developer release keys, dual-sign checksums, or verify a
  download with one command: [Dual-Profile Signed Releases](docs/release.md#quick-workflow).
- Read the concise [White Paper](docs/whitepaper/ATHO_WHITE_PAPER.md) or its
  [PDF](ATHO_WHITE_PAPER.pdf). Exact design and implementation details are in
  the [Technical Specification](docs/whitepaper/ATHO_TECHNICAL_SPECIFICATION.md)
  and [specification PDF](ATHO_TECHNICAL_SPECIFICATION.pdf).

## Safety

Keep RPC and HTTP write surfaces on loopback unless a separate authenticated
operator boundary protects them. Back up mnemonic recovery phrases offline,
keep encrypted wallet backups separate from wallet passwords, and never commit
private keys, wallet files, seed phrases, local databases, node identity files,
API tokens, RPC cookies, `.env` files, or generated chain data.

## License

Atho is licensed under the Apache License 2.0. See [LICENSE](LICENSE).
