# Mainnet genesis inscription

The full message below is stored in the **mainnet genesis block**, not merely
in a comment, RPC response or external document. Testnet, regnet and prunetest
keep their existing genesis blocks.

## Exact wording

“Intelligence without assured integrity is dangerous. Trust without centralized authority is fragile. Technology expands human power while quietly redrawing the boundaries of human freedom. The true measure of progress lies in who remains sovereign. Will humanity preserve its freedom to choose or surrender it for convenience?

Left unchecked, the ingenuity that has advanced civilization may become the instrument of its destruction.

Wisdom lies in distinguishing progress from dependence, and true power in possessing both the intelligence to create and the restraint to govern our creations.”

— Genull

## Encoding and commitment

The source constant `MAINNET_GENESIS_MESSAGE` contains the visible wording,
including the opening/closing curly quotation marks and the em dash. It is
UTF-8 without a BOM or trailing newline. Paragraphs, including the separation
before the attribution, use exactly two LF bytes (`0a0a`); there is no automatic
Unicode, whitespace or platform-newline normalization.

Mainnet's existing coinbase output at index `0` stays unchanged. Output `1`
has zero value and carries `6a4d`, a two-byte little-endian message length,
then the full message bytes. These are OP_RETURN/PUSHDATA2-style data bytes,
not a newly enabled general script interpreter or transaction data facility.
The genesis-only exception recognizes the entire fixed transaction, not just
the prefix. Normal payment and coinbase output rules remain unchanged.

The output is part of canonical transaction serialization and therefore the
coinbase txid, the Merkle root, the witness root and the header's SHA3-384
proof-of-work hash. Mainnet height zero is pinned to the complete frozen block,
so recomputing roots or finding different PoW does not authorize edited text.
The data output never enters the UTXO set and creates no spendable funds.
Genesis remains a zero-emission anchor; subsidy starts at height `1`.

## Frozen mainnet identity

- Block hash: `000049dbe2985cfffd77f44f96633536f97b2c7a8b125664dd2be4a9e96dfe21651222880fe5d5c45402084c066072a7`
- Coinbase txid, Merkle root and witness root: `92ed27be9c4c28c99aff9ba520cee93ca2cbb54c8596785cc42de8309fbdad6c0dddaafd60267fa05525ab2126f13a91`
- Nonce: `208198`
- Timestamp: `2026-12-26T03:41:44Z` (`1798256504`).
- Local time at selection: 26 December 2026, 9:06:49 AM Pacific (PST).
- Initial target, header layout, founder hashes, reward script and monetary
  policy are unchanged.

This is a new mainnet chain identity. Old mainnet data and binaries are not
compatible; mainnet nodes, explorers, wallets and any genesis-bound client
checks must use the same updated release. Mainnet display-only address typo
checks change with the anchor; the native address strings do not change.
No local or remote chain data is erased by the source update.

This replacement retains the December 25 Pacific timestamp and changes the
mainnet nonce and block hash. Reproduction starts at nonce 39,705, deliberately
skipping the retired prelaunch nonce 39,704. The complete inscription and
coinbase roots are unchanged.
The earlier prelaunch chain is retired and must not be resumed. The bootstrap
VPSs remain behind a temporary peer-IP allowlist with miners disabled until the
operator explicitly starts the network. This is a deployment hold, not a consensus permission
system. A public proof-of-work network cannot prevent others from mining once
its nodes and release are made publicly reachable.
The genesis timestamp is an identity anchor, not a scheduled activation command;
it does not launch servers or begin mining automatically.

## Reproduction and inspection

`cargo run -j 1 -p atho-core --example regenerate_genesis` independently
re-mines the static profiles and prints their roots, first valid nonce in the configured search range and
hash. The other three network profiles must reproduce their old identities.
Production startup does not mine genesis: it constructs the fixed block and
asserts its txid, roots, hash and PoW against the compiled constants.

`getgenesisinfo` exposes `message` and `message_output_index` for mainnet, and
null for the other networks. The raw genesis coinbase still contains the full
UTF-8 text even without this convenience RPC. Tests check canonical byte
round trips, text-byte mutations, height/network scoping, zero issuance,
UTXO exclusion/undo and snapshot/replacement rejection of altered genesis.

## Regression coverage

The inscription-specific integration matrix is in
`crates/atho-storage/tests/mainnet_genesis_contract.rs`. It exercises six
block-validation entrypoints, 32 mutations with recomputed transaction roots,
cross-network and nonzero-height rejection, every canonical-block truncation,
trailing bytes, the retired valid-PoW anchor, and snapshot attempts to insert
the data output as a UTXO. Database tests check exact archive/reopen round trips
and rejection of retired chain metadata without deleting or rewriting it.
Node API tests check the raw block, full message, transaction proof and absent
data UTXO. Independent Python serialization checks cover all four anchors.

The kernel host-vector test uses the full 323-byte header prefix and the
frozen mainnet nonce, comparing the actual OpenCL kernel source against
Python SHA3-384 at two compiler optimization levels. This is CPU-host
functional coverage, not validation of GPU vendor drivers or devices.

Broader regression runs cover core, node, storage, P2P, network I/O, RPC and
wallet suites, plus protocol fixtures, the consensus fingerprint, documentation,
launchers and monetary checks. The fingerprint's legacy-anchor substitution
protects its frozen non-anchor vectors; it is not proof that every possible
consensus behaviour has been tested. Existing ignored performance/recovery
campaigns and cross-platform/device/deployment qualification remain separate
from these Linux default-feature test runs.

### Historical candidate checks — 25 December 2026 (Pacific)

The following checks describe the earlier, now-retired anchor, not qualification
of the replacement prelaunch release:

- Core: 122 unit tests and 13 integration tests passed. The three inline
  mainnet address-check examples were refreshed to match the independently
  calculated fixtures; non-mainnet examples are unchanged.
- Node: 540 unit, CLI and integration tests passed after updating the pinned
  fingerprint. The updated fingerprint assertion was rebuilt against the
  candidate libraries and passed, including its unchanged non-anchor guard.
- Network I/O: eight tests; P2P: 151; RPC: 22; release signer: five passed.
- All seven focused mainnet inscription contract tests passed, including valid
  PoW rejection for both retired mainnet anchors.
- The focused wallet transport-cap regression passed, preserving native defaults
  while permitting smaller transport limits. The browser library and minimal
  native library both build without native services enabled.
- A 123-test Python run passed with real temporary-key dual-release integration
  enabled. Subsequent focused documentation, vector and hygiene checks passed.
- Workspace all-target Clippy, formatting, Git whitespace, the two-file
  monetary/cadence freeze and all 39 vendor-integrity pins passed.

The broad storage/wallet campaign was stopped at the maintainer's request to
keep further testing light, while the isolated 864-block storage epoch test was
still running. That epoch test, the remaining full storage/wallet suites and
ignored campaigns are **not** recorded as completed for this candidate. The
initial broad run exposed stale address/fingerprint expectations; their fixed
checks passed on focused reruns. No validation rule was weakened to pass them.

Native features remain enabled by default. The reviewed browser feature gates,
sequential worker path and lower-only transport cap do not change network
consensus or wallet derivation. CI now also checks the browser library build.
Exported `.datafile` backups are ignored by Git, with regression coverage.
No production release keys, signed tags or binary releases were created, and
no server or existing chain database was migrated or deleted. Remaining launch
qualification stays in [Mainnet readiness](mainnet-readiness.md).

### Historical inscription verification (before the launch-candidate re-mine)

The earlier expanded inscription verification completed on Linux with one build job
and one test thread. Counts below exclude repeated focused reruns and count
each test function once per target, not each mutation inside a test.

| Area | Passed |
| --- | ---: |
| Core unit and integration tests | 135 |
| Node unit, CLI and integration tests | 540 |
| Network I/O | 8 |
| P2P | 151 |
| RPC | 22 |
| Storage unit and inscription integration tests | 202 |
| Wallet unit, CLI and integration tests | 135 |
| Selected Python regression tests | 80 |
| Total | 1,273 |

Four existing manual tests were ignored: node mempool performance, storage
disconnect performance, wallet signing/planning performance, and the
1,200-wallet recovery campaign. The normal 864-block epoch restart/replay test
and normal four-network/two-profile recovery matrix both completed.

Testing caught and corrected a retired consensus-fingerprint expectation,
the missing documentation-index link, and a kernel-vector harness that read
only the first number of the header-size expression. The corrected harness
checks all 323 prefix bytes, including the actual frozen genesis vector.
No additional runtime patch was required during this expanded pass.

The complete selected Rust targets can be rerun with:

```sh
cargo test --locked --no-fail-fast -j 1 \
  -p atho-core -p atho-node -p atho-net-io -p atho-p2p \
  -p atho-rpc -p atho-storage -p atho-wallet \
  --lib --tests -- --test-threads=1
```

The Python selection was `test_mainnet_genesis`, `test_documentation_consensus`,
`test_address_typo_check_vectors`, `test_consensus_freeze`,
`test_documentation_block_capacity`, `test_documentation_usability`,
`test_monetary_supply_model`, `test_runtime_launcher`, `test_versioning`,
`test_regnet_stress_harness`, and `test_gpu_kernel_vectors`, under `tests`.
The separate `scripts/verify_consensus_freeze.py` check, Rust formatting check
and Git whitespace check also passed. This record does not claim exhaustive
testing of every possible input, an entire-repository security audit, actual
GPU hardware qualification, or Windows/macOS/mobile/release deployment tests.
