# Testing

This guide is the current Launch V1 validation checklist for an Atho checkout.
It separates local developer checks from release evidence.

Run commands from the repository root unless a command says otherwise.

Current candidate checks and their limitations are recorded in
[Mainnet Readiness](mainnet-readiness.md) and [Mainnet Genesis](mainnet-genesis.md).
Those results apply to the recorded candidate, not every later checkout.
Retain isolated test roots: storage fixtures that select their own directory
must not inherit an operator's `ATHO_DATA_DIR` override. Use isolated per-suite
setup; never run reset fixtures against live data.
The reproducible build and CI toolchain is Rust 1.95.0, pinned in
`rust-toolchain.toml`. Review compiler upgrades explicitly, including warnings
emitted inside the frozen vendor's dependency macros; a moving `stable`
toolchain must not silently redefine the strict lint gate.

Desktop integration tests can start a managed node and background miner. Build
those executables from the same checkout first, then set `ATHO_NODE_BIN` and
`ATHO_MINER_BIN` to their absolute paths when running the Qt tests. Otherwise
the intentional test Cargo fallback can spend the startup timeout compiling or
waiting for another Cargo process; that is not a measured mining failure.
Never point these overrides at an unreviewed or older release.
When invoking a compiled test executable directly rather than through Cargo,
also export `CARGO` as the absolute path to the actual Cargo executable. One
managed-restart fixture deliberately launches that harmless executable instead
of a real daemon; a missing/relative fallback is not a valid fixture setup.
Always give desktop tests an outer temporary `ATHO_DATA_DIR` as well: some
startup fixtures intentionally exercise default-path handling and must never
inherit the operator's real data root. Do not set `ATHO_CONF_FILE` to a live
configuration while running tests. Preserve the temporary directory when
investigating a failure. Example, after building the same-checkout binaries:

```bash
atho_test_root=$(mktemp -d /tmp/atho-desktop-tests.XXXXXX)
ATHO_DATA_DIR="$atho_test_root" \
ATHO_NODE_BIN="$PWD/target/release/athod" \
ATHO_MINER_BIN="$PWD/target/release/atho-mine" \
cargo test --release -p atho-qt --lib -- --test-threads=1
```

## Local Gate

Use this gate before publishing release artifacts, opening a release tag, or
handing binaries to operators:

```bash
python3 -m unittest discover -s tests -v
python3 scripts/verify_consensus_freeze.py
cargo fmt --all --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings -A clippy::manual_is_multiple_of -A clippy::assertions_on_constants
cargo test --workspace --all-targets --no-fail-fast
cargo audit
```

If `cargo audit` reports an allowed advisory for an indirect dependency, record
the advisory ID, affected package, available mitigation, and maintainer decision
in release notes. Do not silently ignore new advisories.

## Consensus Freeze

The freeze script hashes the two pinned monetary/cadence source files. The
documentation and versioning tests and independent consensus models separately
exercise documented constants, limits and network identities; the hash check
alone does not cover every consensus source file.

```bash
python3 scripts/verify_consensus_freeze.py
python3 -m unittest tests.test_documentation_consensus -v
python3 -m unittest tests.test_versioning -v
python3 -m unittest tests.test_monetary_supply_model -v
cargo test -p atho-node --test consensus_compatibility -- --nocapture
```

The consensus compatibility test pins a SHA3-384 fingerprint over network and
genesis identities, protocol, storage-schema, and ruleset versions, subsidy
boundaries, canonical block serialization, difficulty transitions,
deterministic chainstate, and the expected rejection of an invalid timestamp,
duplicate transaction IDs, and coinbase inflation. It also connects an exact
1,024-input transaction,
checks the resulting UTXO value, and rejects 1,025 inputs under standard relay
policy.

Before publishing a release candidate, compare it with the previous compatible
release using the identical probe source:

```bash
scripts/compare_consensus_versions.sh HEAD
```

The command builds the reference revision in a temporary Git worktree and
fails if its fingerprint differs from the current worktree. The shown command
is a local self-check; replace `HEAD` with the previous published Launch V1
compatible release tag when preparing a release. During a deliberate pre-launch
consensus change, `--expect-incompatible` can prove that the probe detects the
change; it must not be used to approve a supposedly compatible release.

The combined hash, documentation, version and compatibility checks cover these source anchors:

- `crates/atho-core/src/constants.rs`
- `crates/atho-core/src/network.rs`
- `crates/atho-core/src/genesis.rs`
- `crates/atho-core/src/consensus/rules.rs`
- `crates/atho-core/src/consensus/subsidy.rs`

Expected Launch V1 values include 8 decimals, a 35-second target block time,
8-to-0.0625 permanent-tail issuance, SHA3-384 block PoW, Lattice and Hash transaction signatures,
profile-specific raw/virtual-byte fee validation, current/minimum peer protocol version `1`,
storage schema version `1`, ruleset, block, and transaction version `1` from
height `0`, a 500,000-block prune/reorg/finalization boundary, a 24-interval
difficulty window, and the activated stalled-chain timestamp and DAA vectors.
No future ruleset version is declared.

## Documentation Gate

Documentation is part of the release surface. It must remain copyable, current,
and free of broken local links.

```bash
python3 -m unittest tests.test_documentation_usability -v
python3 -m unittest tests.test_documentation_consensus -v
```

Before release review, also inspect:

- [Documentation Index](README.md)
- [Consensus](consensus.md)
- [Configuration](configuration.md)
- [Production Deployment Guide](production-deployment.md)
- [Release Checksums](release.md)
- [Validated Snapshot Release Process](snapshot-release.md)

Current implementation and operator docs belong in `docs/`. Do not commit
historical audits, speculative research, old planning documents, generated
reports, or superseded instructions to the current repository.

## Wallet And Transaction Tests

### Dual-signature launch checks

The genesis-native change uses typed 33-byte locks and new genesis identities;
it is intentionally incompatible with the pre-launch chain. Use fresh test
directories, not a mainnet or operator wallet directory. The 35-second cadence
and 15.875-million soft-cap/tail schedule are unchanged.

```bash
cargo test -p atho-core --test dual_signature_policy
cargo test -p atho-crypto --lib --tests
cargo test -p atho-wallet --test dual_signature_payments
cargo test -p atho-wallet --lib prelaunch_v2
cargo test -p atho-wallet --lib launch_v1_branches
cargo test -p atho-node --test consensus_compatibility
```

The size test covers every one of the specification's 22 profile/shape fee
vectors. Payment tests cover Lattice-to-Hash and Hash-to-Lattice, authenticated
offline prevouts, final contextual validation, tampering and encrypted recovery
with independent counters. V2 retired-profile records cannot be reinterpreted as
Hash, and nested Launch V1 branch records fail closed. Legacy dual-profile
wallets migrate both branches, while relabelling their header as the new
namespace fails authentication. The enabled FIPS 205 parameter
set's complete ACVP campaign and provenance are documented in
[`vendor/fips205/ATHO_PROVENANCE.md`](../vendor/fips205/ATHO_PROVENANCE.md).

For local-node desktop lifecycle tests, build matching `athod` and `atho-mine`
binaries first, and set `ATHO_NODE_BIN` and `ATHO_MINER_BIN` to their absolute
paths. This avoids nesting a workspace
`cargo run` under a running Cargo test and prevents accidental use of an older
daemon after a genesis change. Run the desktop campaign serially on the
low-memory reference host; native lifecycle crashes must be investigated and
must not be counted as successful tests. Architecture, fuzz, side-channel and
minimum-hardware qualification remain release gates, not consequences of KAT
success.

Run the wallet, PSAT, recovery, message-signing, and transaction admission tests
before release review:

```bash
cargo test -p atho-wallet --all-targets --no-fail-fast
cargo test -p atho-qt select_wallet_utxos -- --nocapture
cargo test -p atho-qt direct_transaction_shape_estimator_matches_canonical_objects
cargo test -p atho-wallet wallet_file_lock_rejects_a_second_writer_and_releases_on_drop
cargo test -p atho-qt open_wallet_preparation_rejects_a_second_writer -- --test-threads=1
cargo test -p atho-qt unlocking_active_wallet_reuses_the_clients_existing_file_lock -- --test-threads=1
cargo test -p atho-qt locking_wallet_preserves_node_shell_state_and_prompts_before_send
cargo test -p atho-qt locked_wallet_accepts_public_scan_updates_without_private_material
cargo test -p atho-qt transaction_submission_consensus_identity_requires_the_expected_genesis
cargo test -p atho-qt psat -- --test-threads=1
cargo test -p atho-wallet --lib hardware_signer -- --test-threads=1
cargo test -p atho-qt encrypted_backup -- --test-threads=1
cargo test -p atho-wallet --bin atho-wallet headless_backup_authenticates_and_writes_exact_encrypted_copy
cargo test -p atho-core transaction --lib
cargo test -p atho-core address --lib
cargo test -p atho-node wallet --lib
cargo test -p atho-node pending_peer_announcements_flush_without_an_idle_socket_timeout
cargo test -p atho-node tcp_runtime_relays_transactions_over_real_sockets -- --nocapture
python3 -m unittest tests.test_documentation_usability -v
```

Manual wallet checks should cover:

- Creating a wallet from fresh entropy.
- Restoring from mnemonic words and passphrase policy.
- Exporting receive addresses before the node is fully synced.
- Locking while mining and confirming that mining, public balance scans, and
  incoming transaction history continue while private operations stay blocked.
- Rejecting an external mining payout while locked and rotating only cached
  wallet-owned receive addresses.
- Building, signing, finalizing, and submitting PSAT V1 transactions.
- Reviewing automatic single-coin, same-address, no-change, mining-separated,
  and large-wallet fallback selections against manual coin control.
- Confirming online PSAT signing warns first, offline signing stays direct, and
  the signed file can be reopened as complete at the displayed path.
- Creating and reopening encrypted desktop/headless backups, including wrong
  passwords, plaintext sources, existing destinations, and extensionless names.
- Rejecting tampered authenticated prevouts, stale checksums, and incomplete
  witness data.
- Reordering valid QR frames while rejecting duplicate, missing, or altered
  frames; rejecting the wrong approved transaction ID, altered hardware
  signatures, and request/response mismatches; and checking owner-only artifact
  permissions on Unix.
- Verifying `signmessage` and `verifymessage` for the same address and message.

### Manual Release Campaigns

Two deliberately expensive tests are excluded from ordinary workspace runs.
Run both for a release candidate, or dispatch the `Atho Production Readiness`
workflow manually to run them in the `Manual Release Campaigns` job:

```bash
cargo test -p atho-qt --lib app::tests::full_local_wallet_lifecycle_mines_sends_restarts_and_keeps_tip_synced -- --ignored --exact --test-threads=1
RAYON_NUM_THREADS=2 cargo test -p atho-wallet --lib wallet::tests::wallet_recovery_campaign_100_of_100_per_word_count_and_network -- --ignored --exact --test-threads=1
```

The first campaign creates a desktop wallet, starts a local node, mines real-PoW
blocks, restarts persisted state, receives and spends funds, and verifies final
wallet/tip convergence. The second validates 100 recovery phrases for every
supported word count on each of four networks: 300 phrases and 1,200 recoveries
in total. On the project's low-power reference machine these took about one
minute and three and a half hours respectively; the long runtime is expected.

## Block Weight Accounting Tests

Run these focused gates after changing transaction/block serialization, witness
layout, mining selection, resource constants, or adaptive block-limit logic:

```bash
cargo test -p atho-core --lib
cargo test -p atho-core representative_payments_fill_vbytes_before_raw_bytes --lib
cargo test -p atho-storage block_ --lib
cargo test -p atho-storage finalizing_block_witness_refs_preserves_all_size_metrics --lib
cargo test -p atho-node entry_size_cache_matches_canonical_transaction_accounting --lib
cargo test -p atho-node candidate_block_selection_cache_refreshes_on_mempool_fingerprint_change --lib
```

The automated accounting tests compare every reported base, raw, compact,
weight, and vsize value with the bytes emitted by the canonical serializers.
They cover zero/one/many inputs and outputs, compact-size boundaries, empty and
large witnesses, fixed fee and size policy bytes, block transaction wrappers, one-time block
rounding, exact active/hard limits, one-over-limit rejection, witness-heavy and
base-heavy blocks, cached mempool sizes, miner witness-reference finalization,
and overflow-safe integer ceiling division.

The representative-payment vector includes the exact 331-byte header,
four-byte transaction count, 33-byte typed-lock coinbase, four-byte wrapper around
every transaction, and one final block-level ceiling division. It pins these
accepted boundaries:

| Mix | Active limit | Payment-with-change count | Block vsize | Raw block bytes | TPS at 35 seconds |
| --- | ---: | ---: | ---: | ---: | ---: |
| Lattice | 1,000,000 | 1,669 | 999,714 | 3,011,280 | 47.69 |
| Lattice | 3,000,000 | 5,009 | 2,999,539 | 9,036,640 | 143.11 |
| Hash | 1,000,000 vbytes | 458 | 998,840 | 3,723,486 | 13.09 |
| Hash | 3,000,000 vbytes | 1,375 | 2,997,900 | 11,177,779 | 39.29 |
| Equal-count Lattice/Hash | 1,000,000 vbytes | 718 | 997,971 | 3,566,351 | 20.51 |
| Equal-count Lattice/Hash | 3,000,000 vbytes | 2,158 | 2,998,671 | 10,718,111 | 61.66 |

ASWB serializer tests add one more transaction or balanced pair at each limit.
Current canonical shapes reach weight/vbytes before the dynamic work ceiling.
Every Hash signer group costs 64 units; cache hits still count. Raw
serialization remains below 12,000,000 bytes in every case. The mixed rows use
equal transaction counts of both profiles; averaging the homogeneous TPS
figures is not a valid mixed-block capacity calculation.

### Real-Transaction Full-Block Check

The deterministic size vectors are fast, but they do not replace exercising
real signatures, fee validation, mempool admission, template
selection, block commitment finalization, contextual validation, and UTXO
connection together. Run the repository benchmark harness for that gate:

```bash
cargo run -p atho-node --features devtools --bin atho-benchmark -- \
  --network regnet \
  --tx-count 1812 \
  --inputs-per-tx 1 \
  --samples 1 \
  --output /tmp/atho-full-block-proof.md
```

Current typed-lock one-output Lattice packing fits 1,805 payments (999,919
vbytes); the 1,806th reaches 1,000,472. The one-input/two-output case fits
1,669 at 1M vbytes and 5,009 at 3M. Hash permits 458 / 1,375 payments;
an equal-count mix allows 359 / 1,079 pairs. These are accounting vectors,
not a claim that this candidate passed a new boundary-sized release benchmark.

Run the long real-transaction campaign before release, for both families and
mixed traffic. The short primitive benchmark is
`cargo run -p atho-crypto --example signature_profiles_benchmark --offline -j 2`;
hardware, build, measurements and limitations are in [Benchmarking](benchmarking.md).

`dual_signature_policy` pins all 22 shape/fee vectors plus independent address
vectors. `dual_signature_payments` covers cross-profile payments, genuine
two-input/one-signature payments for each family, offline signing, contextual
validation, tampering and encrypted backup recovery. `profile_parity` tests
one-mnemonic restoration with either initial profile and address-control
proofs from either branch while the other is selected. A single counterexample
is a failure; shorter campaigns do not waive consensus or entropy checks.

Wallet scope and recovery regressions are covered by:

```bash
cargo test --release -p atho-wallet --lib wallet::datafile::tests -- --test-threads=1
cargo test -p atho-qt --lib create_wallet_profile_tests -- --test-threads=1
cargo test -p atho-wallet --bin atho-wallet single_profile_create_and_restore_flags
```

The wallet-file suite includes real receive/change address recovery for both
profiles across all four networks and all three supported phrase lengths,
dual-profile fallback, encrypted scope/counter persistence, wrong passwords,
tampering, malformed scope envelopes, legacy migration, and no-overwrite
creation/recovery (including orphaned recovery files). These are regression
checks, not a claim that a wrong seed passphrase can be automatically detected
or that a mnemonic intrinsically forbids derivation of the other algorithm.

## Timestamp And Difficulty Tests

Run these focused gates after changing block time, timestamp admission,
difficulty, retained history, mining templates, header sync, or snapshot replay:

```bash
cargo test -p atho-core consensus::pow --lib
cargo test -p atho-core --test independent_consensus_model
cargo test -p atho-crypto --test independent_falcon_vector
cargo test -p atho-crypto --test falcon_c_reference_vectors
cargo test -p atho-crypto --test falcon_backend_path
python3 scripts/verify_fn_dsa_vendor.py
scripts/verify_falcon_c_reference.sh
cargo test --manifest-path 'vendor/fn-dsa/fn-dsa-vrfy/Cargo.toml' verify_kat_512
cargo test -p atho-storage timestamp --lib
cargo test -p atho-storage reload_preserves_next_difficulty_target_from_recent_history --lib
cargo test -p atho-node timestamp --lib
cargo test -p atho-node headers_validate_retarget_with_full_mtp_edge_history --lib
cargo test -p atho-node restarted_node_locator --lib
cargo test -p atho-node sandbox_longer_branch_reorgs_to_the_preferred_tip --lib
```

Boundary coverage accepts timestamps above `MTP` from block `1` on every
network, proves that one of 11 extreme entries does not move the median while
six do, and checks the 68/148-percent damped-timespan limits and the final
68/148-percent consecutive-target envelope. It also proves that a 1,518-second
pause cannot escape that final envelope, that one complete-window outage gap
is neutralized while sustained slow intervals still lower difficulty, and that
a four-times hashrate step hardens within 60 blocks. The independent model uses separately written integer
math for one-second, 35-second, and 300-second schedules. Restart and header
tests prove that all paths retain the same 35-block DAA/MTP context. Mining
tests cover mainnet and reset-testnet stalled chains, the exact local-clock
boundary, a clock more than 30 minutes behind, and integer exhaustion.

The independent model also checks reward/supply boundaries, exact transaction
fee/size calculations, exact block weight and adaptive-limit arithmetic, and
chainwork ordering. The legacy `independent_falcon_vector` test signs through
the same vendored Rust backend as Atho and is retained as a wrapper regression,
not as an independent oracle. The actual independent gate builds Thomas
Pornin's separately implemented C code at the commit pinned in
`vendor/fn-dsa/UPSTREAM.md`. It performs bidirectional C/Rust verification for
the retained Falcon-512 profile across mainnet/testnet and its eight active Atho
signature domains, then compares the result with the frozen public corpus in
`tests/vectors/atho_falcon_reference_v1.tsv`. The vendor-integrity command also
detects any unreviewed change to the frozen Rust cryptographic dependency.
Archived Falcon-1024 rows remain provenance data, not an active authorization
path. The C Falcon oracle does not verify SLH. SLH's complete enabled NIST ACVP
campaign and Atho wrapper tests are separate; independent cross-implementation
review of the exact Atho SLH domain/KDF envelope remains a release gate.

## P2P And Sync Tests

Run focused P2P gates after any networking, peer discovery, sync, mempool, or
relay change:

```bash
cargo test -p atho-p2p --lib
cargo test -p atho-storage peer_health
cargo test -p atho-rpc peer_diagnostics_decode_responses_from_before_quality_metrics
cargo test -p atho-node --lib validation_dispatcher_
cargo test -p atho-node --lib bootstrap_
cargo test -p atho-node --lib tcp_p2p::tests
cargo test -p atho-p2p version_message_validation_rejects_prelaunch_higher_protocol
cargo test -p atho-p2p response_budget_charges_actual_bytes_and_payload_work
cargo test -p atho-p2p relay_selection_enforces_fanout_and_remote_transaction_preference
cargo test -p atho-node getdata_block_responses_are_bounded_by_count_and_actual_bytes
cargo test -p atho-node block_request_batches_fit_the_peer_response_count_and_byte_ceilings
cargo test -p atho-node sandbox_headers_first_sync_drains_multiple_bounded_getdata_batches
cargo test -p atho-node empty_headers_during_body_sync_do_not_quarantine_a_serving_peer
cargo test -p atho-node local_body_progress_preserves_a_completed_header_sync
cargo test -p atho-node malformed_blocktxn_fallback_rejects_replays_and_accepts_honest_full_block
cargo test -p atho-node --lib sync::tests -- --test-threads=1
```

Operator-facing P2P behavior to verify:

- DNS seed discovery loads without requiring centralized infrastructure.
- `ATHO_P2P_PEERS` accepts explicit `host:port` bootstrap peers.
- Public nodes can set `ATHO_P2P_ADVERTISE_ADDR` to publish their reachable
  address in `explicit` advertisement mode.
- Auto-advertisement requires independent authenticated observations and
  reachability confirmations, rejects one-network manufactured consensus,
  retires superseded endpoints, and periodically re-verifies the selected
  endpoint without passive TTL extension.
- Loopback-only nodes can stay local and avoid advertising public endpoints.
- Banned, stale, low-quality, duplicate, and self peers are rejected.
- Sticky outbound targets keep one authentication attempt in flight, retry
  peers that start later, and do not let a failed duplicate attempt disconnect
  the registered session.
- DNS, route, timeout, reset, idle, and handshake-I/O failures preserve peer
  quality while applying bounded availability backoff; authenticated recovery
  clears that backoff, while malformed authenticated protocol behavior remains
  penalized.
- Real-socket coverage includes hostname and IP targets plus a 25-node
  encrypted convergence, restart, and recovery cluster.
- Compact block, inventory, mempool reconciliation, ping/pong, and headers-first
  sync paths stay bounded under invalid or noisy peers.
- Block-body requests fit both peer response ceilings, refill through multiple
  batches without timer-driven bridge repair, and preserve completed header
  sync while the connected chain catches up.
- A compact-block body with mismatched Merkle/witness commitments clears partial
  reconstruction state, requests one full-block fallback, rejects same-peer and
  cross-peer late `blocktxn` replays, and still accepts the honest full block.

## Storage, Reorg, And Snapshot Tests

Run storage and snapshot gates when chainstate, pruning, validation, UTXO
layout, or snapshot release code changes:

```bash
cargo test -p atho-storage --all-targets --no-fail-fast
cargo test -p atho-node snapshot --lib
cargo test -p atho-node reorg --lib
cargo test -p atho-node pruning --lib
cargo test -p atho-node --lib mempool::tests
cargo test -p atho-node --lib wallet_history::tests
cargo test -p atho-core equal_work_branch_never_replaces --lib
cargo test -p atho-storage settlement_evidence --lib
cargo test -p atho-node validated_conflict --lib
cargo test -p atho-node settlement_assurance --lib
cargo test -p atho-node observer_submission --lib
cargo test -p atho-node partial_work_receipt --lib
cargo test -p atho-node convergence_window --lib
cargo test -p atho-storage live_adaptive_accounting_uses_discounted_consensus_vbytes --lib
cargo test -p atho-storage interrupted_prune_file_deletion_is_persisted_and_retried_on_restart --lib
cargo test -p atho-storage zero_depth_prune_request_fails_closed_without_mutating_archive --lib
cargo test -p atho-storage prune_waits_until_every_block_in_a_flat_file_crosses_the_cutoff --lib
cargo test -p atho-storage prunetest_pruning_threshold_is_exactly_inclusive --lib
cargo test -p atho-storage prunetest_prunes_bodies_but_keeps_headers_and_restart_state --lib
cargo test -p atho-storage max_reorg_depth_ --lib
cargo test --release -p atho-storage \
  forced_reorgs_converge_at_depths_one_two_six_and_twenty -- --test-threads=1
```

Manual review should cover:

- Cold startup from an empty data directory.
- Restart after unclean shutdown.
- Restart after the fail-closed reorg intent is durable but before completion.
- Rolling back a disconnected tip.
- Rejecting invalid snapshot reports and unsigned snapshot release tuples.
- Refusing startup when a configured snapshot tuple is missing or mismatched.
- Preserving wallet safety when a node is still syncing or rewinding.
- Forced reorgs at depths 1, 2, 6, and 20 with exact UTXO comparison.
- Winning-branch double-spends and restored, inactive, and conflicted wallet
  states across restart.
- Network partitions followed by archive/pruned-node convergence.
- Exact-boundary pruning and reorg acceptance, one-over-boundary rejection, and
  restart recovery with the low-depth `prunetest` override.
- Flat-file deletion failure after the LMDB prune commit, persistent degraded
  health, idempotent retry on restart, and no deletion inside the rollback
  window even when the byte target is below retained usage.
- Live adaptive-limit accounting matching canonical vbytes rather than raw
  witness-bearing bytes across restart, snapshot, and reorg derivation.
- Parent/child/grandchild restoration and recursive conflict propagation when
  the winning branch spends an ancestor input.
- Coinbase-maturity reversal during branch switching.
- Monotonic change-feed cursors, bounded-history gaps, known-tip mismatch, and
  atomic reorg event/feed/marker completion.
- Settlement guard activation at depth 2, persisted operator acknowledgement,
  and release only after 20 clean blocks and review both complete.
- Equal-work forks remaining first-seen until one branch gains strictly more
  chainwork, including restart and opposite-arrival-order peers.
- Bounded fork/conflict evidence persistence, expiry, malformed-conflict
  filtering, observer replay/tamper rejection, and assurance failure for every
  missing health gate.
- Propagation-p99 convergence windows and advisory work receipts that leave
  canonical chainwork unchanged.

## RPC And API Tests

Run RPC and HTTP API gates before exposing any operator endpoint:

```bash
cargo test -p atho-rpc --all-targets --no-fail-fast
cargo test -p atho-node api --lib
cargo test -p atho-node rpc --lib
cargo test -p atho-node real_socket_ -- --test-threads=1
cargo test -p atho-node rate_limit_identity_maps_prune_stale_entries_and_stay_bounded
cargo test -p atho-rpc socket_read_deadline_stops_byte_drip
cargo test -p atho-node http_server_stops_when_runtime_shutdown_is_requested
python3 -m unittest tests.test_documentation_consensus -v
python3 -m unittest tests.test_documentation_usability -v
```

Review the endpoint classifications in [API](api.md) and
[Production API Guide](production-api.md). Mainnet-facing services
must keep write endpoints on loopback or behind a separate authenticated
operator boundary.

## Exchange Integration Rehearsal

Before an exchange or custodian approves Atho, run the public-testnet workflow
in [Exchange Integration](exchange-integration.md). The acceptance record must
cover outpoint-idempotent deposit credit, atomic chain cursor/ledger commits,
expired-cursor rescan, process restart and `mempool_reset`, depth-1/2/6/20
reorganizations, settlement pause and recovery, duplicate withdrawal requests,
input reservation, offline/HSM signing, partial batch failure, multi-node tip
comparison, and node-disagreement failover.

This is an integration and operational gate, not a new consensus suite. The
exchange implementation owns its customer ledger and approval policy; Atho's
tests must prove that the node signals it consumes are deterministic,
bounded, persistent where documented, and fail closed on gaps or incomplete
reorganization state.

## Mining And Pool Tests

Run mining and pool gates after any block-template, submitblock, share
accounting, reward-address, or GPU bridge change:

```bash
cargo test -p atho-core pow --lib
cargo test -p atho-node mining --lib
cargo test -p atho-node pool::tests --lib
cargo test -p atho-node --bin atho-mine
cargo test -p atho-qt locked_wallet_mining_uses_only_cached_wallet_addresses_and_rotates_in_order
cargo test -p atho-node --bin atho-pool
cargo test -p atho-node --bin atho-observer
```

Manual mining review should verify:

- `getblocktemplate` includes the current target, vbyte limit, coinbase value,
  witness commitment, and previous block hash.
- `submitblock` rejects stale, duplicate, malformed, overweight, and
  invalid-PoW blocks.
- Pool shares do not bypass full block validation.
- Partial-work receipts are recomputed, bounded, expire, and cannot change
  canonical work, height, or confirmation count.
- Coinbase outputs remain immature until they have `200` inclusive confirmations.
- Optional GPU mining can fall back cleanly when OpenCL is unavailable.
- Headless reward lists reject blank, duplicate, malformed, and wrong-network
  entries and advance only after accepted blocks.

## Fuzz And Adversarial Checks

Run targeted fuzzing when parser, codec, signature, PoW, P2P, block, snapshot,
or transaction validation code changes:

```bash
cargo +nightly fuzz list
for target in \
  p2p_frame_decode p2p_message_roundtrip tx_witness_parse tx_decode \
  tx_roundtrip sighash block_decode block_template_decode block_validate \
  mempool_admission compact_block_reconstruct network_message_decode \
  rpc_request_decode address_decode wallet_spend_fee_modes \
  spend_validation_mutations falcon_profile_mutations; do
  cargo +nightly fuzz run "$target" -- -max_total_time=30
done
```

Record the target name, commit, duration, corpus path, and crash artifact status
in release evidence. Any new crash, panic, unbounded allocation, timeout, or
non-deterministic validation result must block release review until triaged.
The scheduled `nightly-hardening` CI job runs all targets for 30 seconds each,
runs 15-minute extended campaigns for Falcon witness parsing, contextual spend
validation, and profile-level key/signature mutation, and runs the release-build
depth 1/2/6/20 forced-reorg matrix. A local build-only fuzz check does not count
as a fuzz execution.

## Scheduled Deep Analysis

`.github/workflows/deep-analysis.yml` runs weekly and on demand. It applies
AddressSanitizer to the crypto, P2P, and real-socket node tests; executes the
Falcon suites on AVX2, forced-scalar x86-64, native AArch64/NEON, and 32-bit
x86/SSE2 paths; runs pure block-size, proof-of-work, and transaction logic under
Miri; publishes line and branch coverage for `atho-p2p` and `atho-node`; and
produces a focused mutation report for peer admission and resource accounting.
Mutation findings are a report rather than a merge gate until the initial
surviving-mutant baseline is reviewed; sanitizer, architecture, and Miri
failures fail their jobs.

## Benchmarks And Scale Checks

Focused large-payment regressions (use temporary data/wallet directories for
desktop tests, never a live wallet as a test fixture):

```bash
cargo test --locked --offline -p atho-wallet --lib wallet::signing::tests -- --test-threads=1
cargo test --locked --offline -p atho-wallet --lib payment_session_reuses -- --nocapture --test-threads=1
cargo test --locked --offline -p atho-wallet --lib payment_cancellation -- --test-threads=1
cargo test --locked --offline -p atho-wallet --lib signer_aware_planning -- --test-threads=1
cargo test --locked --offline -p atho-wallet --lib offline_parallel_signing -- --test-threads=1
cargo test --locked --offline -p atho-storage --lib single_transaction_parallel_verification -- --test-threads=1
cargo test --locked --offline -p atho-qt --lib payment_progress_is_monotonic -- --test-threads=1
```

The operation-local reuse test prints only synthetic aggregate derivation/signing
durations and key counts. Durations from parallel workers overlap; do not compare
their sum with elapsed wall time. It verifies cache isolation/cleanup, not erasure
of every compiler, allocator, operating-system or hardware copy. Cancellation
race tests establish that cancellation and the first-broadcast gate have one
winner; they do not claim a submitted batch can be rolled back. Single-transaction
verification tests cover both profiles, nested/shared executor use, valid signed
PSATs and malformed signatures with repaired public witness references.

Benchmarks are not a replacement for correctness tests. Use them to catch
release-to-release regressions in transaction admission, Falcon verification,
block validation, storage commits, snapshot export/import, and P2P relay.

```bash
cargo bench --workspace
cargo test --workspace --all-targets --release --no-fail-fast
```

Record hardware, operating system, Rust toolchain, command, commit, and result
summary. Large-state checks should include sustained sync, wallet rescan,
chainstate compaction, snapshot export/import, and restart time from a populated
data directory. They must also measure memory, disk I/O, interruption recovery,
and convergence for the deepest practical reorg fixture; unit tests establish
the 500,000-block policy boundary and retained-data invariant but do not claim a
full boundary-sized branch switch has run on release-class hardware.

The current older-hardware reference results and the required formula for a
matched modern-system percentage are in [Performance Baseline and Hardware
Comparison](benchmarking.md). Do not infer an Atho improvement percentage from
generic CPU benchmark scores; use identical Atho workloads on both hosts.

## Release Evidence

### December 10 dual-signature candidate

The native Rust `vendor/fips205` integration enables only Pure
SLH-DSA-SHAKE-128s. Its complete enabled ACVP campaign passed 10 key-generation,
52 signature-generation and 42 signature-verification cases; disabled parameter
sets are not included in these results. Reproduction and archive provenance
are recorded in [the vendor manifest](../vendor/fips205/ATHO_PROVENANCE.md).
This is not FIPS module validation or independent validation of Atho's entire
transaction wrapper.

The candidate passed 115 core, 174 storage and 434 node unit tests, the frozen
consensus fingerprint, 22 shape/fee vectors in two integration tests, the
cryptographic wrapper/backend tests. The final documentation rerun passed 69
repository/documentation checks, including independent common-format address
vectors for both profiles across all four networks.
Wallet integration exercises both cross-profile payment directions, offline
PSAT signing, contextual validation, malformed payments and encrypted branch
backup recovery. These results do not substitute for a release-wide audit.
The full wallet library rerun passed 81 tests with the existing 1,200-wallet
recovery campaign intentionally ignored; both dual-profile integration tests
passed again after independent-window persistence changes.

Additional final focused checks passed 115 core unit tests plus five address
integration/vector tests; both payment integration tests; three profile-parity
tests (one-phrase recovery regardless of initial selection, both message-proof
branches, tampering and pre-allocation armor limits); and the API descriptor
test. Strict workspace/all-target Clippy passed with warnings denied. The
current short primitive benchmark and exact environment are in
[Benchmarking](benchmarking.md). Long signing/recovery campaigns are not
included in this lightweight pass.

Focused desktop reruns also passed common-format Hash receive rows,
profile-separated Send balances, and identical obvious-burn warnings for
Lattice/Hash recipients and custom change. Error metadata is profile-neutral
and its tracked JSON is checked against the canonical Rust registry.

```bash
cargo test --locked -p atho-core --lib --test dual_signature_policy --test address_typo_check_vectors -j 2
cargo test --locked -p atho-wallet --test profile_parity --test dual_signature_payments -j 2 -- --test-threads=1
cargo test --locked -p atho-node --lib both_signature_descriptors_report_common_wallet_safety_properties -j 2
cargo run --locked -p atho-crypto --example signature_profiles_benchmark -j 2
```

A parallel desktop run terminated with native SIGSEGV. A debugger rerun did not
reproduce that fault, and the managed-node/miner lifecycle test passed separately
with matching prebuilt binaries. Treat the original crash as an unresolved
desktop release gate, not as a passed test. The serial run completed with 165
passed, five failed and one ignored. Those failures identified typed-lock
fixture, profile-rotation and slow-host unlock/history-test issues; all five
subsequently passed targeted reruns. Additional checks cover inactive Hash
recovery and profile-specific Send balances. This is not a claim of a fresh,
fully passing parallel desktop run. Run desktop tests with both
`ATHO_NODE_BIN` and `ATHO_MINER_BIN` pointing at matching candidate binaries so
test subprocesses do not recursively rebuild tools under Cargo locks.

Before deployment, additionally require independent review of Atho's SLH
domain/KDF wrapper, cross-architecture execution, mutation fuzzing, side-channel
assessment, worst-case SLH verification-budget calibration and operator reset
rehearsal. New typed locks change every network's genesis and invalidate old
chain data; source/test changes alone do not reset local or remote nodes.

Release qualification includes the following evidence:

- A multi-host public testnet or release-candidate soak of at least 30 days.
- Cross-OS operator testing for Linux, Windows, and macOS release artifacts.
- Reproducible artifact build logs, checksums, and maintainer signatures.
- Snapshot release report comparison from more than one archive node.
- Native OpenCL/GPU test evidence if GPU binaries are shipped.
- Operator rehearsal covering DNS seeds, manual peers, advertised addresses,
  firewall rules, restart behavior, backups, monitoring, and rollback.

Keep this evidence outside generated build directories and attach it to the
release record reviewed by maintainers.
