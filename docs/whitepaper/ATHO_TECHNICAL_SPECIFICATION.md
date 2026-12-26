# Atho
## Protocol Design and Technical Specification

**Ghost Genull**<br/>
**Contact:** genull@proton.me<br/>
**Technical Specification | Version 1.0 | 25 December 2026**

**Software status:** Atho Launch V1 is experimental software. This specification describes the implementation in this repository.

## Release qualification and audit integration

The current release decision is tracked in `docs/mainnet-readiness.md`, with
the tested commit, regression limitations and unresolved inventory linked from
that record. All implemented audit-branch patches are integrated; that does not
mean every audit finding is fixed. Chain selection now preserves valid ancestors
of an invalid branch tip, and local storage faults do not invalidate honest
blocks. Transaction lookups must establish active-chain membership rather than
equating a retained archive record with confirmation. Reconnecting a canonical
block restores its transaction index; failed reorgs preserve rollback undo.

Block files sync before indexing by default. Disconnection uses undo deltas
instead of rewriting every UTXO, with consistency-checked recovery fallback.
Previously admitted mempool entries reuse cryptographic validity during
revalidation, but still undergo contextual checks; new admission and block
validation retain full signature checks. These are correctness, durability and
bounded-work changes, not changes to monetary constants or ownership profiles.

Known limits include authenticated message allocation bounds, chain-wide
confirmed-spender lookup, legacy CLI whole-UTXO replies, and independently
verifiable Auto-advertisement reachability. Keep operator interfaces on loopback,
use cookie or nondefault RPC credentials, and prefer advertisement off or an
operator-verified explicit endpoint. The published RPC placeholder is rejected
even through an existing password hash. Longer hostile-network, cross-platform
and release-artifact qualification remain required.

This technical specification is grounded in the current Atho codebase in this repository. When older planning notes, earlier PDFs, marketing summaries, or public-facing text differ from the live consensus rules, the code is treated as authoritative.

## Abstract

Atho is a post-quantum-aware, proof-of-work, public UTXO payment blockchain designed for durable settlement infrastructure. The project addresses a practical systems problem: a public value-transfer network must remain independently verifiable, operationally simple, and cryptographically conservative while also planning for long-horizon changes in signature-security assumptions. Atho uses a public UTXO accounting model, local full-node validation, SHA3-384 proof-of-work hashing, Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s transaction signatures, Rust-first systems implementation, and network-specific consensus isolation.

The present codebase is organized around protocol types, consensus logic, block
and UTXO persistence, Lattice and Hash cryptography, wallet state, peer networking, API
surfaces, mining logic, desktop-client interaction, identity-signed dynamic
endpoint migration, resilient multi-source peer discovery, a human-readable
address typo check, Falcon-signed release tooling, and reorganization-aware
integration tooling. The current
implementation uses 35-second blocks, 8 decimal places, 1-confirmation normal
transaction consensus spendability, wallet-selected confirmation policy,
200-confirmation coinbase maturity, a zero-emission genesis block at height `0`,
ordinary subsidy activation at height `1`, seven `1,000,000`-block eras paying
`8`, `4`, `2`, `1`, `0.5`, `0.25`, and `0.125` ATHO, and a permanent `0.0625 ATHO`
tail from height `7,000,001`. The finite eras define a `15.875 million ATHO`
soft cap—exactly `15,875,000 ATHO`—but not a hard supply cap, and there is no premine. Atho uses a required
transaction fee floor of `max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)`,
optional fee above that floor as miner tip, and an adaptive virtual-size rule that grows from
1,000,000 to 3,000,000 vbytes. Blocks have explicit checks at 12,000,000 weight
units, 12,000,000 raw bytes, and ASWB signature work units (31,000–93,000) (Lattice 1, Hash 64); under the current
weight formula, weight/vbytes bind before raw serialization. The repository
includes stricter transaction decoding, witness
commitment behavior, explicit mainnet/testnet mining reward address
requirements, bounded mempool configuration, storage failpoints,
replay-oriented UTXO integrity checks, and property-test coverage. This paper
explains Atho’s architecture, transaction model, ownership rules, block
structure, mining flow, monetary behavior, wallet architecture, Base56 address
encoding, storage layout, synchronization model, threat model, performance
model, testing strategy, and upgrade philosophy. It distinguishes live
implementation facts from earlier planning claims and treats the repository as
the source of truth.

Section 11.3 specifies ASWB-01 in the reset pre-mainnet namespace. Acceptance,
mining, replay and durable epoch state share checked resource accounting.
Long-running performance and multi-node propagation qualification remain open.

### Cryptographic Context and Scope

Many established cryptocurrency systems rely on elliptic-curve signatures such as ECDSA or Schnorr variants. Those signature families remain practical and widely deployed today, but long-term cryptographic planning benefits from acknowledging that sufficiently capable quantum systems running algorithms such as Shor’s algorithm would pose a structural threat to elliptic-curve signature assumptions. That is not a claim that Bitcoin or other elliptic-curve systems are presently broken in the real world. It is a statement about long-horizon protocol planning.

Atho addresses transaction authorization with typed Lattice Falcon-512 and
SLH-DSA-SHAKE-128s Hash profiles from independent lattice and hash-based signature
families. The network also uses SHA3-384 for proof-of-work and hashing
commitments. Together, those choices preserve a classical proof-of-work
operating model while reducing dependence on elliptic-curve signatures for
ownership authorization. The design goal is not to make exaggerated claims
about permanent immunity. It is to build a payment chain whose authorization
model is more resilient to known quantum-era signature concerns than a
conventional ECC-based ledger.

## Executive Summary

This technical specification summarizes the repository's current implementation of Atho as a post-quantum-aware proof-of-work payment network. The codebase combines deterministic full-node validation, a public UTXO accounting model, SHA3-384 proof-of-work, Falcon-512 Lattice and SLH-DSA-SHAKE-128s Hash transaction authorization, and strict network separation across mainnet, testnet, regnet, and prunetest.

The current implementation most directly exposes the following operator-relevant facts:

- target block time: 35 seconds
- normal transaction consensus spendability: 1 confirmation
- default wallet confirmation filter: 6 confirmations
- coinbase maturity: 200 inclusive confirmations
- zero-emission genesis anchor at height `0`
- first ordinarily mineable subsidy height: `1`
- emission model: seven `1,000,000`-block eras paying `8`, `4`, `2`, `1`, `0.5`, `0.25`, and `0.125` ATHO, followed by `0.0625 ATHO` forever
- soft cap at tail activation: `15.875 million ATHO`, exactly
  `15,875,000 ATHO`
- no premine
- hard maximum scheduled supply: none; the soft cap excludes permanent tail issuance
- first-era protocol-year base issuance: `7,206,560 ATHO`
- active-tail protocol-year base issuance: `56,301.25 ATHO`
- accounting precision: 8 decimals, where 1 ATHO = 100,000,000 atoms
- required transaction fee: `max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)`
- optional miner tip guidance: users may add fee above that floor and wallets may suggest higher priority rates when congestion warrants it
- dust threshold: 100 atoms, equal to 0.00000100 ATHO
- transaction anti-spam: serialized-byte fee floor, dust/output caps, size limits and bounded mempool policy
- block budget: adaptive 1,000,000-to-3,000,000-vbyte limit, with explicit hard checks at 12,000,000 weight units, 12,000,000 raw serialized bytes, and ASWB signature work units (31,000–93,000) (Lattice 1, Hash 64)
- storage and reorg horizon: 500,000 blocks, with exact-boundary data retention and persistent pruning health
- signature and hashing primitives: Falcon-512 Lattice and SLH-DSA-SHAKE-128s Hash for transaction authorization; SHA3-384 for proof-of-work
- network isolation: distinct consensus IDs, address prefixes, P2P magic values, genesis blocks, and bootstrap configuration
- mining policy: explicit same-network reward address requirement on mainnet and testnet
- mempool policy defaults: 50,000 transactions and 64 MiB of virtual transaction data
- node access controls: loopback RPC defaults with cookie or HMAC authentication and explicit public-RPC gating
- endpoint advertisement: private by default, with explicit static mode or
  opt-in multi-peer-observed, Falcon-signed dynamic migration; independent
  reachability verification remains an open security qualification
- connection resilience: configured peers are priority targets rather than a
  single point of failure; DNS seeds and static bootstrap peers remain
  available unless an operator deliberately enables isolated peer-only mode
- address safety: every valid Base56 address derives a display-only,
  network-bound `XX-XXXX-XXXX-XXXX` typo check, identical in format for both profiles
- integration surface: address/UTXO queries, raw transaction broadcast,
  PSAT/offline signing, persistent reorg outcomes, and a sequenced chain-change
  feed; customer ledgers and custody policy remain outside the node

The rest of the paper explains how those rules appear in consensus, storage,
networking, mining, wallet behavior, and operator-facing interfaces. Atho keeps
all consensus accounting in integer atoms, uses a zero-emission genesis anchor,
pays `8`, `4`, `2`, `1`, `0.5`, `0.25`, and `0.125` ATHO across seven eras of
`1,000,000` blocks each, then pays `0.0625 ATHO` forever. Miners may claim the active subsidy plus
included transaction fees, where every non-coinbase transaction must satisfy
the consensus fee floor and may optionally add extra tip value above it.

## 1. Introduction

Digital money is most useful when it is understandable, independently verifiable, and difficult to corrupt. Bitcoin established the proof-of-work timestamp-chain and UTXO model that informs Atho's payment-oriented architecture [2]. Over time, many blockchain systems expanded into large execution environments with broad virtual-machine surfaces, complex state interactions, bridge dependencies, wrapped-asset risk, and monetary behavior that is difficult for ordinary operators to audit directly. Those designs may fit some use cases, but they also enlarge the attack surface and the validation burden.

Atho takes a narrower and more conservative path. It is built as a payment-oriented Layer 1 with deterministic validation, simple UTXO ownership semantics, proof-of-work ordering, explicit network separation, and post-quantum-aware signatures. The goal is not to maximize programmability at the base layer. The goal is to provide a settlement network that users, miners, wallet developers, exchanges, and node operators can reason about without ambiguity.

That philosophy appears throughout the implementation. Ownership is bound directly to canonical profile-typed locks. Legacy lock forms are rejected. Full nodes validate emitted value against height-based subsidy rules. Block headers commit to founder-hash metadata, network identity, previous chain state, and canonical commitment roots. Storage is split between flat block archives and LMDB-backed indexed state. Wallets construct transactions locally, but they do not decide consensus truth. Consensus truth remains the job of full nodes.

## 2. Problem Statement

Atho exists because public settlement systems must solve several hard problems at once:

- they must transfer value without relying on a central operator to approve each spend
- they must expose rules that any independent node can validate deterministically
- they must remain useful for small payments and fee markets over long time horizons
- they must protect ownership through strong signatures and canonical transaction encoding
- they must isolate networks so that mainnet, testnet, regnet, and other modes cannot bleed into each other accidentally
- they must maintain a storage and synchronization model that is practical for operators rather than only for highly specialized infrastructure

The current Atho repository responds to those problems with explicit constants, strongly typed Rust modules, typed Falcon-512 Lattice and SLH-DSA-SHAKE-128s Hash authorization, SHA3-384 proof-of-work, Base56 visible addresses, canonical lock ownership, deterministic transaction and block validation, and network-specific genesis anchors. The continuing engineering task is to preserve these rules in a form that is auditable, operator-readable, and consistent across node, wallet, miner, API, and explorer code.

## 3. Atho Design Principles

### 3.1. Security First

Atho prioritizes strict validation order, explicit ownership binding, fail-closed witness verification, deterministic block acceptance, and typed error handling. Invalid data should fail loudly and early.

### 3.2. Post-Quantum Awareness

Atho uses Falcon-512 Lattice and SLH-DSA-SHAKE-128s Hash authorization to reduce dependence on elliptic-curve signatures in its ownership model.

### 3.3. Proof-of-Work Fairness

Blocks are ordered through SHA3-384 proof-of-work. Miners compete by producing verifiable computational work rather than by receiving privileged issuance rights.

### 3.4. Predictability Through Explicit Monetary Rules

The current code enforces deterministic bootstrap-plus-tail issuance: the
genesis block at height `0` pays no subsidy, the first ordinarily mineable
block at height `1` begins a seven-era reward schedule. Height `7,000,001` and
every later height receive a fixed `0.0625 ATHO` tail reward. All reward
accounting stays in integer atoms, no floating-point math participates in
consensus, and supply has no hard maximum.

### 3.5. Payment Precision

Eight decimal places give Atho atom-level accounting: 1 ATHO equals 100,000,000 atoms, and all consensus amounts remain integer-only.

### 3.6. Simplicity Over Excessive Base-Layer Complexity

The base layer focuses on payments, ownership, block validation, and settlement. General-purpose virtual-machine complexity is intentionally not the center of the design.

### 3.7. Deterministic Operations

Nodes accept or reject the same canonical transaction and block bytes under the same consensus conditions. APIs, wallets, miners, and P2P paths are expected to feed into those same rules rather than bypass them.

## 4. System Overview

Atho is a proof-of-work payment network implemented in Rust and split across focused crates. `atho-core` defines canonical protocol objects, consensus constants, hashing, addresses, signing messages, and network identities. `atho-storage` validates chain objects in context and persists accepted state. `atho-crypto` owns the Falcon and SLH wrappers and hashing primitives. `atho-wallet` handles local wallet material and transaction construction. `atho-node` composes runtime behavior including mining, API, relay, and synchronization. `atho-qt` acts as a client interface rather than a second independent consensus engine.

The overall operating model is simple to state:

- wallets derive keys and build candidate transactions
- transactions are signed locally with the input profile's signing key
- peers and APIs feed raw bytes into strict decode and canonical validation
- the mempool stores only policy-valid, consensus-compatible transactions
- miners assemble candidate blocks from validated mempool entries
- full nodes independently validate blocks before committing state
- accepted blocks update the UTXO set, transaction indexes, and block metadata

### 4.1. Technical Overview of Current Code Parameters

Table 1 condenses the current code-grounded protocol parameters that frame the rest of the paper.

| Parameter | Current Code Value | Why It Matters |
|---|---|---|
| Consensus | Proof of Work | Orders blocks through locally verifiable work rather than delegated authority. |
| Proof-of-Work hash | SHA3-384 | Provides a 384-bit mining digest with a modern sponge-based hash family. |
| Signature scheme | Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s | Authorizes UTXO spends with profile-typed post-quantum-aware signature primitives. |
| Target block time | 35 seconds | Sets the network’s expected confirmation cadence and annual block count. |
| Block sizing model | SegWit-style vbytes and weight | Counts txid/base bytes at full weight while discounting full-only witness framing, witness payload, and fee and size policy bytes. |
| Active launch block limit | 1,000,000 vbytes | Starting consensus virtual-size budget for epoch-zero and early-chain throughput. |
| Adaptive block-limit range | 1,000,000 to 3,000,000 vbytes | Lets virtual blockspace expand or contract deterministically from prior chain usage. |
| Max block virtual size | 3,000,000 vbytes | Primary throughput and fee-market limit used by miners and validators. |
| Max block weight | 12,000,000 weight units | Equivalent to 3,000,000 vbytes under the 4:1 weight-to-vbyte scale. |
| Max serialized block size | 12,000,000 raw bytes | Explicit decode and storage defense-in-depth ceiling; the equal weight cap binds first because base bytes have extra weight. |
| Signature work budget | 31,000–93,000 units per block | Lattice costs 1 unit and Hash 64 units, including cache hits. |
| Normal transaction consensus spendability | 1 confirmation | A normal transaction is confirmed and spendable once included in a valid block. |
| Wallet confirmation policy | User/app selected; default 6 confirmations | Wallets, merchants, and exchanges choose risk thresholds above the consensus floor. |
| Coinbase maturity | 200 inclusive confirmations | Prevents immediate reuse of freshly mined subsidy outputs. |
| Decimals | 8 | Supports atom-level accounting with fixed E-8 precision. |
| Base unit | atom | Keeps all accounting in fixed integer units. |
| Atoms per ATHO | 100,000,000 | Prevents floating-point ambiguity in wallet and node accounting. |
| Genesis subsidy | 0 ATHO at height `0` | Prevents a silent spendable premine from the anchor block. |
| Soft cap | 15.875 million ATHO | Public description of the finite-era milestone; not a hard maximum. |
| Exact soft-cap issuance | 15,875,000 ATHO | Fixed issuance delivered across seven eras before tail activation. |
| Permanent tail reward | 0.0625 ATHO from height `7,000,001` onward | Adds 154.25 ATHO per protocol day or 56,301.25 ATHO per protocol year. |
| Hard maximum supply | None | Supply grows indefinitely while percentage inflation declines toward zero forever. |
| Ownership model | Canonical 33-byte Lattice or Hash lock | Binds spend authorization to a strict profile-typed public-key commitment. |
| Address format | Profile-typed Base56 | Gives users a visible network- and profile-aware form over the canonical ownership lock. |
| Validation model | Deterministic full-node validation | Keeps consensus truth in the node, not in miners, explorers, or wallets. |

### 4.2. Design Goal of the System Overview

The purpose of the system overview is not merely architectural neatness. It is to make it clear where responsibility boundaries live. Wallet code is not allowed to define consensus truth. Explorer output is not allowed to redefine spendability. The network layer is not allowed to bypass local validation. Mining is not allowed to create a private shortcut around the rules.

### 4.3. Atho System Overview

Atho persists accepted chain truth through a hybrid storage model. Canonical raw block bytes are written to Bitcoin-style flat block data files, while LMDB stores headers, metadata, chainwork, UTXOs, bounded reorganization undo, peers, addresses, and peer health. Pruned nodes delete finalized bodies and body-derived indexes after the hard-coded depth while retaining all consensus state needed to validate the current chain; archive mode retains full block history. APIs and explorer-like consumers can read from those state products, but they do not become consensus authorities. Figure 1 summarizes the movement from wallet transaction creation through storage, UTXO update, and downstream API or wallet synchronization.

## 5. Protocol Architecture

Atho is a Layer 1 proof-of-work blockchain with a public UTXO ledger. Its architectural boundary is deliberately modular. `atho-core` defines protocol objects, consensus constants, network identities, addresses, and signing messages. `atho-storage` performs contextual validation and durable state application. `atho-node` composes storage, mempool, mining, RPC/API, P2P, and runtime status. `atho-wallet` owns key derivation and wallet datafiles. `atho-qt` is a client of validated node state.

This separation matters because it reduces accidental consensus drift. If user-interface code changes, consensus behavior should not change with it. If explorer presentation changes, chain acceptance should remain unaffected. If mining or API code evolves, both paths should still route through the same validated state and object model.

The software is v1.0.0. Peer protocol, storage schema, wallet format, consensus ruleset, block and transaction versions all begin at `1`. Mandatory genesis/ruleset binding isolates old histories independently of the peer number. Storage uses distinct `ASW1` magic; wallets use authenticated `ATHOWLV1` framing, not the old `ATHOWLT1` namespace. This prevents an old file numbered `1` from aliasing the new format. Explicit legacy wallet migration remains available without interpreting retired keys as another algorithm. Storage schema 1 includes pruning-safe compact filters and chained headers. No future logical ruleset is declared in the launch schedule.

### 5.1. Atho Node Architecture

The live implementation keeps the network, API, mempool, consensus, storage, mining, and wallet interfaces separated enough that each can be inspected as its own responsibility boundary. P2P proposes data. API surfaces expose or submit data. The mempool tracks policy-valid pending transactions. Consensus validates blocks and transactions. Storage persists accepted truth. Wallet code manages keys and construction, but does not overrule the node.

## 6. Rust Implementation Strategy

Atho is implemented in Rust because the system benefits from explicit ownership semantics, strong typing, low-level performance control, and the ability to express consensus-critical behavior without garbage-collector pauses or unchecked memory mutation. That does not mean Rust automatically makes the protocol safe. It does mean the language gives the implementation a strong baseline for determinism, memory safety, and structured error handling when used carefully.

Consensus paths in Atho should continue to prefer domain types such as `Amount`, `TxId`, `BlockHash`, `Network`, and digest-width arrays rather than anonymous integers or unbounded strings when confusion is plausible. Recoverable failures should return typed errors. Network message handling should reject malformed input rather than panic. Serialization should stay canonical and testable. Unsafe shortcuts should remain excluded from consensus and storage paths.

### 6.1. Rust Safety Priorities in Practice

The current codebase already reflects several of those priorities:

- Falcon secret material uses zeroizing memory wrappers
- decoding functions reject malformed lengths and trailing bytes
- network identity is carried through typed enums and explicit visible prefixes
- consensus constants are centralized and unit-tested
- block headers and transactions use fixed byte encoders rather than ambiguous object serialization

Table 2 summarizes why Rust remains a strong fit for Atho’s core infrastructure.

| Requirement | Rust Advantage | Atho Use Case |
|---|---|---|
| Memory safety | Ownership and borrowing reduce broad classes of aliasing and use-after-free errors. | Consensus, storage, wallet state, and P2P parsing. |
| Explicit errors | `Result<T, E>` models rejection and recovery without exceptions. | Decode failures, validation rejection, API error surfaces, and wallet loading. |
| Performance | Native compilation and direct memory layout enable predictable hot-path behavior. | Proof-of-work loops, UTXO validation, mempool admission, and storage commits. |
| Concurrency discipline | Rust’s type system makes data-race patterns harder to express incorrectly. | Parallel Falcon verification, background sync, and runtime status collection. |
| Modularity | Cargo workspaces and crates encourage narrow protocol boundaries. | `atho-core`, `atho-storage`, `atho-node`, `atho-wallet`, `atho-crypto`, and `atho-qt`. |

Table 3 captures the practical Rust safety rules that matter most for consensus and storage code in the current Atho repository.

| Requirement | Reason | Enforcement Target |
|---|---|---|
| Strong domain types for amounts, heights, hashes, and addresses | Prevents unit confusion and wrong-context comparisons. | `atho-core` protocol types and validation APIs. |
| `Result`-based rejection for recoverable failures | Invalid network input is normal control flow, not exceptional control flow. | Decoders, validators, wallet import/export, and API handlers. |
| No `unsafe` in consensus-critical crates | Reduces the chance of hidden memory-unsafe behavior in the core rule path. | `atho-core`, `atho-storage`, `atho-node`, and `atho-crypto` boundaries. |
| Canonical byte encoding only | Prevents ambiguous hashes, txids, and signature messages. | Block, transaction, witness, and address encoding. |
| Malformed input must fail closed | Prevents peers, APIs, or wallets from smuggling partially valid state. | P2P codec, raw transaction decode, address decode, and witness parsing. |
| Upgrade points must stay explicit | Makes protocol changes reviewable before activation. | Ruleset scheduling, block/transaction versions, and storage schema versioning. |

## 7. Cryptographic Design

Atho’s cryptographic surface is intentionally narrow. SHA3-384 is used for proof-of-work hashing, block and transaction identities, signing-message derivation, and checksum-related utilities where appropriate. Falcon-512 Lattice and SLH-DSA-SHAKE-128s Hash are the two typed spend-authorization profiles. The design goal is to avoid unrelated signature families or complex script semantics in the ownership surface and to keep ownership proofs and hashing commitments explicit.

Cryptographic design choices in Atho should be evaluated by the following questions:

- does the node reconstruct exactly the same signing message as the wallet
- does ownership bind to a canonical digest rather than loosely interpreted script bytes
- do malformed public keys and signatures fail before acceptance
- do network-specific contexts prevent cross-network misuse
- do hash commitments include the exact fields they are supposed to include and no hidden ambiguity

### 7.1. SHA3-384 in Atho

SHA3-384 produces a 384-bit digest and gives Atho a larger hashing margin than shorter digest sizes while preserving deterministic, machine-verifiable output for mining and block identification. It is standardized in NIST FIPS 202 [3]. In Atho, SHA3-384 is not a branding choice. It is the actual hash family used in consensus-facing code.

The reference implementation applies one SHA3-384 operation to each canonical
preimage. `BlockHeader::block_hash` hashes the complete canonical header,
including its nonce. The optimized CPU miner reaches the identical result by
cloning a hasher containing the stable header prefix, appending one candidate
nonce, and finalizing it. Transaction IDs hash canonical base serialization;
witness transaction IDs hash full serialization; signing digests hash the
canonical transaction material plus their defined input coverage. Merkle nodes,
wallet derivation, release manifests, and other uses follow their own fixed
preimage rules. A digest is never accepted as a substitute for reconstructing
the consensus preimage locally.

### 7.2. Bitcoin's Double SHA-256 and Litecoin's Scrypt

Bitcoin's traditional 256-bit object hash is double SHA-256, commonly written
SHA256d:

```text
SHA256d(message) = SHA256(SHA256(message))
```

Bitcoin uses SHA256d for more than proof of work. It hashes block headers with
SHA256d for block identity and proof of work, and also uses the construction for
legacy transaction identifiers, witness transaction identifiers, Merkle-tree
parents, Base58Check checksums, and traditional P2P message checksums. Bitcoin
also uses other constructions: SHA-256 followed by RIPEMD-160 for common
key/script identifiers and single tagged SHA-256 constructions for modern
Schnorr and Taproot domains. “Bitcoin uses double SHA-256” therefore describes
an important convention, not every cryptographic hash in Bitcoin [2, 9].

No definitive published statement establishes one exclusive reason Satoshi
selected SHA256d. Applying an outer SHA-256 does prevent the first digest from
being used directly as an exposed internal state for an ordinary
length-extension attack, and it creates a fixed-width second preimage. It does
not double the output width or turn a 256-bit hash into 512-bit security. The
construction is now inseparable from Bitcoin compatibility because historical
block hashes, transaction identifiers, Merkle roots, checksums, and proof of
work all depend on it.

Litecoin retains much of Bitcoin's transaction, Merkle, serialization, and
checksum machinery, including Bitcoin-derived SHA256d object hashing. Its proof
of work is different: Litecoin evaluates Scrypt with its consensus parameters
over the block header and compares the resulting 256-bit output with the target.
It does not wrap the proof-of-work result in a “double Scrypt” construction.
Scrypt internally uses SHA-256-based primitives as part of its specified
algorithm, but that is not the same protocol rule as applying Scrypt twice
[10].

### 7.3. Why Atho Uses One SHA3-384 Pass

SHA3 is based on the Keccak sponge construction rather than the
Merkle-Damgard construction used by SHA-256. A properly finalized SHA3 digest
does not expose a chaining state that permits the ordinary SHA-256-style
length-extension operation. Atho therefore does not need a second SHA3-384 pass
as a repair for that property.

Nor would the composition `SHA3-384(SHA3-384(message))` produce a 768-bit
identifier or twice the security. The output remains 384 bits. The outer pass
would add hashing work, expand every consensus implementation and accelerated
mining path that must be tested, and create another rule without addressing a
defined Atho vulnerability. For proof of work, economic security comes from the
target, expended resources, honest hashpower distribution, and accumulated
chainwork. Requiring another fixed hash pass changes the amount of computation
per nonce, but difficulty adapts to observed production and the extra pass does
not itself guarantee more distributed work or stronger decentralization.

Where two protocol objects require separation, explicit canonical encoding and
domain separation are more direct tools than repeated hashing. A future design
might define distinct preimages such as:

```text
SHA3-384("ATHO_BLOCK_HASH_V1" || canonical_header)
SHA3-384("ATHO_TXID_V1"       || canonical_transaction)
SHA3-384("ATHO_SIGN_V1"       || canonical_signing_message)
```

Such prefixes are examples, not active Launch V1 rules. The present repository
already fixes different canonical preimages and context fields for its active
hash domains. Introducing new prefixes or a second SHA3-384 pass after history
exists would change block hashes, transaction IDs, commitments, signatures, or
all of them depending on scope. Applying it to block hashing would invalidate
the existing genesis anchor and every following previous-hash link. Applying it
to transaction hashing would also change outpoints and Merkle roots. Such a
change is consensus-breaking and requires a separately specified network reset
before launch or a versioned activation with complete migration and test
vectors; it must never appear as an unannounced implementation optimization.

The Launch V1 rule is therefore deliberate: one SHA3-384 operation over the
exact canonical preimage for each active hash domain. Release validation should
verify those preimages, their contextual separation, CPU/GPU equivalence, test
vectors, and rejection behavior rather than adding repeated hashing without a
specific threat model.

### 7.4. Post-Quantum Security Comparison

Table 4 positions Atho relative to common classical and post-quantum-aware ledger designs.

| System Type | Common Examples | Signature Type | Quantum Risk Profile | Atho Difference |
|---|---|---|---|---|
| Traditional Bitcoin-style systems | Bitcoin-like payment chains | ECDSA or Schnorr over elliptic curves | Long-term exposure in principle to Shor-style attacks against ECC if sufficiently capable quantum systems emerge. | Atho moves spend authorization to Lattice Falcon-512 or Hash SLH-DSA-SHAKE-128s rather than ECC. |
| Ethereum-style systems | Account-based smart-contract platforms | ECDSA over elliptic curves | Similar long-term ECC exposure, often with a larger smart-contract surface around key usage. | Atho narrows base-layer scope and uses a UTXO payment model with typed Falcon witnesses. |
| Classical payment ledgers | Conventional digital asset and payment systems | Often centralized key management or classical asymmetric schemes | Security depends on institution and implementation model rather than public-node consensus validation. | Atho combines public-node validation, SHA3-384 proof-of-work, and post-quantum-aware signatures. |
| Post-quantum-aware systems | Research or newer signature-transition systems | Lattice-based or hash-based signatures | Designed to reduce dependence on elliptic-curve assumptions, but implementation maturity varies. | Atho places Falcon directly in the live spend-authorization path. |
| Atho | Atho | Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s | Designed for stronger long-term cryptographic resilience in transaction authorization without claiming permanent immunity to all future attacks. | Couples typed Falcon authorization with SHA3-384 proof-of-work and deterministic UTXO validation. |

### 7.5. Cryptographic Scope Discipline

The project should continue to resist unnecessary cryptographic surface growth. A payment chain benefits when signature rules, hash commitments, ownership digests, address derivation, and network separation are few enough to audit well.

## 8. Native Rust Signature Implementations

Lattice uses the frozen Atho Falcon-512 v0.3 profile. Hash uses the independent
FIPS 205 SLH-DSA-SHAKE-128s profile. Their exact key/signature lengths, domains,
typed lock encodings and canonical acceptance rules are defined in Section 29.

Both are transaction authorization mechanisms; neither is used for block
proof of work. Their profiles are selected by the resolved UTXO lock and
cannot be changed by witness metadata. Full nodes reconstruct signing
digests and verify ownership independently.

Falcon public/secret/signature lengths are 897 / 1,281 / 666 bytes. SLH lengths
are 32 / 64 / 7,856 bytes. Both use 33-byte locks and 53-character addresses.
Falcon key generation, commitments and signing behavior remain frozen;
typed locks intentionally change pre-launch addresses and transaction base bytes.

The deterministic block work budget is 31,000–93,000 units: one per Falcon group and
64 per SLH group, counted even on cache hits. Miner templates use the same
budget. This bounds verification work separately from raw bytes and weight.

### 8.1. Consensus Profile and Standardization Boundary

The vendored `fn-dsa` code used by Atho explicitly warns that the FN-DSA standard is still in draft form and that the final published standard may differ in key encodings, message pre-hashing, and domain separation. NIST currently lists Falcon-derived FIPS 206 as in development [4]. That warning matters operationally, but it does not mean Atho is undefined. It means Atho should be described honestly: Atho uses frozen Atho Falcon-512 Lattice profile and a separate Pure FIPS 205 SLH-DSA-SHAKE-128s Hash profile, each with its own pinned implementation.

That distinction has two practical consequences:

- Atho nodes remain internally interoperable as long as they run the same consensus code.
- Atho does not promise automatic future wire-level compatibility with whatever a later generic FN-DSA standards-compliant library may choose to encode or verify.

This is acceptable for a blockchain if it is explicit. A consensus system needs one authoritative validation profile, not a moving target. If a future FN-DSA standard release ends up differing from the vendored implementation Atho currently uses, Atho should not silently swap cryptographic behavior. Any migration should be introduced as a named, versioned protocol upgrade with activation rules, tests, and operator communication.

At the Atho wrapper level, signatures are not accepted as raw library-default objects alone. The node and wallet bind them to Atho-specific context. The signing path uses Atho domain labels, a `SHA3-384` prehash identifier, and Atho-built message digests. Transaction signatures commit to the transaction signing digest plus the active network consensus ID and genesis hash. User-facing message proofs commit to the network, genesis hash, visible address, Falcon public key, and exact message bytes. This means Atho is not merely "using Falcon"; it is using Falcon within a narrower Atho-defined signing and verification envelope.

### 8.2. Vendored Implementation Provenance

The current repository vendors the Rust `fn-dsa` implementation as local path dependencies under `vendor/fn-dsa/`. The top-level `fn-dsa` package manifest identifies the package as version `0.3.0`, lists the author as **Thomas Pornin**, and points to the upstream repository `https://github.com/pornin/rust-fn-dsa`. The vendored code is split across several local crates: `fn-dsa`, `fn-dsa-comm`, `fn-dsa-kgen`, `fn-dsa-sign`, and `fn-dsa-vrfy`. Atho does not claim authorship of that underlying Rust Falcon implementation. Atho vendors it, reviews it, and wraps it for Atho-specific consensus use.

The implementation notes inside the vendored code are also relevant to operators and implementers. The library describes itself as pure Rust and `no_std` compatible. It states that AVX2 acceleration is used automatically on x86 systems when available, while remaining compatible with CPUs that do not expose AVX2. It also states that signature generation uses hardware floating-point support on `x86_64` and ARMv8 targets when available for performance, while key generation and signature verification do not use floating-point operations. The vendored notes further explain that the key-generation path is a translation of the `ntrugen` code and that the signing path follows the original Falcon `sign_dyn` flow. These implementation details matter because they help explain what Atho is actually shipping: not a vague "post-quantum module," but a concrete vendored Rust implementation with stated performance and portability characteristics.

On top of that vendored implementation, Atho adds its own wrapper layer in `atho-crypto`. That wrapper is responsible for fixed-width key and signature types, zeroizing secret handling, deterministic seed expansion for wallet derivation, Atho-specific signing domains, SHA3-384 prehash identifiers, and fail-closed verification behavior at wallet and node boundaries. In other words, the underlying Falcon math implementation is vendored, but the consensus envelope around it is Atho-specific.

### 8.3. Future Standardization and Signature-Profile Migration Policy

Atho Falcon V1 is a named, consensus-frozen Atho profile. Publication of final
FIPS 206 or another official FN-DSA specification will not silently change V1,
invalidate existing keys, or activate new consensus behavior. Publication is
an important evaluation event, not an automatic network upgrade. Atho will
consider a separately versioned successor when independent review shows enough
security, interoperability, implementation-maturity, or operating benefit to
justify the cost and risk of changing consensus.

Any successor must have a distinct consensus profile identifier, address and
lock type, signature domains, canonical encodings, wallet derivation rules,
and valid/invalid vector corpus. For illustration only, documentation may call
that future profile **Atho FN-DSA V2**. No V2 ruleset, encoding, activation
height, or promise of final-standard compatibility is declared by Launch V1.
The name and bytes can be fixed only after the final standard and the selected
implementation are stable enough to audit.

The production compatibility model is additive:

```text
historical V1 output -> requires the frozen V1 verifier
future V2 output     -> requires the separately frozen V2 verifier
V1 migration spend  -> signed under V1 and creates V2 outputs
```

Nodes must select the verifier from the canonical type of the spent UTXO, not
from an untrusted algorithm name supplied by the spender. V2 must not reinterpret
V1 public keys, signatures, addresses, wallet records, or historical
transactions. V1 and V2 domains must also commit to the Atho network and genesis
identity so that signatures cannot be replayed across profiles or networks.

Before a mainnet proposal can name an activation height, it must provide:

1. the final-standard citation and a pinned, reproducible implementation;
2. an independent implementation cross-check for both supported signature profiles;
3. valid and invalid vectors covering every Atho domain and network;
4. canonical V2 address, lock, witness, wallet, backup, QR, PSAT, and hardware-signer formats;
5. measured verifier cost, memory use, signature density, fee effects, and denial-of-service limits on every supported architecture;
6. mixed V1/V2 block, mempool, reorg, pruning, snapshot, rescan, and recovery tests;
7. upgraded node, miner, wallet, mobile, exchange, explorer, pool, and offline-signer support;
8. a public-testnet rehearsal and an independently reviewed activation release;
9. a deterministic fixed-height activation and explicit behavior for unupgraded nodes; and
10. a user migration window long enough to avoid forced or hidden loss.

A normal transition should proceed in stages. First, nodes validate both
profiles and wallets make V2 available. Next, wallets, mining rewards, and
service integrations default to V2. A later consensus activation may prohibit
creation of new V1 outputs while continuing to allow V1 inputs to move value
only into V2 outputs, including V2 change. Ordinary V1 spending should remain
available long enough for inactive and offline holders unless a demonstrated
security failure makes that unsafe. Existing V1 private-key bytes are never
"converted" into V2 keys; wallets derive or generate new V2 keys and create a
normal V1-authorized migration transaction.

Even after new V1 activity ends, archival full nodes retain the frozen V1
verifier so they can validate history from genesis. Wallets may disable V1 key
generation and signing after a retirement boundary, but deleting historical
verification would replace independent validation with checkpoint trust. Atho
therefore distinguishes retiring V1 for future activity from erasing V1 from
the historical consensus implementation.

If a vulnerability is found, response depends on impact. An implementation,
side-channel, or memory-handling flaw that preserves consensus semantics should
be patched without changing the profile, followed by key rotation when secret
exposure is plausible. A credible cryptanalytic weakness should accelerate the
V2 window and stop new V1 outputs. If practical forgery becomes possible,
ordinary V1 signatures can no longer distinguish an owner from an attacker;
upgraded nodes may need a fixed-height emergency freeze of the V1 UTXO set and
a separately specified recovery mechanism. Recovery cannot be invented by an
operator switch or administrative key. It must use ownership evidence committed
before the break, or undergo an explicit, publicly reviewed consensus process.
Without prior independent recovery evidence, a completely trustless forced
migration may be impossible.

The governing principle is continuity without complacency: Atho maintains the
audited V1 profile while it remains sound, adopts a final standard only through
a justified and versioned consensus proposal, preserves old history, and keeps
an emergency response proportionate to demonstrated risk. The operational
runbook is maintained in `docs/signature-profile-migration.md`; the general
activation lifecycle remains Section 27.

### 8.4. Signature Verification and Rejection Behavior

The consensus consequences of witness verification are more important than the abstract signature primitive. The node must reject:

- malformed public keys
- malformed signatures
- wrong-message signatures
- signatures attached to the wrong UTXO
- signatures whose public key does not map to the expected ownership digest
- missing witness components
- replay attempts across incompatible network or ownership contexts

Table 5 summarizes the expected behavior for both profile families.

| Failure Case | Detection Method | Expected Result |
|---|---|---|
| Malformed public key | Length check and decode failure in the verification path | Reject as invalid witness or key material. |
| Malformed signature | Signature length check or verifier failure | Reject before mempool or block acceptance. |
| Wrong signing message | Node rebuilds the canonical signing digest and verifies against witness | Reject as invalid witness. |
| Changed transaction output | Base transaction bytes change the `txid` and signing context | Existing signature no longer verifies. |
| Wrong UTXO ownership | Profile-typed lock derived from public key does not match stored canonical lock | Reject as ownership mismatch. |
| Missing signature or key | Witness payload lacks required fields | Reject as malformed witness. |

### 8.5. Hash Construction and Native Rust Provenance

Hash is Pure FIPS 205 SLH-DSA-SHAKE-128s, derived from the SPHINCS+ design, not
an older SPHINCS+ serialization. Its Rust backend is pinned under `vendor/fips205`
with upstream version, archive commit/hash, licenses, reviewed formatting and
ACVP reproduction instructions. It is an implementation of FIPS 205, not a
FIPS-validated module. It is not HashSLH-DSA. Atho signs its dedicated 48-byte
transaction digest as the Pure scheme's message with empty FIPS context.

SHAKE256 drives its FORS few-time signatures, WOTS+ one-time chains and Merkle
hypertree. Parameters are n=16, h=63, d=7, subtree height 9, FORS k=14/a=12,
and WOTS+ length 35. A signature comprises the 16-byte randomizer, 2,912-byte
FORS part and 4,928-byte hypertree part: 7,856 bytes. The 32-byte public key is
PK.seed plus the root; the 64-byte secret key contains the three 16-byte seeds
and root. Verification reconstructs the root rather than maintaining a leaf
counter. FIPS 205 bounds usage to at most 2^64 signatures per key.

The three input seeds are derived with Atho's separate Hash wallet/path domains.
Hedged signing obtains fresh OS randomness and aborts on entropy failure. The
adapter validates exact sizes and secret-root consistency, zeroizes temporary
material and binds the complete typed UTXO lock, network and genesis. Both
profiles undergo the same value, fee, double-spend, grouping and canonical
coverage rules. A valid Hash payment never relies on a Lattice signature.

### 8.6. Equal Features and Measured Tradeoffs

Creation/import defaults to both profiles; advanced creation and recovery can
restrict a wallet to one chosen profile. The restriction is authenticated in
the wallet file and prevents switching branches. One mnemonic and exact seed
passphrase can still mathematically restore both branches, with separate
addresses, reservations and counters; scope is wallet policy, not a new mnemonic
format or changed derivation domain. Record the mode with recovery instructions;
restoring both is a safe fallback when unsure. Existing dual-profile wallets
remain dual. See the wallet operation guide for the marked scoped-payload
envelope, backward-reader rejection, and recovery scan limitations.
Send, Receive, contacts, QR, PSAT, message Sign/Verify,
encrypted backups, headless commands and node queries support either profile.
Verification derives the required algorithm from the checked address or resolved
UTXO, never a user's override. A signature may authorize several same-owner
inputs, but transactions cannot combine input profiles; outputs can use either.

Both use 33-byte locks, 53-character addresses and the same two-letter typo
check format. The algorithm is nevertheless decodable from the public address;
uniform UX does not conceal type until spending or create unlinkability.
Neither scheme needs a persistent signing counter. Stateless is not nonce-free:
both normally use randomized signing material. Wallet derivation indexes,
encryption nonces and mining nonces remain separate state. Neither profile
is a recovery key for the other, and a wallet profile change never transfers value.

Signature sizes and costs differ, not feature entitlement or a security rank.
Current short measurements and exact packing are in `docs/benchmarking.md`.
Internal transport/release-signing keys remain independent infrastructure keys;
choosing a wallet profile does not change peer authentication or release trust.

## 9. Transaction Model

Atho transactions consume existing UTXOs and create new UTXOs. Ownership is
not inferred from a broad script interpreter. Instead, spendability flows
through canonical transaction serialization, explicit input references, output
value accounting, and profile-typed witness authorization tied to a
canonical 33-byte Lattice or Hash lock.

The transaction body is serialized deterministically. Transaction IDs derive from canonical bytes. Witnesses are stored separately from the base transaction identity so the node can preserve a stable base transaction digest while still validating the witness payload needed to authorize spends.

The current implementation applies transaction-level resource and anti-spam rules with explicit constants. Consensus limits non-coinbase transactions to `250,000` raw bytes, `250,000` vbytes, and `64` outputs; every output must be at least `100` atoms. It requires a fee of at least `max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)`. Full nodes enforce these checks when validating blocks as well as when admitting transactions to the mempool. An additional relay and wallet policy caps standard transactions at `1,024` inputs; a block transaction may use more if it satisfies the consensus size, witness, and per-block signature-check limits. Wallets can pay only the required minimum fee, use a suggested priority fee rate from a lightweight mempool estimator, or choose a higher optional tip rate. Some API fields retain vbyte-oriented names for compatibility and priority guidance, but transaction acceptance ultimately depends on deterministic structural validation, the minimum output amount, witness correctness, and the required fee floor.

Launch V1 uses first-seen mempool admission with transaction replacement
disabled. A node rejects a second unconfirmed transaction that reserves an
already reserved input, but first-seen order is local policy rather than
consensus and cannot make a zero-confirmation payment safe. Validation and
mining selection understand unconfirmed parent/child packages and preserve
dependency order. If an ancestor becomes invalid, descendants are removed
recursively. Non-coinbase `lock_time` remains committed to the transaction ID
but does not implement Bitcoin-style absolute or relative timelocks in Launch
V1; coinbase uses that field for the separately enforced exact-height
commitment.

Transactions carry no separate proof-of-work target or nonce. Anti-spam resistance comes from the serialized-byte fee floor, dust and output caps, transaction-size limits, bounded mempool/package policy, and block-space scarcity. Only block headers perform proof of work.

### 9.1. Transaction Signing and Verification Flow

Wallet code selects same-profile spendable UTXOs, constructs a canonical
transaction body, derives the profile-specific signing digest, signs it with
Falcon-512 or SLH-DSA-SHAKE-128s as appropriate, and broadcasts the result. The node
then rebuilds that digest locally and verifies it against the typed witness
material. That reconstruction step is essential. Consensus cannot trust a
wallet's claim about what it signed.

### 9.2. Transaction Lifecycle

The normal lifecycle is wallet construction, local signing, raw-byte relay, mempool validation, miner selection, block inclusion, full block validation, UTXO update, and confirmations. Each step has a different responsibility, but none is allowed to override consensus validity.

## 10. UTXO and Accounting Rules

The UTXO set is the live accounting surface of Atho. Every accepted spend removes previously unspent outputs and creates new ones. Correctness therefore depends on four properties:

- referenced outpoints must exist and be unspent
- the spending witness must authorize the exact UTXO being consumed
- the sum of created value must not exceed allowed input value plus valid subsidy where applicable
- duplicate spends must be rejected both within a transaction and within a block

The current repository uses two canonical typed lock forms rather than
permissive legacy scripts. Noncanonical locking data is rejected. Oversized,
malformed, or cross-profile witness data is rejected. Coinbase outputs remain
locked behind a maturity threshold before they are spendable.

Table 6 summarizes the current UTXO validation rules that matter most for operators and integrators.

| Rule | Current Behavior | Why It Matters |
|---|---|---|
| Normal transaction spendability | 1 confirmation at consensus | A normal UTXO can be spent once mined into the active best chain. |
| Wallet/app confirmation policy | User/app selected; default 6 | Wallets, merchants, and exchanges can require 1, 3, 6, 20, or more confirmations based on risk. Unconfirmed activity can be displayed but is not settlement-safe. |
| Coinbase spendability | 200 inclusive confirmations | Prevents immediate reuse of freshly mined subsidy outputs. |
| Lock format | Canonical 33-byte typed Lattice or Hash lock | Prevents ambiguous, cross-profile, or legacy anyone-can-spend behavior. |
| Duplicate inputs | Rejected | Stops same-transaction double spends. |
| Missing UTXO | Rejected | Prevents phantom value creation. |
| Ownership mismatch | Rejected | Ensures the witness key matches the exact lock being spent. |

## 11. Block Structure

Each Atho block contains a canonical header plus a transaction list headed by exactly one coinbase transaction at index 0. Non-coinbase transactions in the same block cannot use coinbase shape. The header commits to the network ID, version, previous block hash, commitment roots, timestamp, difficulty bits, nonce, and founder-hash metadata fields. Those founder hashes are part of canonical header bytes in the current implementation and therefore part of block identity.

Block validation is not only about proof-of-work. The block also has to satisfy structural rules, canonical transaction decoding, coinbase placement rules, duplicate-spend rejection, UTXO validity, and monetary correctness. Valid proof-of-work alone does not rescue an invalid block.

The coinbase transaction must encode the exact block height in its canonical
`lock_time` field. Because that field is committed by the base transaction
bytes, it makes the coinbase txid height-specific and prevents a miner from
replaying an older coinbase identifier after its original output has been
spent. Nodes enforce the rule during ordinary block connection, branch replay,
snapshot import, reindexing, and reorganization validation. A stale-height
coinbase is rejected before UTXO mutation. Same-block duplicate txids are also
rejected independently. This is Atho's defense against the historical class of
BIP30-style duplicate-transaction ambiguity. The current `u32` commitment
supports heights through `4,294,967,295`, more than 13,000 years at the target
35-second cadence, and validation fails closed above that format boundary.

The frozen commitment-tree algorithm duplicates the final hash of an odd
layer. Validation preserves those exact roots while separately detecting equal
real siblings and duplicate base txids. This prevents a duplicate-last body
from sharing a valid header's roots and poisoning local invalidity state. A
same-txid transaction carrying different witness or fee and size policy data is also
rejected: its full identity differs, but it cannot replace the base identity in
the mempool or appear beside that identity in a block.

The header structure matters because it is the smallest object whose bytes affect chain ordering. Atho’s canonical header contains: block version, network ID, height, previous block hash, merkle root, witness root, founder-hash `SHA3-384`, founder-hash `SHA3-512`, timestamp, target bytes, and nonce. Nodes hash those bytes deterministically and compare the resulting digest against the target. Any disagreement about field order, digest width, or included metadata would create immediate consensus breakage.

The live implementation also makes block resource checks explicit: an adaptive
allowance from `1,000,000` to `3,000,000` vbytes, an absolute
`12,000,000`-raw-byte ceiling, `12,000,000` weight units, and a parent-derived ASWB work budget of 31,000–93,000 (Falcon 1, SLH 64 per group). Blocks carry total-fee and miner-fee
summary fields for storage and API reporting, but those summaries are not part
of the canonical header commitment and are not trusted for consensus. During
block connection, chainstate derives both values from the already validated
coinbase total minus the active subsidy before persisting the block. The
consensus reward rule remains the exact checked sum of subsidy and included
transaction fees.

### 11.1. Block Size, SegWit-Style Weight, and TPS

Atho uses SegWit-style block accounting rather than a single raw-byte block limit. The validator calculates block weight as:

```text
block_weight = (base_bytes * 3) + raw_serialized_bytes
block_vbytes = ceil(block_weight / 4)
```

Define `discounted_extension_bytes = raw_serialized_bytes - base_bytes`.
For Atho's canonical transaction layout, this extension contains the two-byte
witness marker, four-byte witness-length field, and profile-specific witness payload. The formula is
therefore equivalent to:

```text
block_weight = (base_bytes * 4) + discounted_extension_bytes
block_vbytes = base_bytes + ceil(discounted_extension_bytes / 4)
```

Base bytes consume four weight units each and full-only extension bytes consume
one. Witness material remains committed, serialized, bounded, and
validated under the raw-byte and witness-root rules.

The active block limits are:

- adaptive virtual-size range: 1,000,000 to 3,000,000 vbytes
- maximum block weight: 12,000,000 weight units
- maximum raw serialized block size: 12,000,000 bytes
- maximum signature work units: 93,000 (parent-derived active budget 31,000–93,000) (Lattice 1, Hash 64)
- target block time: 35 seconds

Estimated transaction throughput is therefore a function of average serialized transaction size, vsize, and signature-check count. The active adaptive vbyte limit is the primary throughput budget. The raw cap remains an explicit safety check, but it cannot bind before weight under the current equal 12,000,000 raw/weight constants because every block has nonzero base bytes:

```text
raw_bound = floor(12,000,000 / average_raw_tx_bytes)
vbyte_bound = floor(active_vbyte_limit / average_tx_vbytes)
weight_bound = floor(12,000,000 / average_tx_weight)
work_bound = floor(B(active_vbyte_limit) / average_signature_work_units_per_tx)
approx_tx_per_block = min(raw_bound, vbyte_bound, weight_bound, work_bound)
approx_tps = approx_tx_per_block / 35
```

The formulas above are useful estimates, but exact block packing must include
the 331-byte canonical header, four-byte transaction count, coinbase, four-byte
length wrapper around every transaction, and one final ceiling division after
all block weight has been summed. At the hard boundary,
`weight <= 12,000,000` implies `raw < 12,000,000` because
`weight = raw + 3 * base` and `base > 0`.

For a typed 33-byte reward lock, the header/count/coinbase envelope is
398 base bytes, 404 raw bytes and 1,598 weight units. A one-input/two-output
Lattice payment is 193 base bytes, 1,800 raw bytes and 595 virtual bytes;
a Hash payment is 193 base bytes, 8,125 raw bytes and 2,176 virtual bytes.
Every block transaction additionally carries a four-byte length wrapper.

Capacity must satisfy both byte limits and the deterministic work budget.
Representative one-group payment ceilings, including the envelope, are:

| Transaction mix | Active limit | Payments | Block vbytes | Raw bytes | Target-cadence TPS |
|---|---:|---:|---:|---:|---:|
| Lattice | 1,000,000 vbytes | 1,669 | 999,714 | 3,011,280 | 47.69 |
| Lattice | 3,000,000 vbytes | 5,009 | 2,999,539 | 9,036,640 | 143.11 |
| Hash | 1,000,000 vbytes | 458 | 998,840 | 3,723,486 | 13.09 |
| Hash | 3,000,000 vbytes | 1,375 | 2,997,900 | 11,177,779 | 39.29 |
| Equal-count Lattice/Hash | 1,000,000 vbytes | 718 | 997,971 | 3,566,351 | 20.51 |
| Equal-count Lattice/Hash | 3,000,000 vbytes | 2,158 | 2,998,671 | 10,718,111 | 61.66 |

Mixed rows contain equal counts of each profile. These canonical shapes reach
byte/weight limits before ASWB work limits. These are accounting ceilings, not
measured sustained TPS; full-block CPU/relay qualification remains required.

Transaction granularity means a block need not display exactly the limit to be
full: no remaining eligible transaction may fit its remainder. The miner keeps
scanning after an oversized candidate, allowing smaller later transactions to
use that space. Real throughput still depends on transaction shape,
signer-group count, mempool demand, peer bandwidth, propagation, disk
performance, and Falcon verification throughput.

The current one-input/one-output Lattice serializer boundary is 1,805 payments
at 999,919 vbytes; the next reaches 1,000,472. These are pinned size vectors,
not a release-mode full-block performance result. Both profiles need current
full-node, relay and adversarial-load measurements before release sign-off.

A short 10 December 2026 development-profile run measured both native Rust
adapters on an Intel Core i3-2100 at 3.10 GHz (two cores/four threads), 7.7 GiB
usable RAM, Linux 6.8.0-51-generic and rustc 1.95.0. There were three signing
samples and 32 direct uncached verification samples per profile.

| Primitive measurement, milliseconds | Lattice | Hash |
| --- | ---: | ---: |
| Key generation, one sample | 12.883301 | 786.162375 |
| Signing, median | 4.635958 | 4280.085883 |
| Verification, median | 0.119752 | 3.358333 |

Vendored crypto/SHA3 packages are optimized in this development build; Atho's
adapter is not. This is a short smoke measurement under possible contention,
not release throughput, worst-case latency or side-channel evidence. Hash and
Lattice have equal feature support, not equal cost. No matched modern-host run
exists, so no performance-increase percentage is asserted. Reproduce with
`cargo run -p atho-crypto --example signature_profiles_benchmark --offline -j 2`;
`docs/benchmarking.md` defines the metadata, capacity math and release gates.

### 11.2. Adaptive Block-Limit Epoch Flow

The adaptive block limit is a chain-derived next-block rule, not an operator knob.
Each accepted canonical block contributes `max(vbytes * B, work * L)` to the
exact numerator of its `864`-block epoch; capacity is `864 * L * B` (Section 11.3).
At the 35-second target an epoch spans 8 hours 24 minutes. Utilization at or
above `85%` advances one growth bucket across `4,171` epochs (about four years
under sustained demand); at or below `35%` it retreats one shrink bucket across
`1,043` epochs (about one year). Otherwise it holds. The result is clamped to
`1,000,000`–`3,000,000` vbytes and determines the next block's work budget too.

Figure 5 shows the upper growth path when every completed epoch remains at or above the expansion threshold. It is an explanatory scenario, not an automatic time schedule or capacity forecast: real chain usage can make the limit grow, hold, or shrink at each epoch boundary.

The adaptive limit does not replace the hard block caps. Every candidate block
must still satisfy the absolute raw-byte, vbyte, weight, and signature-work
ceilings. The adaptive rule decides only the active vbyte budget for the next
direct canonical tip extension. A witness-heavy block can use more raw bytes
than vbytes because witness bytes are discounted in weight, but it never receives
more than 12 MB raw serialization or more than 3 million vbytes.

```text
Adaptive Block-Limit Epoch Flow

  current canonical block limit L
              |
              v
  B = floor(31,000 * L / 1,000,000)
  N += max(vbytes * B, work * L) for each
  accepted block in the 864-block epoch
              |
              v
  epoch closed?
      |
      +-- no  -> next direct tip extension still uses L
      |
      +-- yes
              |
              v
  100*N >= 85*(L * B * 864)?
      |
      +-- yes -> map L into 4,171 growth buckets,
                 advance one bucket, clamp at 3,000,000 vbytes
      |
      +-- no
              |
              v
  100*N <= 35*(L * B * 864)?
      |
      +-- yes -> map L into 1,043 shrink buckets,
                 retreat one bucket, clamp at 1,000,000
      |
      +-- no  -> next limit = L
              |
              v
  persist new adaptive state and keep enforcing
  hard caps: 12,000,000 raw bytes, 3,000,000 vbytes,
  12,000,000 weight, ASWB signature work units (31,000–93,000)
```

### 11.3. Adaptive Signature Work Budget — Reset Development Namespace

ASWB-01 revision 2 targets full use of the existing adaptive virtual space by
both authorization profiles without raising raw or weight bounds. It is a
hard-fork-class change, not a local operator setting.
`consensus::signature_work` supplies checked resource accounting and the exact
branch-local epoch reducer to validators, miners and replay. Mempool accounting
includes work/raw limits, and chainstate persists the exact numerator with UTXOs
and undo. Distinct P2P magic and ASW1 reject the old namespace, requiring a
development chain reset without changing wallet keys or address derivation.

The namespace boundary prevents accidental peer/file reuse; it is not a new
genesis commitment. An old canonical block that satisfies ASWB is not made
cryptographically invalid solely by new framing magic. This development reset
therefore requires coordinated upgraded/reset bootstrap peers. A final mainnet
anchor/manifest and its domain-bound wallet recovery vectors remain launch gates.

For a candidate's validated parent-derived active limit `V`:

```text
1_000_000 <= V <= 3_000_000
B(V) = floor(V * 31_000 / 1_000_000)
W = 3 * canonical_base_bytes + canonical_raw_bytes
VB = (W + 3) // 4
S = Lattice signer groups + 64 * Hash signer groups
raw <= 12_000_000; W <= 12_000_000; VB <= V
S <= B(V); S <= 93_000
```

Work is charged once per canonical signer group, not once per covered input;
cache hits still count and repeated keys across transactions do not waive work.
Coinbase has zero spend-signature work. Resource counters come from local
canonical decoding, not a peer claim. Unknown profiles, malformed encodings,
invalid active limits and overflow must fail closed. Context-free absolute
prefiltering cannot connect an orphan; its own ancestry context is still
required. Old-namespace chain files are rejected, not accepted under new rules.

The resource helper validates encoding shape and totals only. Complete block
validation must still enforce header/PoW, coinbase, exact group coverage and
ordering, UTXO profile/key binding, commitments, signatures, maturity, amounts,
fees, duplicate txids and double spends. No new scheme, signature encoding,
digest domain, transaction PoW, amount rule, key/address migration or fee change
is introduced by this proposal.

#### Candidate capacity and density

The canonical typed reward/header envelope is 404 raw bytes / 1,598 WU. A
length-wrapped one-input/two-output Lattice payment adds 1,804 raw bytes /
2,395 WU / 1 work; Hash adds 8,129 raw bytes / 8,720 WU / 64 work. For a batch
ratio of `f` Lattice and `h` Hash payments:

```text
K = min((4*V - 1598) // (2395*f + 8720*h),
        (12_000_000 - 404) // (1804*f + 8129*h),
        B(V) // (f + 64*h))
payments = K * (f+h)
modeled TPS = payments / 35
```

| Active V | Work B | Lattice count / TPS | 50:50 count / TPS | Hash count / TPS |
| ---: | ---: | ---: | ---: | ---: |
| 1,000,000 | 31,000 | 1,669 / 47.69 | 718 / 20.51 | 458 / 13.09 |
| 1,500,000 | 46,500 | 2,504 / 71.54 | 1,078 / 30.80 | 687 / 19.63 |
| 2,000,000 | 62,000 | 3,339 / 95.40 | 1,438 / 41.09 | 917 / 26.20 |
| 2,500,000 | 77,500 | 4,174 / 119.26 | 1,798 / 51.37 | 1,146 / 32.74 |
| 3,000,000 | 93,000 | 5,009 / 143.11 | 2,158 / 61.66 | 1,375 / 39.29 |

Counts exclude coinbase; 50:50 is equal transaction counts, not equal block
shares. These are canonical packing models, not network measurements. Resource
fixtures compare exact accepted shapes and next-shape overflow against the
actual serializer; synthetic witness shapes are not valid signed block fixtures.

For `n` inputs, `o` outputs and `g` groups, modeled wrapped weight is
`82 + 378*n + 180*o + k*g`, where `k` is 1,575 (Lattice) or 7,900 (Hash).
With `n>=g`, modeled highest work density is at most `64/8278` per WU;
31,000 work per virtual MB exceeds that bound. Summing preserves
`4_000_000*S <= 31_000*W`, so block weight implies `S <= B(V)` for these
encodings. Thus this work budget is a guardrail, **not independent CPU protection
against current valid shapes**. Exhaustive canonical/differential and malformed
coverage remains a gate; a changed encoding requires a new density review.

#### Virtual versus raw binding limits

Let `base` and `raw` be locally measured canonical block byte counts, including
the header, transaction count, length wrappers and typed coinbase. For all
profiles and mixtures, the existing accounting implies:

```text
W = raw + 3*base
VB = ceil(W/4)
VB <= V  =>  raw + 3*base <= 4*V
raw <= 4*V - 3*base <= 4*V <= 12_000_000
```

This is an integer bound, not an average-transaction estimate. Positive base
size makes raw strictly smaller than `4*V`. Thus no canonically accounted block
within the active 1M–3M vbyte range can hit the 12M raw ceiling before its
virtual-size limit. The raw check remains mandatory for early bounded decoding
and explicit envelope validation; this implication does not permit trusting a
peer's claimed vbytes or skipping other checks. At 3M vbytes, the absolute
weight check and active virtual bound express the same weight ceiling; at
smaller active limits, the contextual virtual bound is tighter.

For the one-input/two-output shapes above, exact totals at the maximum fitting
whole-payment counts (whole pairs for the equal-count mixture) are:

| Traffic | Count at 1M / 3M V | Raw bytes at 1M V | Raw bytes at 3M V |
| --- | ---: | ---: | ---: |
| Lattice only | 1,669 / 5,009 | 3,011,280 | 9,036,640 |
| Hash only | 458 / 1,375 | 3,723,486 | 11,177,779 |
| Equal-count Lattice and Hash | 718 / 2,158 | 3,566,351 | 10,718,111 |

Compute raw totals as `404 + 1804*l + 8129*h`, and weight as
`1598 + 2395*l + 8720*h`. Use `ceil(total_weight/4)` once for the complete
block; do not substitute a sum of individually rounded transaction vbytes.
The next whole modeled payment or ratio batch exceeds the active weight/vbyte
budget, not raw or work. Hash's larger discounted witnesses place it closer to
the raw ceiling. Unused raw bytes are not extra spendable block space and do
not reduce the earlier packing/TPS estimates. Different input/output/group
shapes change their counts, fees and work density, but not the general raw
inequality. Mixed blocks contain separate profile-homogeneous transactions.

For comparison, the retired 5,000-work rule allowed at most
`floor(5000/64) = 78` single-group Hash payments (2.23 modeled TPS), regardless
of additional byte space. ASWB permits 458 and 1,375 at the endpoints, about
5.87 and 17.63 times that count. These are capacity improvements, not measured
CPU speedups, fee reductions or guarantees of inclusion. Lattice was already
primarily byte-bound. All endpoints assume the 35-second target; reaching the
3M endpoint requires the existing demand-driven growth process.

#### Exact epoch demand and branch state

For every fully validated block in an epoch with constant `V` and `B`:

```text
n_i = max(vbytes_i * B, work_i * V)
N = sum(n_i)
D = 864 * V * B
if 100*N >= 85*D: grow one existing bucket
else if 100*N <= 35*D: shrink one existing bucket
else: hold
```

Use checked `u128` products and comparisons. Do not sum per-block rounded
percentages, round work into equivalent vbytes, or take the maximum after
summing separate byte/work totals. Alternating 85%-byte and 85%-work blocks
must still trigger growth. At `V=1M`, `B=31k`, 850,000 vbytes triggers growth
but 849,999 holds; 350,000 shrinks but 350,001 holds; 100,000 vbytes and 26,350
work triggers growth. Existing 4,171 growth / 1,043 shrink bucket functions
and min/max clamps remain unchanged. Genesis stays at position one of the
first epoch; height 863 closes it.

The reducer stores active limit, next height, block count and
exact numerator, checks their consistency, returns immutable successor state
and rejects failed/out-of-order advances without mutating a parent. Chainstate
atomically persists this epoch context with UTXOs, retains matching undo, and
restores/replays it across reorg,
restart, snapshot, pruning and reindex. Missing old-state fields must not be
silently defaulted to a new-rule numerator of zero. Competing branches use
their own parent state, never a cached local tip limit.

#### Integration, measurement and activation gates

Acceptance/replay and miner/pool paths share the parent-derived calculator;
template selection checks bytes and work while scanning past non-fitting
candidates. Mempool work counters follow admission, removal and rebuild, with
raw memory/work limits alongside existing peer/orphan/verification queue bounds.
Stats/supply and mining RPC expose active/maximum/used work and effective epoch
utilization; the client Console provides access without a claim of equal-profile inclusion.
Consider work-aware local fee/package policy only after congestion testing;
no consensus profile quotas or hidden fee-floor changes are implied.

Required evidence includes actual funded signed block vectors, exact resource
limits +/-1, malformed coverage, positive/negative cache behavior, dense and
one-output shapes, package dependencies, stale templates, branch limits,
reorg/undo, crash commits, snapshot/reindex and differential/fuzz tests. Run
1/2/3M-vbyte blocks across 0/1/5/10/25/50/75/100% Hash, with cold unique
signatures, warm caches and relay/mining/disk contention. Record exact build,
host, samples, p50/p95/p99/max, RSS, queues, relay, stale rate and inclusion.

The amendment's proposed low-cost-host gates are cold full-block validation
p95 <=3.5s / p99 <=5s, investigation of any >7s, and no sustained backlog;
validated relay p95 <=5s / p99 <=7s in at least eight nodes over three network
classes. Require 72-hour stress, consistent replay/recovery, independent review
and signed release artifacts. These gates have **not** been demonstrated by
the candidate accounting tests or earlier primitive timings. If the target
fails, optimize/retest or explicitly review a lower budget.

This reset namespace uses new P2P magic A9-53-57-01/02/03/04 and storage ASW1,
not an in-place historical-rule upgrade. Old ATV1 chains are rejected. Resetting
chain files alone would not isolate incompatible peers. Any development reset
must be recoverable and preserve wallets, seeds,
keys, credentials and configuration. Binary rollback after higher-budget blocks
exist is not safe without the correct chain backup or a coordinated upgrade.

## 12. Proof-of-Work and Mining

Atho uses SHA3-384 proof-of-work. Miners search the nonce space for a header hash below the active target. The node’s mining path is not supposed to create a separate private notion of validity. Candidate blocks must still pass the same validation rules that apply to blocks received from peers.

The active code uses a 35-second target block time and a height-based subsidy schedule. Mining therefore combines two tasks:

- ordering pending valid transactions into a candidate block
- solving for valid proof-of-work under the current target

Difficulty retargeting is also explicit rather than inferred. The current profile retargets every block by averaging the targets in the latest `24` non-genesis blocks. Once history is fully populated, elapsed time is derived from the `11`-block median-time-past intervals spanning exactly `24` target intervals, or `840` seconds. The calculation uses a damping factor of `2` and bounds the elapsed-time multiplier to `68%` through `148%` before applying it to the mean. It then applies a second, final envelope relative to the immediately preceding target: no consecutive target may fall below `68%` (a `32%` decrease, about `1.47x` harder) or exceed `148%` (a `48%` increase, about `32.4%` easier). This second clamp closes the moving-mean overshoot case while retaining the smoother 24-block response; deterministic tests place a four-times hashrate step in the new operating range within `60` blocks. Bootstrap uses the direct available span until both median endpoints are complete. After stalled-chain hardening activates, one or two isolated MTP intervals longer than a complete retarget window contribute one normal target interval each; three or more remain evidence of sustained slow production. This prevents a single outage from being reused by overlapping retarget windows while preserving adjustment after genuine hashrate loss.

Fork choice is based on cumulative proof of work, not block count alone. For a
384-bit target `T`, the implementation assigns each block the following integer
work contribution and sums it across the branch:

```text
block_work(T) = floor((2^384 - 1 - T) / (T + 1)) + 1
branch_work   = sum(block_work(T) for each block in the branch)
```

The valid branch with strictly greater accumulated work is preferred. Equal
work compares equal, so a node keeps the branch it accepted first until one
side proves more work; height and tip hash do not force same-work reorgs.
The hardened calculation is active from height `1` on every network. A testnet
reset begins at its configured genesis and applies the same calculation to its
first mineable block; no inherited height or legacy exception exists. No
network permits a direct stall-to-minimum-difficulty reset. Testnet remains
isolated through its own genesis, network identifier, message magic, addresses,
ports, storage paths, and bootstrap peers, but it does not use easier consensus
rules.

### 12.1. Mining Responsibilities

Mining must:

- build a coinbase transaction that does not overpay subsidy plus optional tips
- include only transactions that remain valid under current UTXO state and policy
- respect canonical block serialization
- preserve founder-hash header metadata
- submit solved blocks through the same full-validation path used for externally sourced blocks

Table 7 summarizes the practical mining responsibilities exposed by the current codebase.

| Component | Current Role | Validation Constraint |
|---|---|---|
| Block template builder | Selects candidate mempool transactions and constructs a coinbase. | Must use transactions that still pass node validation at template time. |
| Coinbase builder | Pays subsidy plus allowed optional tips to the configured output. | Must never overpay the height-based reward plus tips. |
| Merkle and witness commitment logic | Commits ordered transaction and witness data into the header. | Must match the validator’s recomputation exactly. |
| Proof-of-work loop | Searches nonce space for a header hash below the current target. | Valid proof-of-work cannot rescue an invalid block body. |
| Local block submission path | Returns solved blocks to the node. | Must re-enter the same full block validation path as peer-sourced blocks. |
| GPU/native acceleration | Optimizes hash-search throughput where supported. | Must not alter canonical header bytes, target rules, or submission behavior. |

The latest mining path no longer uses public deterministic reward keys for value-bearing networks. Mainnet and testnet candidate construction require an explicit configured Atho reward address through `ATHO_MINING_REWARD_ADDRESS` or `atho.conf`, and the address must decode for the node’s active network. Deterministic development reward defaults are limited to regnet and prunetest.

## 13. Monetary Policy and Emissions

The current Atho codebase enforces deterministic bootstrap-plus-tail issuance.
Every valid reward-bearing block recomputes its subsidy from canonical height
ranges, keeps all accounting in integer atoms, and may add included
transaction-fee revenue on top of that subsidy. The monetary policy is
intentionally simple to state, simple to audit, and simple for every full node
to recompute from integer constants alone.

### 13.1. Atho Emission Policy and Long-Term Miner Security

Atho uses an 8-to-0.0625 proof-of-work emission model. The genesis block at
height `0` is a zero-emission anchor. Seven deterministic eras last `1,000,000`
blocks each and pay `8`, `4`, `2`, `1`, `0.5`, `0.25`, and `0.125 ATHO`.
Height `7,000,001` and every later height pay a permanent `0.0625 ATHO` tail.
The seven eras issue exactly `15,875,000 ATHO`, publicly described as the
`15.875 million ATHO` soft cap. It is not a hard maximum. There is
no premine, and the fixed tail makes percentage inflation decline toward zero
forever as cumulative supply grows.

This is not just descriptive language. It is the live consensus rule set
enforced by the repository. Nodes compute rewards from canonical height ranges,
pay height `0` exactly zero, and clamp active tail-era rewards to `6,250,000`
atoms. Protocol accounting models 154.25 ATHO per day or 56,301.25 ATHO per 900,820-block year.

The security thesis is straightforward. Bootstrap rewards provide a predictable
issuance runway while the network is young. The permanent-tail phase avoids an
abrupt transition to fee-only security. Transaction
fees still matter because every
non-coinbase transaction must pay a consensus minimum fee and may optionally add
extra tip above that floor, but miner security is not modeled as a pure
near-term transition into fee-only mining.

### 13.2. Design Reasoning

The design keeps the monetary rules auditable. Seven finite eras are derived
from one interval, and the permanent tail has one exact reward.

Several design choices matter here:

- the genesis block does not silently create a spendable reward
- the first ordinarily mineable block is explicitly height `1`
- every subsidy amount is integer-only in atoms
- height boundaries are inclusive and documented in tests
- APIs explicitly distinguish the soft cap from an absent hard maximum and
  final subsidy height
- explorer and API surfaces distinguish scheduled issuance from circulating,
  burned, and immature balances instead of conflating them

The result is that a node, miner, wallet, or exchange can reason about the
active subsidy from height alone. A bootstrap-era node can estimate its
current-year issuance from the active era. A tail-era node can compute fixed
annual tail issuance immediately. None of those
components need floating-point arithmetic or heuristic era inference.

### 13.3. Exact Consensus Rules

Table 8 summarizes the frozen monetary-policy constants used by the current implementation.

| Constant | Current Value | Operational Meaning |
|---|---|---|
| Target block time | 35 seconds | Protocol accounting uses 2,468 whole blocks per day and 900,820 blocks per 365-day year. |
| Decimals | 8 | 1 ATHO is represented as 100,000,000 atoms. |
| Smallest unit | 1 atom | Equal to 0.00000001 ATHO. |
| Genesis subsidy | 0 ATHO at height `0` | The anchor block exists without silently minting a spendable premine. |
| First era | 8 ATHO for heights `1 ..= 1,000,000` | Equal to `800,000,000` atoms per block. |
| Later eras | 4, 2, 1, 0.5, 0.25, 0.125 ATHO | Each reward lasts exactly 1,000,000 blocks. |
| Tail reward | 0.0625 ATHO from height `7,000,001` onward | Permanent tail, equal to `6,250,000` atoms per block. |
| Bootstrap interval | 1,000,000 blocks | Exact length of each finite era. |
| Soft cap | 15.875 million ATHO | Public finite-era milestone, not a hard ceiling. |
| Exact soft-cap issuance | 15,875,000 ATHO | Total scheduled issuance before tail activation. |
| Hard maximum supply | None | Supply continues to grow under the permanent tail while percentage inflation declines forever. |
| First-era protocol-year base issuance | 7,206,560 ATHO | `8 ATHO` across 900,820 modeled blocks. |
| Active-tail protocol-year base issuance | 56,301.25 ATHO | `0.0625 ATHO` across 900,820 modeled blocks. |
| Premine | None | There is no privileged genesis treasury or emission carve-out. |
| Reward-step model | Seven finite steps plus permanent tail | Combines early velocity with continuing miner support. |
| Required transaction fee | `max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)` | Floor-only transactions are consensus-valid without an extra tip. |
| Suggested optional tip rate | 1 atom/vbyte | Wallet and mempool guidance during congestion. |
| Dust threshold | 100 atoms | Equal to 0.00000100 ATHO. |
| Transaction anti-spam policy | Byte fee floor plus dust/shape/size limits | Transactions contain no separate work nonce. |
| Coinbase maturity | 200 inclusive confirmations | An output created at height `H` first becomes spendable in candidate block `H + 199`. |
| Normal transaction spendability | 1 confirmation | Consensus floor for normal UTXO spendability. |
| Wallet confirmation policy | User/app selected; default 6 confirmations | Applications choose risk thresholds above the consensus floor. |

The exact consensus rule is straightforward:

- 8 decimals
- 1 ATHO = 100,000,000 atoms
- genesis subsidy at height `0` = `0`
- seven 1,000,000-block eras pay `800,000,000`, `400,000,000`, `200,000,000`,
  `100,000,000`, `50,000,000`, `25,000,000`, and `12,500,000` atoms
- heights `>= 7,000,001` pay `6,250,000` atoms forever
- target block time = 35 seconds
- protocol blocks per day = `2,468` whole blocks
- protocol blocks per 365-day year = `900,820`
- era interval = 1,000,000 blocks
- soft cap through height `7,000,000` = `15.875 million ATHO`,
  exactly `15,875,000 ATHO`
- first-era protocol-year base issuance = `7,206,560 ATHO`
- active-tail protocol-year base issuance = `56,301.25 ATHO`
- hard maximum scheduled supply = none; permanent tail issuance is excluded
  from the soft cap
- allowed coinbase value = active subsidy + total included transaction fees
- total included transaction fee must be at least `max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)` for every non-coinbase transaction
- any fee paid above that floor is an optional user-selected tip and remains miner revenue if the transaction is included
- no premine

Every full node validates these rules locally. Coinbase reward calculation is
deterministic across all nodes because the implementation uses integer atom
units only. There is no floating-point reward path in consensus.

Subsidy calculation flow:

```text
candidate block height h
        |
        v
h == 0?
  |
  +-- yes -> subsidy = 0
  |
  +-- no
        |
        v
era = (h - 1) / 1,000,000
        |
        v
era 0..6 ? subsidy = 800,000,000 >> era
otherwise subsidy = 6,250,000
        |
        v
coinbase may claim subsidy plus included transaction fees only
```

### 13.4. Numeric Bounds and the `u64` Amount Ceiling

The codebase uses `u64` for individual atom-denominated amounts such as output
values, optional-tip totals, and per-transaction balances, while long-horizon
aggregate issuance helpers use `u128`. That distinction matters.

The theoretical maximum value of one `u64` amount field is
`18,446,744,073,709,551,615` atoms, which equals
`184,467,440,737.09551615 ATHO` at 8 decimals. That is far above any individual
bootstrap reward, tail reward, transaction output, or fee figure used by the
live consensus constants.

That means the live consensus schedule never gets close to amount-field
exhaustion. The largest ordinary block reward is `800,000,000` atoms, the
permanent tail reward is `6,250,000` atoms, transaction and coinbase
arithmetic uses checked integer math, and cumulative issuance helpers use
`u128`. The implementation has ample numeric headroom for long-horizon totals.

This distinction matters for audits. Reasonable integer ceilings still exist so
the software can reject impossible values and avoid arithmetic corruption, but
those guards complement the explicit emission rule. Every valid post-bootstrap
block retains the permanent tail subsidy plus included transaction fees.

### 13.5. Cadence-Derived Issuance Through Year 150

Because subsidy is height-based, long-horizon issuance is derived from the base
reward, the halving interval, and the target cadence. At the active
`35`-second target:

- approximately `102.857` blocks per hour
- `2,468` whole blocks per protocol day
- approximately `17,280` blocks per 7-day week
- `900,820` blocks per protocol 365-day year
- tail activation after `7,000,000` blocks, or about `7.77` target years
- first-era issuance: `19,744 ATHO/protocol day`; `7,206,560 ATHO/protocol year`
- active-tail issuance: `154.25 ATHO/protocol day`; `56,301.25 ATHO/protocol year`

Those cadence figures imply a bootstrap phase that declines in seven steps and
then hands off to a flat permanent-tail issuance rate. The 15.875
million ATHO soft-cap milestone reaches exactly `15,875,000 ATHO` at height
`7,000,000`, and each full protocol tail year
adds `56,301.25 ATHO` before fees forever.

These are not market forecasts, treasury promises, or price targets. They are
the target-cadence arithmetic that every full node can recompute from consensus
constants alone. Actual wall-clock production can vary around target because
proof-of-work is probabilistic, but the policy expression itself is
deterministic and auditable.

Figure 6 turns the same bootstrap-plus-tail schedule into two visual views. The
cumulative-supply panel rises quickly in the first era, keeps climbing through
the later bootstrap eras, then continues linearly after tail activation. The
inflation panel steps down across the bootstrap reward reductions and then
continues declining more gradually because the tail reward is fixed in absolute
terms while the cumulative supply base keeps growing.

The figure should be read with four explicit assumptions:

- target cadence averages `35` seconds over the long run
- only base subsidy is modeled; optional tips are excluded
- the schedule is shown in nominal 365-day years
- the chart is deterministic arithmetic, not a price model or adoption forecast

The projection reaches `23,882,687.5 ATHO` after 150 protocol years. Supply
continues growing after that point; consensus boundaries are block heights.

Table 9 gives selected protocol-year anchors from the 150-year community model.
The schedule crosses from the stepped eras into the tail after about year 7.77.

| Time Horizon | Expected Blocks | Cumulative Subsidy Issued | Next-Year Issuance as % of Existing Subsidy Supply |
|---|---:|---:|---:|
| Year 5 | 4,504,100 | 15,252,050 ATHO | 2.953111% |
| Year 10 | 9,008,200 | 16,000,512.5 ATHO | 0.351872% |
| Year 25 | 22,520,500 | 16,845,031.25 ATHO | 0.334231% |
| Year 50 | 45,041,000 | 18,252,562.5 ATHO | 0.308457% |
| Year 100 | 90,082,000 | 21,067,625 ATHO | 0.267241% |
| Year 150 | 135,123,000 | 23,882,687.5 ATHO | 0.235741% |

Several operational implications follow from that table.

First, the policy is easy to audit over very long periods because every era is
derived from one interval and one explicit reward floor. A node, explorer,
exchange back office, or node operator can recompute the current reward, the
tail activation point, and any selected long-horizon supply milestone from
constants alone.

Second, height `7,000,000` marks the end of the stepped eras and height
`7,000,001` marks the first permanent-tail block.

Third, the percentage effect of new subsidy declines as cumulative supply grows,
but absolute tail issuance remains 56,301.25 ATHO per protocol year.

Each 900,820-block protocol year in the tail adds `56,301.25 ATHO` indefinitely.

### 13.6. Inflation Decline Under Permanent Tail Emission

The inflation behavior is already encoded in Table 9, so the important job of
this section is interpretation rather than repetition.

The key observation is that Atho's annualized subsidy rate falls in two ways.
First, the reward steps down from `8` through seven finite eras and then remains
at the permanent `0.0625 ATHO` tail. Second, the same 56,301.25-ATHO protocol-year tail
becomes a smaller fraction of an expanding cumulative supply base.

That is why the schedule matters. It is not a promise about real wall-clock
timestamps, but it is deterministic target-cadence arithmetic. A slower or
faster actual block stream changes elapsed wall time, not the height-based
subsidy sequence that full nodes enforce.

### 13.7. Miner Security

Miners receive predictable block rewards under a deterministic bootstrap
schedule and then a fixed permanent-tail reward. A miner can model the subsidy
side of future revenue from the current height, the `1,000,000`-block era
interval, and the tail start at height `7,000,001`.

This matters because proof-of-work security is a live market for hash power.
Atho chooses a strong first-era subsidy runway, deterministic reductions after
that, and then a permanent baseline reward. That does not guarantee future
profitability or absolute security; miner diversity, fees, coin value, and the
cost of attack remain important.

Transaction fees still matter in Atho. Every non-coinbase transaction must pay
at least the consensus fee floor, and users may choose to pay more than that
minimum when they want stronger inclusion priority. Miners therefore earn the
active subsidy plus included fees during bootstrap and the tail reward plus
included fees afterward. The tail reward is a base floor, not a claim that fees
stop being important.

### 13.8. Optional Tips and Transaction Anti-Spam Policy

This emission model sits beside a fee-floor transaction policy rather than
replacing it. Consensus requires every non-coinbase transaction to pay at least
`max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)`. Users may optionally add fee above that floor
when they want stronger inclusion priority during congestion.

Figure 7 separates the enforced fee floor and optional tip, both of which form
miner fee revenue. Dust, size, shape and bounded mempool rules provide the
remaining transaction-level anti-spam controls.

The important accounting distinction is this:

- the full fee collected by a valid included transaction is miner revenue
- the minimum required part of that fee is the consensus floor
- the amount above that floor is the optional user-selected tip

Atho does not introduce fee burning in this update. Included transaction fees
remain miner revenue during bootstrap and tail eras alike.

Tip accounting flow:

```text
valid transaction
      |
      v
sum input atoms - sum output atoms
      |
      v
minimum required fee = max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)
      |
      v
total fee < required fee?
  |
  +-- yes -> reject transaction
  |
  +-- no
      |
      v
optional tip = total fee - required fee
      |
      v
block template sums all included transaction fees
      |
      v
allowed coinbase value = active subsidy + total included fees
  |
validation rejects any coinbase overpayment, including 1 atom too much
```

The 8-decimal display model still keeps tiny units understandable in ordinary
wallet and exchange interfaces. One atom is `0.00000001 ATHO`. The minimum
dust threshold is `100` atoms, or `0.00000100 ATHO`. The fee floor starts at
`600` atoms and also scales by `1` atom per raw Lattice byte or virtual Hash byte, while a suggested
optional tip rate of `1` atom per vbyte remains visible enough for UI guidance
without changing the backend's integer-only accounting model.

Transactions have no sender-side work target. Priority comes from the fee a
sender chooses to pay above the enforced floor, from miner policy, and from
available block space under the active adaptive limit.

### 13.9. Comparison to Halving Models

Atho uses halvings, but it does not use Bitcoin's exact subsidy interval,
monetary cap, signature system, or block cadence. That is not a claim that
Bitcoin's model is invalid. It is a statement that Atho is optimizing for a
different long-term security posture.

Traditional halving models are often paired with an eventual zero-subsidy
endpoint. That creates strong scarcity language, but it also creates a single
future moment when the protocol stops providing any base miner reward at all.
If transaction fees do not rise quickly enough to offset declining subsidy,
security assumptions can become tighter precisely when the chain is older and
more valuable.

Atho chooses a different compromise: seven explicit reward levels followed by
a permanent 0.0625-ATHO reward floor. The network gets declining relative
inflation and needs no terminal-dust or fee-only transition.

### 13.10. Wallet and User Display

Wallets and user-facing tools should display Atho with 8 decimal places:

- 1 ATHO = 100,000,000 atoms
- 0.00000001 ATHO = 1 atom
- 8 ATHO = 800,000,000 atoms
- 8 ATHO = 800,000,000 atoms
- 4 ATHO = 400,000,000 atoms
- 2 ATHO = 200,000,000 atoms
- 1 ATHO = 100,000,000 atoms

This display choice keeps consensus and user presentation aligned. The same integer atoms used by validation are the units wallets can convert back into familiar decimal amounts. Exchanges, explorers, and accounting systems do not need to infer or normalize a different public precision from the backend consensus model.

The authoritative fields for the current policy are the current reward, current
bootstrap era or tail phase, tail-start height, blocks-per-day and
blocks-per-year values, scheduled total issuance, circulating supply, burned
supply, immature coinbase supply, annualized issuance, and the explicit
emission-model label, soft-cap milestone, hard maximum supply, remaining
issuance, and final subsidy height. Public reports must not label scheduled issuance as circulating supply
when those values are not actually equivalent.

Wallet fee controls should also present the distinction between the required
floor and the optional extra tip. A sender should understand that:

- the minimum valid fee is consensus-enforced
- higher fee above that floor is discretionary
- miners are free to prefer higher-fee transactions during congestion
- extra fee and size policy does not replace fee priority

### 13.11. Final Policy Statement

"Atho uses a zero-emission genesis anchor at height `0`, begins ordinary miner
subsidy at height `1`, pays `8`, `4`, `2`, `1`, `0.5`, `0.25`, and `0.125` ATHO
across seven `1,000,000`-block eras, then pays `0.0625 ATHO` forever from height
`7,000,001`. Atho calls the exact `15,875,000 ATHO` finite-era milestone its
`15.875 million ATHO` soft cap. Atho has no premine, no hard
maximum supply, 8 decimal places, and a required non-coinbase fee floor of
`max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)`, optional additional miner tip above that floor, and
deterministic fee and size policy sender friction. The emission model is designed to provide
predictable finite-era issuance, a clear soft-cap and tail-activation
milestone, and a long
miner-security baseline through permanent tail emission."

## 14. Mempool Design

The mempool is the staging area for policy-valid transactions that have not yet been mined into a block. In Atho, the mempool should never become an alternate consensus system. Its job is narrower:

- reject malformed or consensus-incompatible transactions before they waste miner or relay resources
- track pending conflicts
- expose a validated pending set for block template construction
- provide useful status information to local tooling and API surfaces

The mempool should be stricter than “accept anything that might later work.” Loose pending-state logic creates relay noise, miner waste, and confusing wallet behavior.

The current node configuration gives the mempool explicit bounded limits: the default cap is `50,000` transactions and `64 MiB` of transaction vbytes, with operator overrides clamped into a bounded range. Mining views revalidate entries against current UTXO state instead of blindly trusting cached admission results.

### 14.1. Mempool Admission Flow

An incoming transaction must pass decode, canonical structure, version rules, size policy, dust rules, fee and size policy checks, witness shape checks, UTXO availability checks, profile-specific verification, and local conflict tracking before it is admitted.

## 15. Consensus Validation

Consensus validation is where Atho becomes a blockchain rather than just a messaging system. The network does not accept data because a miner produced it, a wallet broadcast it, or an API submitted it. The network accepts data because the local node can prove it is valid under canonical rules.

Transaction validation and block validation are related but distinct. Transaction validation checks canonical structure, ownership, spendability, optional tip accounting, fee and size policy, and witness correctness. Block validation adds header rules, proof-of-work, coinbase correctness, duplicate-spend detection, commitment verification, and atomic state transition requirements.

Table 10 lists representative invalid cases that must continue to fail identically across node, mempool, mining, and API entry points.

| Invalid Case | Rejection Surface | Why It Is Consensus-Critical |
|---|---|---|
| Wrong-network block or transaction | Header/network checks and address decode paths | Prevents cross-network acceptance and replay. |
| Legacy or noncanonical lock format | Output lock parsing and UTXO ownership validation | Prevents ambiguous or anyone-can-spend behavior. |
| Malformed witness, public key, or signature | Witness parser and profile-specific verification | Prevents unauthorized spends and parser ambiguity. |
| Duplicate inputs or duplicate spends | Transaction and block contextual validation | Prevents explicit double spends. |
| Overpaid coinbase | Block monetary validation | Preserves deterministic issuance. |
| Wrong transaction or block version | Version checks against active ruleset | Prevents unactivated rule paths from entering validation. |
| Bad merkle or witness commitment root | Block commitment verification | Prevents tampering with the transaction set or witness set. |
| Oversized block or transaction | Size and weight limits | Preserves resource bounds and deterministic relay/validation rules. |

### 15.1. Block Validation Pipeline

The validation order should reject cheap failures first: malformed bytes, wrong network, bad header structure, oversized objects, coinbase violations, missing UTXOs, malformed witnesses, incorrect signatures, overpaid subsidy, and bad commitments. Expensive work should occur only after cheap structural rejection paths are exhausted.

### 15.2. Validation Pipeline and Parallel Work Distribution

The current codebase already contains room for safe parallelism in independent signature verification and block-level work distribution. Parallel verification is valuable only if it remains deterministic and does not alter final state-application order. Structural checks and UTXO batch reads can prepare work in parallel, but final chainstate mutation must remain authoritative and ordered.

### 15.3. Authorization, Duplicate Identity, and Accounting Flow

The shared contextual transaction path is used by mempool admission and block
validation. It resolves every input, checks duplicate references and checked
amount sums, reconstructs every signer digest, verifies exact canonical
profile-specific key/signature encodings, and requires complete signer coverage before returning a
fee. No alternate minimum-fee path is permitted to skip authorization.

```text
canonical transaction bytes
          |
          v
structure / version / size / dust / fee and size policy
          |
          v
resolve every outpoint -> reject missing, immature, or duplicated input
          |
          v
checked sum(inputs) and checked sum(outputs)
          |
          v
parse canonical grouped witness
          |
          v
exact profile lengths + canonical backend rules
          |
          v
rebuild digest for each covered input group and verify signature
          |
          v
all inputs covered exactly once? -> derive fee -> enforce fee floor
```

At block scope, the transaction identifier set is checked before UTXO mutation.
The coinbase identifier is made height-specific through the exact `lock_time`
commitment, and live outpoint insertion is preflighted before writes. Disconnect
uses recorded undo state, preserving the invariant that connect followed by
disconnect restores the prior usable-output set.

Merkle and witness-root construction also reports mutation metadata without
changing the root bytes. Equal real siblings at any tree level fail validation;
the synthetic duplicate used only to pad an ordinary odd layer does not. Sync
requires matching roots, unique txids, and non-mutated trees before an invalid
body may mark its header hash invalid.

```text
candidate block
  -> exactly one coinbase at index 0
  -> coinbase lock_time == exact block height
  -> all txids unique and all spent outpoints unique
  -> validate every spend and checked amount transition
  -> coinbase total == scheduled subsidy + validated fees
  -> atomically apply UTXO batch and persist undo
```

### 15.4. Bitcoin-Inspired Hardening, Atho-Native Rules

The historical Bitcoin improvement documents used during this review are design references,
not wire-format claims. Atho keeps its own SHA3, Falcon, witness, transaction,
header, and activation structures.

| Reference principle | Atho implementation |
|---|---|
| BIP 30 duplicate transaction safety | Duplicate block txids fail, live outpoints cannot be replaced, and archive recovery is keyed by block plus transaction index. |
| BIP 34 coinbase uniqueness | Canonical coinbase `lock_time` equals the exact `u32` block height. |
| BIP 66 canonical signatures | Each profile requires exact key/signature lengths and its own verification rules. Falcon additionally checks its canonical padded encoding; Hash verifies the exact FIPS 205 signature structure. |
| BIP 147 malleability closure | Atho has no Bitcoin script dummy value; canonical grouped witnesses require complete input coverage and are committed through the header witness root. |
| BIP 9 upgrade safety | A validated fixed-height schedule is used; no miner-signaled state machine is active. |
| BIP 130 direct header relay | Bounded header responses and compact tip announcements carry headers; branch-context validation precedes body download. Atho does not claim Bitcoin `sendheaders` wire negotiation. |
| BIP 144 witness services | Full-block and witness services are mandatory, and stripped bodies cannot match the witness commitment. |
| BIP 152 compact relay | Header-keyed full-identity short IDs, collision-safe lookup, exact missing indexes, and full-block fallback. |

## 16. Network Layer

A mainnet-only genesis inscription carries the complete Genull quotation as
coinbase output index `1`, with value `0` and script bytes
`0x6a 0x4d || u16_le(message_utf8_length) || message_utf8`. The message contains
literal curly quotation marks and an em-dash attribution, double-LF paragraph
breaks, no BOM and no trailing newline. The canonical wording is
`MAINNET_GENESIS_MESSAGE` in `crates/atho-core/src/genesis.rs`; the readable text
and reproduction instructions are in `docs/mainnet-genesis.md`.

The inscription changes the coinbase txid, both transaction commitment roots,
the mainnet genesis nonce and the mainnet block hash. It does not change the
header format, founder-hash constants, existing reward output, timestamp,
initial target or emission schedule. Exact full-block comparison pins mainnet
height zero. The data output is excluded from both memory and persistent UTXO
transitions, including undo handling. This is not general OP_RETURN/script
support: no later block or other network gains a data-output allowance. A
mainnet anchor change also changes genesis-bound display typo checks; native
address encoding is unchanged. Existing mainnet chain data is incompatible.

Atho exposes separate network identities for `mainnet`, `testnet`, `regnet`, and `prunetest`. Each has its own consensus ID, genesis anchor, visible address prefix, port set, and P2P magic values. This matters because network isolation is not a convenience feature. It prevents one network’s artifacts from being accepted as another network’s truth.

The founder-hash metadata is fixed across all supported network anchors. The active founder hashes are `3582d92eff98ba5e575ae721ced2b32bf7bea4628971d339dc189fde10716a40b91a67f8eb300894eaebb921754cdd86` for SHA3-384 and `c93086ce58c4a64ef15672b00836eca94d14ea3810a584360fb11e11f065d5949aa1307f9315bce31316c820e6f58f0dace98f48111e6538a3d7a231e58e51bf` for SHA3-512. The current mainnet, testnet, regnet, and prunetest genesis anchors preserve those values.

The anchors below identify the Launch V1 networks. Their UTC header timestamps are `2026-12-26T03:41:44Z` for mainnet, `2026-11-30T04:26:10Z` for testnet, `2026-09-21T05:53:51Z` for regnet, and `2026-09-21T05:53:52Z` for prunetest. Replacing any anchor creates a different network, while any incompatible consensus reset requires fresh chain data.

| Network | Genesis Hash | Coinbase Txid / Merkle Root | Nonce |
|---|---|---|---:|
| mainnet | `000049dbe2985cfffd77f44f96633536f97b2c7a8b125664dd2be4a9e96dfe21651222880fe5d5c45402084c066072a7` | `92ed27be9c4c28c99aff9ba520cee93ca2cbb54c8596785cc42de8309fbdad6c0dddaafd60267fa05525ab2126f13a91` | 208,198 |
| testnet | `00006f7abea3c676bff95b632e00dc0c4a4a2d1ba9339e54b288b650ffcd4cbec7ea46c09ec3331c35070eede5750786` | `f23371783690707630edd50d3f87be1a26b7c7a198e8250cf30f381bc56716310bac2e7169c59dc2602fd5064fced60e` | 118,174 |
| regnet | `0000f3cc3368e2413e8428680d352a6809787afeea952b07c631c6cd6e3049ca64b873918e2a6d3324a8a15f724b5823` | `f23371783690707630edd50d3f87be1a26b7c7a198e8250cf30f381bc56716310bac2e7169c59dc2602fd5064fced60e` | 82,319 |
| prunetest | `0000098d6a6791a96a2506fc09c8cc7eb7c53583a00430f9af3a606174c7c225455ffb94b14f5c3c41d3f9b67d5c9317` | `f23371783690707630edd50d3f87be1a26b7c7a198e8250cf30f381bc56716310bac2e7169c59dc2602fd5064fced60e` | 4,116 |

Mainnet and the reset testnet use target `00007fff...ffff`, exactly half the
minimum target. Their genesis anchors and first mineable blocks therefore
require approximately twice the expected work of the former public-network
launch profile.

The P2P layer is responsible for peer connections, version exchange, inventory relay, headers-first synchronization, block retrieval, and invalid-data rejection. It is not responsible for deciding consensus truth independently of the validation engine.

### 16.1. Node Sync and Block Propagation Flow

Headers-first synchronization allows a node to learn candidate chain shape before fetching full block payloads. After header exchange, the node requests blocks, validates them locally, persists accepted state, and only then advertises the new tip. Propagation should never outrun validation.

### 16.1.1. Encrypted P2P Transport, From Simple Picture to Implementation

The simplest way to understand the transport is this: before two Atho nodes talk
about blocks, transactions, addresses, tips, or wallet-relevant activity, they
first build a private tunnel for that one TCP connection. After the tunnel is
ready, the normal Atho messages travel through it. The tunnel does not decide
which blocks are valid. It only hides and authenticates the conversation while
the usual node validation rules remain in charge.

For a non-engineer, the connection behaves like this:

```text
two nodes meet
  -> they agree on fresh one-time secrets
  -> they turn those secrets into a locked tunnel
  -> they send ordinary Atho messages inside the tunnel
  -> each node still checks every block and transaction by itself
```

For an operator, the important rule is that this happens automatically. Public
V1 nodes require the encrypted transport by default. Users do not pick keys,
copy certificates, or change wallet behavior. Local protocol debugging tools
can explicitly set `ATHO_P2P_TRANSPORT_ENCRYPTION=off` only on regnet; mainnet,
testnet, and prunetest ignore plaintext downgrade attempts and keep encryption
required.

For an engineer, the first packets on a new TCP connection are fixed-size
transport handshake messages rather than Atho `version` frames:

```text
Outbound node / initiator                         Inbound node / responder
--------------------------                        ------------------------
open TCP socket
generate X25519 ephemeral key
generate ML-KEM-768 keypair
generate random bytes

client hello:
  X25519 public key
  ML-KEM-768 public key
  client random
  transport version = 1  -----------------------> parse fixed client hello
                                                    reject wrong size/version
                                                    generate X25519 key
                                                    encapsulate to ML-KEM key
                                                    generate random bytes

                              <------------------  server hello:
                                                    X25519 public key
                                                    ML-KEM-768 ciphertext
                                                    server random
                                                    transport version = 1

decapsulate ML-KEM shared secret
compute X25519 shared secret                      compute X25519 shared secret
bind transcript to network ID and P2P magic       bind transcript to network ID and P2P magic
HKDF-SHA3-256 derives directional keys            HKDF-SHA3-256 derives same directional keys

encrypted Atho records begin                      encrypted Atho records begin
send peerauth inside tunnel  --------------------> verify initiator node identity
verify responder node identity <------------------ send peerauth inside tunnel
encrypted version/verack begins                   encrypted version/verack begins
```

Atho uses a hybrid handshake because the two halves protect different time
horizons. X25519 gives fast classical forward secrecy for today's systems.
ML-KEM-768 adds a NIST-standard post-quantum key-establishment component for
long-horizon confidentiality. The derived transport key depends on both shared
secrets and on the transcript. If either side uses a different network identity
or P2P magic, the resulting keys do not match and record authentication fails.

Each encrypted record carries one already-encoded Atho wire frame. The frame
format above the transport is unchanged: `NetworkMessage`, compact blocks,
inventory, headers, transactions, and block payload validation still decode the
same way after decryption. What changes is the bytes visible on the TCP wire.

```text
Atho message
  -> existing WireCodec frame
  -> record plaintext = frame_length || frame || bounded random padding
  -> ChaCha20-Poly1305 encrypts and authenticates the record
  -> encrypted length is masked with a per-direction length-mask key
  -> TCP sends masked_length || ciphertext
```

The encrypted `peerauth` message is the first Atho application payload inside
the tunnel. It carries the sender's public Falcon-512 node identity key, a
network-bound node fingerprint, the transport privacy feature set, rekey
thresholds, the tx-inventory batching setting, and a Falcon signature over the
transport transcript and role. This identity is not a wallet key and not a
consensus key. It is created automatically by the node, persisted under the
network data root, and used only to prove continuity for P2P connections.
To keep large peer waves from becoming a lock bottleneck, the node loads this
identity before accepting sockets, verifies remote `peerauth` signatures before
taking the main node-state write lock, and gives the encrypted identity-auth
phase a `30 s` timeout floor. The ordinary `version` / `verack` compatibility
checks still happen afterward and still enforce the normal network, genesis,
service-bit, height, work, and ruleset checks.

Long-lived sessions rotate directional record keys deterministically after
`1,000,000` records or `1,073,741,824` encrypted bytes per direction. The
receiver checks the same threshold before decoding the next encrypted record
header, so rekeying does not require an extra network round trip. Public
network tx inventory announcements also use a small encrypted batching window
to make first-seen timing less exact, while block, header, compact-block,
missing-transaction, validation, and mining-template paths remain immediate.

The receive side is designed to fail before wasting memory:

```text
read 4-byte masked encrypted length
  -> unmask using receive length key and record counter
  -> length below minimum? reject
  -> length above configured maximum? reject before allocation
  -> read ciphertext
  -> verify ChaCha20-Poly1305 tag with counter-bound AAD
  -> recover frame length
  -> padding exceeds bound or frame too large? reject
  -> decode ordinary Atho frame
  -> apply peer resource budget
  -> hand message to sync, mempool, or validation logic
```

This design reduces basic network fingerprinting. A passive observer should no
longer see plaintext command names, payload checksums, inventory contents, block
bytes, transaction bytes, or exact short-message lengths. The observer can
still see IP addresses, connection timing, traffic direction, approximate large
transfer sizes, and peer churn. Therefore this is transport privacy, not full
transaction anonymity and not a replacement for a future privacy relay layer.

The term "end-to-end" should be read carefully. Atho encrypts each direct P2P
connection from one node to the peer on the other side of that socket. When a
transaction or block relays across many peers, each hop has its own encrypted
tunnel and each receiving node decrypts, validates, and re-encrypts before
forwarding. That is the correct model for a fully validating peer-to-peer
network: privacy on the link, independent validation at every hop.

The current transport authenticates a permanent local node identity by default,
but Atho does not require peers to be pre-approved. Unknown node identities are
accepted and recorded, and changed identities are visible in diagnostics. This
improves continuity and active man-in-the-middle resistance for direct links
without turning public peering into a permissioned network. Atho's consensus
safety still does not depend on trusting transport peer identity; every block
and transaction remains locally validated.

### 16.2. Canonical Tip Extension and Competing Branch Handling

The current sync path distinguishes between one exact next-block context and every other branch candidate. That distinction matters because the adaptive vbyte limit is only well-defined for the block that directly extends the local canonical tip.

When a received block points to the current canonical tip, the node can apply the active adaptive vbyte limit immediately as an early envelope check before deeper contextual work. When a received block belongs to another branch, the node still enforces hard network, decode, raw-byte, vbyte, weight, and signature-work caps right away, but it buffers that block for later ancestry and accumulated-work comparison instead of judging the branch only by the local tip limit. This keeps fast rejection for malformed or impossible traffic without turning a local next-block budget into a universal branch-rejection rule.

```text
Canonical Tip Extension and Competing Branch Flow

  peer announces headers / block
              |
              v
  decode, network, and hard-cap checks pass?
      |
      +-- no  -> reject immediately
      |
      +-- yes
              |
              v
  previous hash == local canonical tip?
      |
      +-- yes
      |       |
      |       v
      |   apply current active adaptive vbyte limit
      |       |
      |       +-- exceeds limit -> reject tip extension
      |       |
      |       +-- within limit -> full validation -> new canonical tip
      |
      +-- no
              |
              v
  treat as competing branch candidate
              |
              v
  buffer block and re-evaluate later with ancestry,
  chainstate context, and accumulated work
```

### 16.3. Contextual Headers and Compact Block Recovery

A sync peer must advertise full-block, full-witness, and `NODE_PQC_TRANSPORT`
service capability.
Received header batches are bounded and staged atomically. Before any staged
header becomes a download candidate, the node checks continuity, exact height,
active version, network and founder anchors, live timestamp drift, median time
past, the exact next target derived from branch history, and SHA3-384
proof-of-work.

Timestamp validation deliberately separates deterministic consensus replay from
live-network policy. Every non-genesis block must be greater than the parent
chain's `11`-block median time past, beginning at block `1` on mainnet and on
every reset testnet. Full block validation, branch validation, header sync,
restart replay, and audited snapshot import enforce the same rule. Live P2P,
synchronization, and local submission paths independently reject or defer
blocks more than `30` minutes ahead of local time. Mining uses local wall time
or the MTP minimum and pauses when a lagging clock leaves no locally admissible
timestamp. Operators must keep clocks synchronized and preserve the live policy
across every block entry path. These bounds reduce timestamp leverage but do
not make block timestamps exact clocks or replace cumulative-work fork choice.

```text
encrypted transport -> version/verack -> require full-block + witness + NODE_PQC_TRANSPORT services
       |
       v
bounded header batch -> validate every header in branch context
       |
       +-- any failure -> reject the whole staged batch
       |
       v
cache validated headers -> schedule bodies
```

Compact relay uses a key derived from the announced canonical header and short
identifiers derived from full witness commitment identities. This means witness
or fee and size policy variants do not alias as the same relay object. A duplicated short ID
or mempool collision becomes an explicit missing transaction. Recovery accepts
only the exact ordered indexes requested and only from the originating compact
peer; an incomplete, malformed, cross-peer, or still ambiguous response is
rejected or triggers full-block download.

```text
compact block
  -> validate header and compact structure
  -> require coinbase prefilled at index 0
  -> map unique header-keyed short IDs from mempool
  -> request every missing or collided index
  -> require exact ordered blocktxn response
  -> recompute merkle root and witness root
  -> same authoritative full-block validation

any reconstruction ambiguity or commitment mismatch -> request full block
```

A malformed or commitment-ambiguous body cannot poison an independently valid
header hash. If roots do not match, txids repeat, or equal real tree siblings
are detected, the peer is penalized, the hash is retried from another peer,
and the work is requeued without adding that hash to the permanent invalid set.
This prevents a peer from attaching corrupt transaction data to a known header
and suppressing later download of the genuine block.

The body downloader adapts bounded per-peer windows from observed throughput,
latency, delivery progress, and failures. Healthy peers receive more work;
timeouts, invalid responses, disconnects, and `notfound` replies reduce or
requeue assignments without losing chain order. Archive nodes advertise
`NODE_NETWORK`, while pruning-mode nodes advertise `NODE_NETWORK_LIMITED` and
remain eligible for recent blocks. Historical assignments require peers that
claim full-history service.

When both peers advertise support, mempool reconciliation uses a fresh salt and
sorted 64-bit transaction fingerprints to exchange only set differences.
Duplicate or unsorted sets are rejected and ordinary inventory remains the
fallback. Negotiated Zstandard compression is bounded to suitable non-block
messages and enforces declared decompressed size plus a `128:1` expansion limit
before allocation. Falcon-heavy whole blocks are not compressed by default.
Compact-relay success is tracked per peer; repeated poor overlap switches that
peer to immediate full-block fallback.

### 16.4. Runtime Resource and Topology Policy

Network resource controls are local transport policy rather than consensus.
Each connection has bounded byte, message, transaction, header, and
expensive-request accounting. Outbound delivery is bounded and prioritizes
handshake, keepalive, headers, and block recovery over transaction relay.
Decoded messages enter a bounded dispatcher before serialized node-state
validation, preserving deterministic chainstate mutation while limiting queued
work.

Outbound selection persists recent healthy anchors and periodically opens one
temporary feeler connection to a non-anchor candidate. Candidate ordering seeks
IPv4, IPv6, DNS-family, subnet, and address-source diversity when those options
exist. Peer quality separately records useful blocks, headers, transactions,
invalid responses, stalls, resource violations, queue drops, and validation
latency. A peer is not rewarded merely for producing high traffic volume.

Connection availability is not treated as protocol misconduct. DNS failure,
route loss, timeout, reset, idle-session replacement, and handshake I/O failure
receive bounded reconnect backoff without lowering peer quality or adding a ban
score. A successful authenticated handshake clears availability-only backoff
without increasing protocol quality. Malformed frames, invalid cryptographic
records or remote identity proofs, protocol violations, and resource abuse
retain their penalties. Ready sessions tolerate 90 seconds of inbound silence,
which prevents brief local route or VPN changes from churning every peer at
once.

### 16.5. Bootstrap Resilience and Operator Error Containment

Public discovery must not depend on one user-entered endpoint. A manual peer
may point to a dynamic home address, an expired port-forwarding allocation, a
private VPN address, or a machine that is temporarily offline. Treating that
single value as the entire discovery configuration can strand an otherwise
healthy node at height zero even when public bootstrap infrastructure is
available.

Atho therefore treats `ATHO_P2P_PEERS`, `peers=`, and repeated `--peer`
arguments as priority startup targets. It tries those endpoints first, then
retains independently configured DNS seeds, built-in network DNS seeds, and
static bootstrap peers as fallback sources. Duplicate targets are removed
without changing first-seen priority. An unreachable manual peer receives
availability backoff and does not suppress the remaining discovery sources.

Strict isolation remains possible, but it is explicit. `--peer-only`,
`peeronly=1`, or `ATHO_P2P_PEER_ONLY=1` disables every discovery fallback and
uses only the operator's manual peer list. The desktop client labels this as an
isolated mode rather than an ordinary connection preference. This distinction
reduces the chance that a small operator accidentally converts one stale VPN
or tunnel address into a total network outage while preserving a deliberate
fixed-topology option for controlled deployments.

This behavior repairs discovery availability; it does not weaken peer
authentication or consensus. Every fallback peer must still complete the
encrypted transport, node-identity, network, genesis, service, version, and
ruleset checks, and every received block and transaction remains locally
validated.

### 16.6. Peer-Verified Public Endpoint Migration

Endpoint advertisement is separate from listening. The default `off` mode lets
wallet, desktop, and private nodes make outbound connections without publishing
a home address. `explicit` mode publishes an operator-configured static IP or
DNS endpoint. `auto` mode supports deliberately public dynamic-IP nodes.

Automatic candidates from an interface or PCP/NAT-PMP mapping are quarantined
until at least three authenticated peers across at least two network ranges
agree on the observed endpoint and successful connect-back challenges arrive
from at least two ranges. The node then signs an announcement over its
persistent node identity, endpoint, monotonic sequence, creation time, and
expiration. Announcements are bounded, short-lived, periodically re-verified,
and relayed only between peers negotiating `NODE_ENDPOINT_MIGRATION`. A newer
valid identity-bound sequence replaces and retires the prior endpoint. No
single peer can force a false migration, and older peers remain compatible by
continuing ordinary P2P operation without the optional messages.

### 16.7. DNS Seeding, Port Mapping, and Reachability

`atho-seeder` is an independent discovery service, not a consensus authority.
It crawls candidate endpoints, completes the real encrypted Atho handshake,
checks network, genesis, service, and version compatibility, and publishes
recently reachable public IP addresses through bounded DNS A and AAAA answers.
A normal node treats every answer as an untrusted connection hint and repeats
the complete handshake and local validation. Independent seed operators,
static bootstrap addresses, previously useful peers, and manual targets avoid
placing initial discovery under one service or organization.

Outbound connectivity is sufficient for synchronization, transaction relay,
and mining. Inbound reachability additionally lets a node serve as a public
endpoint. Atho can request PCP or NAT-PMP mapping only when the operator opts
in; it does not automatically expose RPC or HTTP services. A router-reported
mapping is merely a candidate because carrier-grade NAT, double NAT, host
firewalls, and provider firewalls can still prevent inbound connections. The
node advertises an automatically discovered endpoint only after the
multi-observer and connect-back checks in Section 16.6 succeed. An external
mapped port may differ from the local listener port and must be announced as
the verified external endpoint.

DNS seeding, mapping, observation, and signed endpoint migration improve
availability, but none can make an unreachable node reachable by declaration.
The operational procedures and current status fields are maintained in
`docs/dns-seeder.md` and `docs/network-connectivity.md`.

## 17. Storage Layer

The current storage model is hybrid. Canonical raw block bytes are first written
to flat block data files, while LMDB stores indexed metadata, headers, chainwork,
UTXO state, chain metadata, body indexes, and witness-free rollback records.
This mirrors a practical separation of concerns:

- flat files are efficient for retained canonical payload storage
- LMDB is efficient for current indexed state and metadata lookups

Storage remains consensus-adjacent because partial or unsafe commits would create false local chain truth. Accepted blocks must therefore update state durably and coherently.

### 17.1. Hybrid Storage Commit Model

After a block is validated, the node serializes canonical block bytes, appends them to the active flat block archive or rotates to the next file, records file offsets, and then performs an LMDB-backed write transaction for metadata, indexes, and UTXO changes. The important design property is not the file layout by itself; it is that accepted local truth remains reconstructable and queryable without redefining consensus.

### 17.2. Pruned and Archive Operation

Default operation is pruned. Once the tip is at least `500,000` blocks beyond a
body and retained raw data exceeds the configured target, the node can delete
fully eligible flat files. In the same operation it marks their metadata as
pruned and deletes block membership, per-block transaction archives,
collision-safe txid aliases, witnesses, and expired undo. It does not delete the
canonical header, height mapping, accumulated chainwork, current UTXO set,
adaptive block-limit state, or finalized-chain identity. Because files are the
deletion unit, an eligible body can remain until every block in its flat file is
also eligible.

The rollback window and finality rule share the hard-coded `500,000`-block
boundary. Reorganizations whose fork depth is exactly `500,000` remain valid;
one block deeper is rejected. Witness-free undo records and retained bodies
cover that rollback window, including after restart and snapshot import. The
node therefore does not need old finalized bodies to validate new blocks or
reverse any suffix it is willing to accept. Historical bodies were fully
validated before pruning; a pruned restart trusts the atomically persisted LMDB
chainstate rather than pretending it can replay data that no longer exists.

The policy and focused tests establish the exact boundary and retained-data
invariant. They do not constitute a full 500,000-block branch-switch benchmark.
Release qualification includes populated-history measurements of memory, disk
I/O, restart behavior, and convergence on release-class hardware.

At the 35-second target cadence, the protected body and undo window spans about
434 days. The default 2 GiB prune target controls deletion only after files are
eligible and is not a disk cap. Sustained full blocks imply roughly 1.6 TB near
the 1,000,000-vbyte launch limit, roughly 3.2 TB near the eventual
3,000,000-vbyte limit for representative Falcon payments, and up to about 6 TB
at the explicit 12 MB raw ceiling, before database and operating headroom.

Pruning is indexed per flat file. The LMDB transaction that removes body and
undo indexes also records the file in a pending-deletion journal before the
filesystem unlink. A crash or transient permission error therefore leaves an
explicit degraded state that is retried on the next pass and at startup rather
than an invisible orphan. RPC and HTTP status expose indexed retained raw bytes,
cumulative reclaimed bytes and block count, pending files, last success, and
the last error. A pending file can continue consuming physical disk after its
bytes leave the indexed retained-byte counter.

The 500,000-block boundary raises the work and time required for a recoverable
private fork, but it is not economic or cryptographic finality. Both public and
private branches remain subject to the exact per-height target rules, and fork
choice remains accumulated chainwork. Sustained majority hashpower can still
reverse transactions inside the accepted window. A partition lasting beyond
the hard boundary can require explicit operator recovery because independently
valid nodes may refuse each other's deeper branch.

Before a branch switch, the node persists a fail-closed reorg intent marker.
It disconnects the old suffix through deterministic undo, connects the
higher-work branch, revalidates the existing mempool, restores eligible
disconnected parent/child packages in dependency order, and recursively marks
descendants displaced by a winning-branch double spend. Completion atomically
persists the bounded LMDB reorg event and its sequenced disconnect/connect
change-feed batch while deleting the marker. A crash before completion therefore
survives restart as an incomplete journal and settlement remains unsafe until
canonical state is rescanned.

Each accepted event identifies the fork, old and new tips and chainwork,
connected and disconnected blocks, and whether every retained disconnected
transaction was confirmed on the winner, restored to the mempool, conflicted,
inactive, or a removed coinbase. Wallet history overlays those events to expose
`Pending`, `Confirmed`, `Reorged`, and `Conflicted` states after restart.
Depth-2-or-greater events expose an automated-settlement pause through RPC and
HTTP until the winning tip gains 20 blocks and an operator persistently
acknowledges review. The 4,096-entry chain/mempool feed reports a cursor gap or
broken tip path as a rescan requirement, replays former tips through explicit
disconnect/connect events, and emits a mempool reset after process restart.
This is integration policy, not a consensus fork rule, and Atho does not impose
a shallow 6- or 20-block hard reorg cutoff.

The node also persists a separate bounded advisory evidence ledger for complete
competing branch bodies, fully validated mempool conflicts, signed independent
observer reports, and pool partial-work receipts. An optional fast-settlement
policy combines that evidence with peer network groups, measured propagation
p99 and tip stability, estimated hashrate, coinbase-destination concentration,
and recent reorg state. It is disabled by default, fails closed, leaves the
six-confirmation wallet threshold unchanged, and always reports that it is not
consensus finality. Equal-work handling is consensus-facing fork choice; the
assurance decision and all observer or pool evidence remain local policy.

Operators who need historical body serving, a complete explorer archive, or
full snapshot production enable archive mode with `archive=1`,
`ATHO_ARCHIVE_MODE=1`, or `athod --archive`. Archive mode bypasses body pruning
but does not change consensus. A pruned node can consume a validated full
snapshot and continue normal validation; producing a genesis-to-tip body
snapshot requires an archive node because deleted bodies cannot be recreated
from headers and UTXOs.

## 18. Wallet Architecture

Atho wallets derive keys, build addresses, select UTXOs, estimate optional tips, create change, sign transaction witnesses, and track balances relative to node-reported state. Wallet code should be conservative: it should never create transactions that consensus rejects under normal conditions when all necessary local data is available.

The live repository also separates wallet responsibilities from node responsibilities. The wallet owns keys and local intent. The node owns validation, relay, mempool policy, and block acceptance.

### 18.1. Wallet-to-Node Interaction

The normal wallet flow begins with mnemonic or seed material, derives local
keys and receive/change addresses for the wallet profile, builds a candidate
transaction, signs it with Lattice Falcon-512 or Hash SLH-DSA-SHAKE-128s, submits it
to the local node or API surface, and then listens for status updates, balance
changes, and confirmation depth through validated node state.

Wallet activity reports `Pending`, `Confirmed`, `Reorged`, and `Conflicted`
states together with canonical confirmation count, required settlement depth,
eligibility, quarantine state, and a machine-readable quarantine reason. The
default ordinary settlement threshold is six confirmations; coinbase requires
100. A transaction touched by a reorg must earn the required confirmations
again on the winning branch. The wallet display is conservative, while
consensus still permits a normal canonical output to be spent after one
confirmation.
Received activity can additionally show advisory fast-assurance eligibility
and its first blocker. That field never replaces the normal confirmation and
quarantine fields.

### 18.2. Offline Signing and PSAT

Atho also supports a versioned partially signed Atho transaction (PSAT) path for cold wallets, companies, and hardware signers. The online coordinator discovers current UTXOs, applies the normal fee and transaction-size planner, reserves change, and exports an unsigned transaction file. The final PSAT V1 includes the complete previous transaction for every input. The offline signer hashes each previous transaction, verifies the referenced output value and locking script, derives the real input total and fee independently, and then validates the network, genesis, reference height, active ruleset, outputs, and existing Falcon signature groups before approval. Experimental prelaunch PSAT formats are rejected when their version or authenticated-prevout shape differs. Signing adds only public keys, signatures, and input mappings; mnemonic, seed, secret keys, and wallet passwords never enter the PSAT file.

The signed PSAT returns to an online coordinator, which validates it again, constructs the canonical witness, checks the final serialized-byte fee, and submits it to the node. Oversized single-recipient payments use the existing split planner and become a numbered set of independent PSAT files. Every part must be reviewed, signed, and broadcast, and partial confirmation remains possible.

The desktop `--offline` mode creates no node backend and performs no RPC polling. The headless offline gate similarly rejects commands that can contact RPC while allowing local PSAT inspection, signing, combining, and finalization. This protects keys from Atho network activity but cannot disable operating-system networking or protect a compromised host. PSAT is a key-isolation and approval mechanism, not transaction anonymity: public addresses, amounts, balances, and transaction graphs remain visible on the Atho ledger.

The hardware-signer protocol wraps a validated PSAT V1 in a checksummed `.ahwr` request whose domain-separated SHA3-256 identifier commits to the complete file. The signer returns a `.ahws` response bound to that request identifier and the exact transaction ID displayed for approval. USB files are the baseline transport; indexed, individually checksummed QR frames support optical transfer and can be reassembled in any arrival order while rejecting duplicates or gaps. PSAT and hardware artifacts use exclusive, no-overwrite publication and durable file synchronization; Unix builds additionally synchronize the containing directory and apply owner-read-only permissions. Signature creation and combining stage and revalidate the complete result before changing the in-memory PSAT. The reference signer requires offline mode and exact transaction-ID approval before producing profile-specific signatures.

### 18.3. Bounded Coin Selection and Transaction Construction

The automatic wallet selector is deterministic and bounded. It considers every
single coin, same-address prefixes, regular and coinbase pools independently,
a capped subset of 15 candidates nearest the payment target, and a
largest-first fallback. Viable plans are compared by input count, whether they
mix coinbase with regular funds, signer/address-group count, change creation,
fee, and change waste. This makes single-input and same-address plans common,
finds useful exact/no-change combinations, and prevents selection work from
growing exponentially with the complete wallet UTXO count. Manual coin control
remains strict: the builder receives exactly the selected outpoints and does
not append unrelated coins.

Large-transaction preview and construction avoid materializing dummy Falcon
witnesses or complete placeholder transactions. The wallet calculates
canonical base, witness, raw, and virtual sizes from the proposed shape,
resolves ownership and signer groups once, caches change scripts, converges the
fee, and allocates the final transaction after the plan is stable. Batch
planning mutates a bounded trial list in place rather than cloning its growing
prefix. Regression tests compare direct size accounting with canonical
`Transaction` objects. These are wallet runtime and policy improvements; they
do not change canonical bytes, signatures, fee validation, standard
limits, or node consensus validation.

### 18.4. Recovery, Backups, and Message Signing

Wallet recovery begins with the mnemonic or seed and the correct network, not
with a copy of public chainstate. Receive and change indexes are discovered
through a bounded scan window that operators can extend when restored wallet
history exceeds the default range. A chain database may be deleted and
resynchronized without deleting wallet data, but deleting an unbacked-up
wallet, mnemonic, or passphrase is irreversible. Backups must be encrypted,
tested on a separate system, and stored independently of the computer running
the wallet. A recovery exercise is complete only after derived addresses and
balances match validated chain history.

Atho message signatures are separate from transaction signatures. A wallet
can produce a versioned proof containing the network, address, profile-specific public
key, exact message bytes, and a signature under the
`ATHO_MESSAGE_SIGN_V1` domain. Verification checks the address checksum and
network, derives the profile-typed address lock from the supplied public key, and
verifies the exact message. Such a proof demonstrates control of an address;
it does not transfer funds, reserve a UTXO, authenticate every statement made
by the signer, or become valid transaction authorization. Private-key message
signing remains local and is not exposed through the public HTTP API.
Both Lattice and Hash use the same desktop/headless Sign and Verify workflow;
verification dispatches from the validated address. One mnemonic and exact seed
passphrase can restore both independent branches. Default recovery enables both;
single-profile recovery enables only the selected branch. Encrypted backups
preserve the saved scope and the enabled branches' labels, issued-index
high-water marks, and reservations. A phrase alone cannot identify its original
scope or verify that a seed passphrase was typed correctly.

## 19. Wallet-Level Privacy and Linkability Reduction

Atho's privacy posture is deliberately wallet-level and transparent-chain aware. The current repository does not implement hidden amounts, hidden receivers, ring signatures, stealth-address scanning, shielded notes, confidential transactions, transaction mixing, Tor routing, Dandelion relay, or a consensus privacy pool. Atho is a public UTXO network: transaction inputs, transaction outputs, output amounts, txids, block placement, coinbase rewards, and the movement of spendable outputs remain visible to a normal full node and to any public explorer built on validated chain data. That fact is not a weakness to hide in the specification. It is the boundary that makes the implemented privacy features understandable and honest.

The current wallet improves user privacy in a narrower but still meaningful way: it reduces avoidable address reuse, makes fresh receive and change addresses cheap, separates receive and change derivation paths, lets the wallet split change into several HD change outputs, supports multiple recipient outputs in one transaction, accepts lower-level requests built from selected UTXOs, tracks unused and used wallet addresses, keeps wallet signing local, encrypts wallet datafiles by default in normal UI flows, and can rotate mining rewards to fresh receive addresses. These tools do not make a transparent transaction anonymous. They make the wallet less likely to expose a single static address as the user's long-term identity and give advanced users practical controls for managing UTXO shape within a public ledger.

The most important distinction is between privacy and unlinkability. Privacy is the broad goal of limiting what other people can learn. Linkability is a narrower chain-analysis question: can an observer infer that two outputs, two addresses, two receives, or two spends belong to the same wallet or actor? Atho cannot prevent every link. It can prevent unnecessary links that come from using one address forever, sending all change back to a reused public destination, mining every reward to a single payout address, or immediately combining unrelated UTXOs without user awareness. In this paper, "privacy improvement" means linkability reduction and local secret protection, not mathematical anonymity.

The current wallet privacy design has four layers:

- address hygiene: deterministic HD receive and change branches, a large prefilled keypool, address labels, visible receive indexes, unused/used address pool filters, and payment-request address generation
- transaction-shape controls: multiple recipients, custom or wallet-managed change, split change across multiple HD change outputs, tip-in-total handling, dust avoidance, and transaction-size checks
- spend safety: local UTXO scanning, mempool-reserved-input exclusion, wallet confirmation policy, coinbase maturity awareness, grouped profile-specific signing, and fee validation stamping
- local operational protection: mnemonic and seed redaction in debug output, zeroizing seed material, password-backed AES-256-GCM wallet files, owner-only file permissions on Unix, local RPC defaults, and opt-in administrative/wallet API surfaces

The Wallet Privacy Boundary diagram separates implemented wallet behavior from facts that remain public because Atho is a transparent UTXO ledger.

```text
Wallet Privacy Boundary

  Implemented in the wallet                        Still public on the chain
  ---------------------------------                -------------------------

  mnemonic/seed stays local                        txid and block height
  HD receive branch                                input outpoints
  HD change branch                                 output amounts
  fresh receive requests                           output locking scripts
  used/unused address tracking                     coinbase outputs
  wallet-managed change                            transaction graph
  optional split change                            later common-input links
  local profile-specific signing
  encrypted .datafile
  coinbase address rotation
```

### 19.1. Threat Model for the Current Wallet Privacy Tools

The current privacy tools are intended to help against ordinary passive graph observation and local secret exposure. A passive graph observer watches blocks, transactions, UTXOs, addresses, and amounts. That observer can see when two inputs are spent together. It can see when a transaction creates one payment-sized output and one change-looking output. It can see every coinbase payout and every later spend of that payout. It can sort addresses by reuse and identify addresses that receive many unrelated payments. The wallet cannot erase those facts, but it can reduce the number of obvious, self-inflicted signals.

A local secret exposure adversary is different. That adversary tries to steal the wallet seed, mnemonic phrase, password, datafile contents, or locally cached private material. The repository addresses that risk through encrypted wallet persistence, zeroizing secret wrappers, debug redaction, owner-only wallet file permissions on Unix, and UI/runtime defaults that treat encryption as the normal wallet mode. These controls protect wallet material at rest and during routine operation, but they cannot protect a seed once the user exports it insecurely, types it into another program, stores screenshots, or runs the wallet on a compromised operating system.

A network observer is different again. If a transaction is first announced from the user's node, a peer or network monitor may infer that the user originated it. The current codebase encrypts P2P links, authenticates node identity continuity, and applies a small encrypted batching window before public-network transaction inventory relay. That improves basic network privacy, but it is not a transaction-origin anonymity layer. There is no committed anonymity network, stem/fluff relay, Tor-only mode, or consensus privacy pool. The wallet improves address and UTXO hygiene, while the node reduces passive wire exposure and exact first-seen timing without hiding the public transaction graph.

A remote API operator is also relevant. The desktop wallet is designed around a local node, and local scanning keeps wallet decisions close to the user. However, if a user connects wallet tooling to a remote RPC/API endpoint, that remote service can learn more about the wallet's interests. In particular, wallet activity lookups submit wallet address data to the connected service. Local-node use avoids that third-party disclosure. This is a user-operation boundary, not a consensus boundary.

Table-style summary of the current privacy posture:

| Privacy Area | Implemented Behavior | What It Does Not Hide |
|---|---|---|
| Address reuse | Fresh HD receive and change addresses are easy to generate and track. | Reusing a digest still links all payments to that digest. |
| Change handling | Change can go to wallet change addresses, a custom address, or multiple split change outputs. | Observers still see the transaction that created the change. |
| UTXO shape | The builder can spend selected UTXOs, and the desktop GUI exposes manual coin control with labels, freeze flags, smart selectors, and merge warnings. | Manual selection does not hide inputs, amounts, or transaction graph history. |
| Mining rewards | The desktop wallet can rotate coinbase rewards to fresh receive addresses after accepted blocks. | Spending those rewards together later can re-link them. |
| Local secrets | Mnemonics, seeds, and datafiles receive local protections. | Compromised hosts, insecure exports, and plaintext wallets remain risks. |
| Network origin | Local node operation avoids outsourcing wallet state to a third-party wallet service. | Transaction broadcast origin is not hidden by a special relay protocol. |
| Amount privacy | None at consensus level. Amounts remain public integer atoms. | All output values are visible. |

### 19.2. HD Wallet Structure, Receive Paths, and Change Paths

Atho wallets are deterministic HD wallets in the practical sense used by the current codebase: one seed can reproduce a sequence of receive and change addresses. The implementation is intentionally simple. A wallet is created either from a mnemonic phrase plus optional mnemonic passphrase, or from a raw `WalletSeed`. Desktop and headless creation obtain the exact 128-, 256-, or 512-bit mnemonic entropy directly from the operating-system CSPRNG through `getrandom`, fail closed if entropy is unavailable, and keep the temporary entropy in zeroizing memory. There is no clock, process-ID, UI-event, or application-PRNG fallback. Mnemonic-derived wallets compute a 64-byte root seed with PBKDF2-HMAC-SHA512 under the `atho-mnemonic-v1` scheme and `600,000` iterations. The wallet then hashes that root seed with SHA3-256 to obtain the 32-byte wallet seed used by the HD wallet object. The default mnemonic length is 24 words, while the mnemonic module supports 12-, 24-, and 48-word phrase lengths with checksum validation. Both profiles accept 12, 24, or 48 words. These controls depend on the operating system and hardware correctly implementing their entropy source; an offline mode alone is not an entropy source.

The HD path structure currently contains an account number, an address kind, and an index. The active account value is `0`. The address kind is either `Receive` or `Change`. Receive and change counters advance independently. That matters for privacy because change addresses do not have to reuse the same visible addresses that users hand to payers. A simple wallet that sends change back to the original receiving address creates a long-lived public cluster. Atho's wallet instead has a dedicated change branch and a transaction builder that can direct change to one or more change-branch outputs.

The key derivation code also mixes the active network into key generation. The Falcon keypair seed is built from the wallet seed, the network domain tag, the account, the receive/change role byte, and the index, then hashed through SHA3-384 before deterministic Falcon key generation. This prevents silent key reuse across mainnet, testnet, regnet, and prunetest, and it prevents receive and change roles from accidentally sharing the same key stream. The visible address prefix also encodes the network, but the privacy value starts before the display string: the key derivation itself is network- and role-separated.

Each Standard derived address has a Falcon-512 public key, a 32-byte payment
digest derived from that key with address-role and network domains, a visible
Base56 address, a network prefix, a checksum, and an internal hashed-public-key
string. A Hash address instead commits a SLH-DSA-SHAKE-128s public key into a 32-byte
digest and uses the canonical tagged 33-byte Hash lock. The public key is
revealed later in the transaction witness when the output is spent. Both
profiles conceal their public keys until spend; Hash's larger signature
consumes more witness weight while both profiles use 33-byte locks.

The wallet pre-fills a keypool of receive and change paths. The current target is `1,024` receive paths and `1,024` change paths. On checkout, the wallet takes the next path from the appropriate queue, derives the address, records it in the address book with an optional label, refills the keypool back toward target, and updates a wallet snapshot count. This makes fresh address generation cheap at the user interface layer. A wallet can create a new receive address for a payment request without pausing to derive a long chain of addresses synchronously.

The HD Address Separation diagram summarizes the HD structure.

```text
HD Address Separation in Atho

  mnemonic phrase + optional passphrase
              |
              v
  PBKDF2-HMAC-SHA512 root seed
              |
              v
       SHA3-256 wallet seed
              |
       +------+------+
       |             |
       v             v
  Receive branch   Change branch
  account 0        account 0
  R0000            C0000
  R0001            C0001
  R0002            C0002
       |             |
       v             v
  Base56 receive   Base56 change
  address          address
```

The privacy benefit is address availability. Users do not need to decide whether a new address is "worth it." The wallet architecture makes a new address normal. This matters because most transparent-chain privacy failures begin with address reuse: one donation address posted publicly, one mining address used forever, one merchant address reused by every invoice, or one change address reused over many sends. HD generation does not make transactions private by itself. It makes better behavior cheap enough to become the default.

### 19.3. Receive Address Rotation, Payment Requests, and Address Pool Visibility

The receive page exposes fresh-address behavior directly. The user can create a new receiving address, attach an optional local label, optional requested atom amount, and optional local message, and display a QR code for the resulting request. The request history stores the address and metadata locally for user recall. The current receiving address is displayed with a wallet index such as `R0000`, and the address pool tab shows receive and relevant change entries with path labels, role labels, and usage status.

This is important because privacy is partly an interface problem. A wallet can have good derivation code but still encourage users to copy the same address repeatedly. Atho's interface gives users an obvious path for making a fresh receiving address for each payer or each invoice. It also tells the user whether a loaded address is unused or used. The address pool filter defaults to unused addresses and can also show used or all loaded addresses. This helps users avoid accidentally handing out an address that already has public history.

The address pool does not display the entire infinite HD space. It displays addresses loaded into the wallet discovery window. The default restore gap limit in the wallet library is `1,000`. The desktop client begins with quick scan steps and can expand the active scan window through preset steps up to `1,000`, while settings allow a higher recovery window up to the built-in maximum used by the UI path. This approach balances startup cost against restore safety. From a privacy standpoint, the important fact is that both receive and change addresses can be discovered again from the seed and scan window, so rotating addresses does not mean the user must back up every new address independently. The seed and counters are enough when recovery scanning is configured to cover the used range.

The wallet's local scan path requests UTXO data from the connected node and
matches full output locking scripts to locally derived typed locks. It then
builds receive-address rows by counting UTXOs and atom totals for each lock.
This lets the wallet show whether a receive address has on-chain use without
embedding a central address-tracking service into the wallet model. When the
node is local, that matching remains local. When a user chooses a remote
backend, that backend already sees the request surface, so remote-wallet
operation is not equivalent to local-node privacy.

The ability to create new payment requests also supports a common operational pattern: one address per invoice, one address per mining session, one address per counterparty, or one address per public campaign period. In a public UTXO system, this does not prevent a later spend from linking those outputs if the wallet combines them. But it does prevent every payer from seeing every other payer by simply pasting the original address into an explorer. That is a practical privacy improvement for merchants, miners, donors, testers, and ordinary users.

The receive flow also exports QR codes. A QR code is just another representation of the visible Base56 address. It does not add cryptographic privacy. It does reduce copy/paste mistakes and makes one-time addresses easier to use. Users should still treat a QR code as public if they share it, print it, stream it, or save it in a public folder.

Advanced wallet management can also reserve a numbered batch of receive
addresses and export them as a public-only text document for offline wallets,
merchants, or self-rotating invoice systems. The operation runs in the
background with progress feedback, advances and persists the wallet's receive
index, warns when the requested range exceeds the configured recovery window,
wraps every address in explicit start/end markers, and adds a SHA3-256 checksum
over the address payload. The resulting file is marked read-only. It contains
no seed, mnemonic, private key, or password, but it is public identifying data
and should be distributed accordingly. Recovery scanning must cover the highest
reserved index even if some exported addresses were never used.

### 19.4. Address Encoding, Public-Key Exposure, and Wrong-Network Protection

Atho addresses encode a profile-typed commitment into a Base56 string with a
visible network/profile prefix and a fixed checksum suffix. Standard carries a
32-byte payment digest; Hash carries its 32-byte commitment. Mainnet, testnet,
regnet, and prunetest have distinct visible prefixes for both profiles. Address
decoding rejects non-ASCII input, invalid prefix characters, invalid alphabets,
wrong profile lengths, short strings, and checksum mismatches. Send, custom
change, and mining reward paths validate that a supplied address belongs to the
active network before accepting it.

Wrong-network rejection is not usually called a privacy feature, but it protects users from a real leak: accidentally publishing or using an address in the wrong operational context. A testnet address pasted into mainnet tooling should fail before transaction construction. A regnet mining address should not silently become a mainnet reward target. The network prefix and checksum also make address handling less ambiguous for external tools, exchange integrations, and scripts. Privacy is often lost through operational mistakes, not only through cryptographic weakness.

The internal lock is the typed canonical lock, not the visible string. This
separation helps the code keep consensus state compact and unambiguous. It also
means a visible address can be treated as a user-interface encoding instead of
a script language. A spendable output is canonical only when it uses exactly a
33-byte typed Lattice or Hash lock. Non-canonical,
truncated, or cross-profile forms are rejected by wallet construction and
validation paths. The two explicit formats prevent alternate encodings or
legacy forms from creating ownership or parser ambiguity.

Because each profile commitment is derived from its selected public key under
address-role, network, and profile domains, the output does not reveal the full
public key until spend. Once a user spends that output, the witness includes the
matching profile's public key and signature. Observers can then verify that the
key matches the previous lock. This is normal transparent-chain behavior: the
authorization material appears at spend. It does not stop observers from
linking outputs sent to the same lock. The right user behavior is still to
avoid address reuse.

### 19.5. Transaction Builder Privacy Controls: Recipients, Change, and Output Count

The send flow exposes several transaction-shape controls that matter for privacy and UTXO management. The primary recipient is required. Extra recipient rows can be added until the standard output cap is reached. Each row becomes another recipient output. The wallet also supports a mode that includes the total fee in the typed amount, so a user can decide whether the displayed amount is the full wallet debit or the recipient amount before fees. The fee choice is reviewed in a confirmation dialog, and the final send confirmation shows total sent, total fee, wallet debit, size, output count, and change behavior.

Multiple-recipient support is useful for ordinary batching and for controlled self-organization. A user can pay several recipients in one transaction, or can include outputs to addresses the user controls. That is not the same as mixing. Every output in that transaction is visible in the same public object. If the transaction pays one external recipient and several self-controlled outputs, observers may not know which output is which with certainty, but they can still analyze amounts, future spends, and change patterns. The feature is best understood as transaction construction flexibility, not anonymity.

Change handling is more directly privacy-relevant. When a UTXO has more value than the amount being paid plus the selected total fee, the remainder needs to go somewhere. If it returns to the same public address that received the funds, the wallet creates an obvious reuse trail. Atho's wallet-managed change path instead checks out change addresses from the HD change branch when change is needed. The send page exposes change modes: wallet default change, new unused wallet address, and custom change address. In the current submit path, wallet-managed modes reserve wallet change addresses at send time when change is actually created. Custom change lets the user paste a Base56 address, but the code rejects wrong-network custom change before building the transaction.

The wallet also lets the user choose a number of change outputs, bounded by the maximum standard output count after recipient outputs are counted. If change exists, the builder can split it across the selected change locking scripts. The split is even: base amount equals total change divided by output count, and remainder atoms are distributed one by one to the earliest outputs. The builder rejects a split if any resulting change output would be below the dust floor. This prevents a privacy-motivated split from creating nonstandard dust outputs that the node or mempool would reject.

Split change gives users a way to avoid creating one large change output that later dominates wallet behavior. For example, a user who spends from a large UTXO can split the leftover value into several change outputs. Later sends can draw from smaller pieces instead of repeatedly dragging the entire large output into transactions. This can reduce future over-linking caused by one oversized change output being reused as the obvious funding source for many payments. However, split change also creates several outputs in the same transaction, and those outputs are initially linkable by common origin. The privacy benefit appears only if later wallet behavior uses those outputs carefully and does not recombine them immediately.

The lower-level wallet transaction builder accepts `selected_utxos`, `recipient_outputs`, `change_address`, `change_locking_script`, and `change_locking_scripts`. The desktop GUI exposes that builder surface through a compact coin-control panel in the Send workflow. Automatic planning remains available, but manual mode routes the user-selected outpoints into the strict selected-input planner so the builder receives the exact UTXO set the user chose.

The Send Builder diagram summarizes the implemented send path.

```text
Send Builder and Change Split Flow

  wallet UTXO cache
        |
        v
  remove mempool-reserved inputs
        |
        v
  bounded deterministic candidate strategies
        |
        v
  score standard plans by inputs, clustering, change, fee, and waste
        |
        +-------------------+
        |                   |
        v                   v
  recipient outputs     wallet/custom change
                            |
                            v
                  split across N change scripts
                            |
                            v
  grouped Falcon witness -> local node submission
```

### 19.6. Automatic and Manual UTXO Selection

The desktop wallet's automatic UTXO selection is deterministic and bounded. It starts from spendable wallet inputs, excludes mempool-reserved inputs, and applies wallet confirmation policy. It evaluates every single coin, largest-first prefixes within each address group, regular and coinbase pools independently, a capped subset of 15 candidates nearest the payment target, and a deterministic largest-first fallback. It rejects plans that violate the amount, fee target, dust floor, output count, or standard transaction size. Viable plans are ordered by input count, coinbase/regular mixing, signer group count, change creation, fee, change waste, and total input value.

This policy has privacy tradeoffs. Fewer inputs usually means fewer common-input links, because spending multiple inputs together is one of the strongest public signals that the same wallet controls them. Fewer signer groups can also reduce witness size and complexity. Separating coinbase and regular pools avoids linking mining history when one pool can fund the payment independently. The bounded subset is not a randomized privacy algorithm, and deterministic behavior can have recognizable patterns. The wallet prioritizes bounded runtime, fee control, and explainable behavior.

The wallet avoids spending outputs that are already reserved by the mempool. It asks the node for mempool-spent inputs and removes them from wallet spend candidates. This is primarily double-spend safety, but it also prevents the wallet from accidentally building confusing follow-up transactions from outputs that are already in flight. The wallet also waits for its confirmation policy before marking outputs available. Consensus says normal transactions become spendable after one confirmation, while the default wallet filter is six confirmations. Users can choose other thresholds in settings. From a privacy standpoint, waiting for confirmation reduces accidental churn around unfinalized history and keeps the wallet from constructing spends against outputs that may disappear during sync or mempool changes.

Coinbase outputs have separate maturity rules. At candidate spend height `S`, a coinbase output created at height `H` has `S - H + 1` inclusive confirmations. Consensus requires that count to be at least `200`, so the first permitted spend block is `H + 199`. This is primarily a consensus stability rule, but it shapes miner privacy because a miner cannot immediately churn every new reward through fresh addresses in the next block. Coinbase rotation therefore creates separate reward outputs first, while later spending behavior determines whether those outputs remain separate or become linked.

Manual coin control adds user-selected outpoints to that existing automatic foundation. The Send page lists wallet-owned UTXOs with amount, HD path, label, output type, confirmations, spend status, privacy status, and freeze controls. Frozen outputs are excluded from automatic candidates. When manual mode is enabled, the selected UTXOs are planned as a strict set instead of letting the wallet add unrelated inputs silently. If that set cannot cover the recipients and selected fee target, the wallet refuses the send and asks the user to choose different coins.

### 19.7. Grouped Falcon Witnesses and Their Privacy Consequences

Atho transactions use typed Lattice Falcon-512 or Hash SLH-DSA-SHAKE-128s witnesses.
One transaction's resolved ordinary inputs must all use the same authorization
profile. Within that profile, the witness supports one primary signer group
plus additional signer groups. Each signer group has a signature, public key,
and input references. The wallet groups selected inputs by their locking script,
signs one digest for the input indexes in that group, and places additional
signer groups into the canonical witness when a transaction spends outputs from
multiple wallet addresses. This keeps spend authorization precise: a signature
covers the transaction base data and the indexes it authorizes under the active
network, genesis context, and profile domain.

Grouped signing is not a privacy system. It does not hide which inputs were
used or how many address groups appear in the transaction. It reduces witness
overhead compared with signing every input separately when several inputs use
the same address lock. A node parses the witness, checks profile-specific
Falcon key and signature lengths, rebuilds the signing digest for the covered
input indexes, derives the typed lock from the public key, and verifies that it
matches the referenced output lock.

The privacy consequence is subtle. A transaction with inputs from several address groups still publicly links those inputs through common spend. A transaction with several inputs from one address group reveals that those UTXOs share the same lock already. Grouped signing is therefore mainly a correctness and efficiency design, not a graph-hiding design. The wallet privacy benefit comes earlier, from not reusing addresses and from avoiding unnecessary input combinations where possible.

Signature prehashing includes the signature domain, network consensus ID, genesis hash, transaction base signing digest, and covered input indexes. This network binding prevents signatures from being reused across Atho networks. It also prevents a wallet or attacker from claiming a signature was intended for a different chain context. Again, this is not anonymity, but it is part of privacy-safe operation: signatures should not drift across environments in a way that exposes users to replay, confusion, or cross-network address handling mistakes.

### 19.8. Sending to Yourself, UTXO Splitting, and What It Can Actually Achieve

The send page includes a button that can fill the recipient field with the current receiving address. A user can also create a fresh receive request first, then send to that unused address. Together with extra recipient rows and split change, this gives the wallet practical self-send and UTXO-splitting workflows. A user might consolidate small UTXOs, split one large UTXO into several outputs, move funds away from a reused receive address, or prepare a set of smaller wallet-controlled outputs for future payments.

These workflows improve privacy only when used with realistic expectations. A self-send from address A to fresh address B is visible as a transaction from an input locked to A's digest to an output locked to B's digest. Observers cannot prove intent from the chain alone, but they can see the direct graph edge. If the amount is distinctive, if the transaction has no external-looking recipient, or if B is spent soon after in a related pattern, the link may remain obvious. A self-send is not a mixer.

UTXO splitting has similar limits. Splitting one 100 ATHO output into ten 10 ATHO outputs can make future spends less likely to reveal a 100 ATHO balance every time. It can also create outputs with standard sizes that are less revealing than one unusual remainder. But all ten outputs are born in the same transaction, and an observer can track them as siblings. If the wallet later spends several siblings together, the link becomes stronger. Splitting is a tool for shaping future spends, not a way to erase history.

The current implementation helps keep self-send and split workflows standard. It enforces dust floors, maximum standard outputs, maximum transaction raw size, maximum vsize, and correct optional-tip accounting. It can split change evenly without creating atoms. It rejects missing change addresses when change is required. It rejects custom change that belongs to the wrong network. It validates the final serialized-byte fee after signing. These checks matter because a privacy workflow that builds invalid transactions is not useful.

Best practice is therefore conservative: use fresh receive addresses for unrelated receives, use wallet change instead of reusing receive addresses, avoid merging unrelated funds unless necessary, avoid immediate recombination after splitting, and remember that public amounts remain public. The wallet gives building blocks. It does not give a cryptographic privacy pool.

### 19.9. Coinbase Address Rotation for Miners

Mining rewards are some of the easiest outputs to cluster on a transparent chain. If every block mined by one operator pays the same visible address, all of those rewards are trivially grouped before any spending occurs. Atho addresses this with two mechanisms. First, the node requires a valid configured mining reward address for active block template construction, and it rejects a reward address that belongs to another network. Second, the desktop wallet can rotate coinbase rewards to fresh receive addresses when the user enables the "Rotate coinbase to a fresh receive address" setting.

The node-side mining path builds a candidate block from the current tip and mempool. It computes the fixed consensus subsidy, gathers valid optional tips, decodes the configured reward address, verifies that the address network matches the node network, and uses the decoded typed lock as the coinbase locking script. Mainnet and testnet defaults intentionally do not provide a silent built-in reward address. Regnet and prunetest can use deterministic development reward addresses, but public-network mining requires the operator to configure an address. This prevents accidental mining to a wrong or hidden default on public networks.

The desktop wallet adds rotation around that node rule. When a mining job completes and the solved block is accepted, the UI checks the rotate-coinbase preference. If rotation is enabled, it checks out a new receive address from the wallet, appends it to the address views, marks it as the current receive address, updates the wallet snapshot, and persists the wallet state. Before future mining templates are requested, the wallet applies the current mining reward target through configuration and runtime RPC so the node builds the next candidate block to the current address.

The Coinbase Rotation diagram shows the reward-address rotation loop.

```text
Coinbase Rotation Loop

  wallet current receive address
        |
        v
  set miningrewardaddress / runtime target
        |
        v
  node builds candidate block coinbase
        |
        v
  miner solves and submits block
        |
        v
  block accepted?
        |
        +-- no  -> keep current target
        |
        +-- yes -> checkout next receive address
                  persist wallet
                  use it for next template
```

The privacy benefit is straightforward: rewards do not all land on the same digest. The limitation is equally important: if the miner later spends many rotated rewards in one transaction, common-input analysis can cluster them again. Rotation improves the receive side of mining. Spend discipline still matters. The settings page warns that rotation is off by default and that rotating every mining reward can fragment spendable balance. That warning is honest. More separate rewards can improve receive-side unlinkability, but they can also create many UTXOs that later cost more to spend and may be recombined if the wallet needs a large amount.

Coinbase maturity also affects the workflow. A newly mined output is not immediately spendable. The wallet distinguishes pending and available balances according to maturity and the selected confirmation policy. Rotating coinbase addresses therefore creates a stream of pending outputs that become available later. This is the correct behavior for a public proof-of-work wallet, and it prevents the UI from encouraging instant churn of immature rewards.

### 19.10. Local Wallet Secret Protection and Datafile Privacy

On-chain privacy and local wallet privacy are related but distinct. If a user's seed is stolen, no amount of address rotation helps. Atho's wallet includes several local controls for seed and datafile safety. `WalletSeed` uses a zeroizing wrapper and redacts debug output. `MnemonicPhrase` zeroizes on drop and redacts debug formatting by showing word count rather than phrase words. The Falcon code also uses zeroizing material around deterministic key generation and signing paths. These practices reduce accidental secret retention and accidental log exposure.

Wallet persistence uses the final `ATHOWLV1` Datafile V1 format. With a non-empty password, AES-256-GCM encrypts state using PBKDF2-HMAC-SHA256, a random 16-byte salt, `600,000` iterations and a random 12-byte nonce. Associated authenticated data binds the new magic, datafile domain, password scheme, version, network and mode. An attacker cannot relabel encrypted legacy bytes as Launch V1 or change the network without authentication failing. Legacy `ATHOWLT1` versions 1/2/3 have explicit decoding paths with their original authenticated-data construction; retired version-2 keys are rejected, not retyped. Loading leaves original files intact; an explicit later save writes the new format. Atomic writes use exclusive temporary files, sync, rename, owner-only permissions (`0600` on Unix), and directory sync where available.

The format records plaintext mode honestly rather than pretending an empty password is encrypted, but production mainnet, testnet, and prunetest builds reject that mode. Plaintext is limited to regnet or debug/developer builds. Normal desktop and headless production flows therefore require authenticated encryption.

Address labels, requested payment labels, recipient address book notes, and wallet names are local metadata. They are not part of consensus and do not appear as on-chain output data in the current transaction format. This is good for public-chain privacy. It also means local backups can contain sensitive context even when the chain does not. A backup JSON, text export, QR export, screenshot, or copied label can reveal relationships that the chain itself did not label. Local metadata privacy remains an operator responsibility.

### 19.11. Node, RPC, and API Boundaries Relevant to Privacy

The node configuration defaults are privacy-relevant because wallets often leak through operational surfaces. RPC binds to loopback by default. API access is enabled for local use, public read-only behavior is separated from wallet and mining controls, admin access is disabled by default, wallet API access is disabled by default, and mining API access is disabled by default. RPC authentication supports cookie auth and HMAC-style persisted credentials. Command metadata classifies commands by permission, including wallet-secret, wallet-write, node-admin, test-only, and dangerous mainnet-blocked categories.

These controls do not hide chain data. They reduce the chance that a wallet-capable local node becomes an accidental remote wallet service. A public explorer can safely expose validated block and transaction data; it should not expose wallet secrets or mutation commands. A local wallet should not need to send seed material to a public API. Atho's architecture keeps wallet signing local and transaction submission separate from key custody. The node receives a final signed transaction, not the mnemonic phrase or wallet seed.

The wallet scan also depends on node readiness. Sending and mining are blocked until the local node is connected, running, synced, and the wallet has completed its initial scan. On mainnet and testnet, the desktop app also waits for at least one peer before sending or mining. This is partly reliability, but it prevents a user from acting on stale wallet state and accidentally creating odd transaction behavior during startup or sync. Stale-state transactions can become privacy leaks when users retry, double-build, or broadcast inconsistent attempts.

### 19.12. Public-Ledger Limitations

The implementation must not be described as a shielded system. It is a transparent-chain wallet with hygiene tools. The major limitations are clear:

- amounts are public
- input outpoints are public
- output locking scripts are public
- txids and block placement are public
- common-input analysis remains effective
- change-output heuristics may still identify wallet change
- split outputs are siblings at creation
- self-sends do not erase graph history
- coinbase rotation can be undone by later consolidation
- no built-in network-origin anonymity is implemented
- no reusable silent-address or stealth-address receive scheme is implemented
- no shielded notes, nullifiers, commitments, or hidden-amount proofs are active consensus features

The current bounded selector includes exact/no-change subset search and address-
and mining-aware grouping. Wallet policy may continue improving persistent
source metadata, prepared-coin workflows, high-risk merge acknowledgement, and
self-send or consolidation workflows. Those are public-wallet usability
features, not a private transaction layer.

The privacy message is therefore practical and modest: Atho implements wallet
hygiene features consistent with its HD wallet, profile-specific signing, Base56 address,
UTXO, mining, and local-node architecture. Users can avoid address reuse,
rotate coinbase destinations, direct change away from receive addresses, split
change, select exact UTXOs, label and freeze coins locally, avoid unnecessary
mining/exchange/prepared merges, keep signing local, and encrypt wallet files.
Those actions do not make the chain anonymous; they reduce avoidable mistakes
within an explicitly public ledger.

## 20. Advanced Coin Control

Advanced coin control is the wallet-facing feature set that turns Atho's transparent UTXO model into something users can actively manage. It does not change consensus, hide amounts, hide recipients, or create a mixing pool. Instead, it exposes the spendable-output facts that already exist in node and wallet state, adds local metadata that never goes on-chain, and routes manual selections into the existing strict `selected_utxos` transaction builder path.

The implementation includes a compact coin-control panel inside the Send page. The panel lists wallet-owned UTXOs with amount, HD path, local label, output type, confirmation count, spend status, privacy status, selection state, and freeze controls. Rows are built from validated node UTXO state and locally derived wallet addresses. The table can show spendable, pending, reserved, frozen, and immature outputs, but only spendable, unfrozen, unreserved outputs can be selected for the current transaction.

```text
Node UTXO set + wallet HD discovery
              |
              v
      Wallet-owned UTXO inventory
              |
              +-- local label / freeze / do-not-merge metadata
              |
              v
        Coin Control table in Send page
              |
     Automatic selection or manual selected set
              |
              v
        WalletSpendRequest.selected_utxos
              |
              v
        local profile-specific signing + fee validation
```

Local metadata is stored as a desktop-side coin-control JSON sidecar under the active Qt wallet root for the selected network. This is intentionally separate from consensus and separate from the encrypted wallet datafile format. Labels, frozen flags, and do-not-merge flags are local wallet hints. They are never serialized into transaction outputs, never sent to peers, and never become part of a block. If a user labels a coin `exchange`, `mining`, `split`, `private-prepared`, `personal`, or another local category, that label exists to help the wallet warn before accidental linkage. The chain still sees only ordinary transparent UTXOs.

The freeze control protects a UTXO from accidental spending. Frozen outputs remain visible in the inventory so the user can understand total wallet state, but they are excluded from automatic spend candidates and cannot be selected until unfrozen. This distinction matters: "frozen" is a user decision, "reserved" is a mempool or in-progress-send condition, and "immature" is a consensus condition such as coinbase maturity. The GUI keeps those states separate instead of merging them into one vague unavailable balance.

Manual mode changes the spend path in a precise way. When manual coin control is disabled, the wallet uses its bounded automatic UTXO selector. It tests every single coin, address-local and fund-type-local prefixes, a capped near-target subset, and a deterministic global fallback. It respects dust and transaction policy, prefers fewer inputs, avoids coinbase/regular mixing and extra address groups when an equally compact plan exists, and then prefers no-change, lower-fee, lower-waste plans. When manual coin control is enabled, the selected outpoints become the candidate set, and the exact selected set is planned as a unit. The wallet does not silently add unrelated UTXOs to a manual transaction. If the selected set cannot cover recipients plus the selected fee target, or if a selected coin becomes frozen, reserved, immature, or spent before broadcast, the send is refused and the user must adjust the selection.

```text
Automatic mode:
  spendable wallet UTXOs -> wallet selector -> chosen subset -> builder

Manual mode:
  user-selected UTXOs -> strict selected-set planner -> builder

Builder invariant:
  final transaction inputs == selected_utxos supplied by the send plan
```

The wallet also provides smart buttons that help users reach better input sets without forcing them to solve coin selection by hand. `Exact` attempts a no-change plan for the current recipients. `Minimize change` uses the automatic selector to find a low-change candidate set and then pins that set into manual coin control. `Spend one` searches for a single UTXO that can cover the payment. `Prepared only` selects spendable coins labeled as split or prepared. `Avoid mining` removes coinbase and mining-labeled outputs from the current selection, or selects only non-mining outputs when no manual set exists yet. These are wallet conveniences, not consensus rules.

Change handling remains explicit. The Send page already supports wallet change, fresh unused wallet change addresses, custom change address validation, multiple recipients, tip-in-total mode, and split change output counts. Advanced coin control makes the input side visible beside those output controls. This lets the user see how a chosen input set interacts with change shape before signing. If the selected inputs make no-change possible, that is shown as the best linkability shape for that payment. If the selection creates large change, the user can choose a different set, use split change, or prepare coins for later.

The warning system is intentionally modest and local. It does not claim to make transactions private. It flags common transparent-chain mistakes before broadcast: combining different labels, spending from multiple wallet addresses, mixing mining rewards with other funds, linking exchange-known funds with prepared coins, spending weak change with fresher coins, or including a do-not-merge output. Warnings appear in the Send page workflow and are carried into the tip and final confirmation dialogs so the user sees them before transaction signing and broadcast.

```text
Selected inputs
   |
   +-- labels differ? -------------------- medium warning
   +-- multiple wallet addresses? -------- medium warning
   +-- mining + non-mining? -------------- high warning
   +-- exchange + prepared? -------------- high warning
   +-- weak change + other coins? -------- medium warning
   +-- do-not-merge selected? ------------ high warning
```

Mining rewards receive special handling because coinbase rotation can be undone by later spending behavior. Atho already supports rotating coinbase rewards to fresh wallet receive addresses in the desktop mining flow. Advanced coin control adds the next layer: coinbase outputs are identified in the UTXO inventory, automatically label as mining when no stronger local label exists, and trigger warnings when merged with other reward outputs or non-mining funds. This keeps the privacy story honest. Rotating reward addresses reduces receive-side clustering, but the spend path must still avoid recombining those rewards carelessly.

The implementation deliberately preserves full-node authority. The GUI can select, label, freeze, and preview, but it cannot bypass dust rules, optional-tip accounting rules, coinbase maturity, wrong-network address rejection, output-count limits, transaction-size limits, or final node validation. A selected UTXO is only useful if it remains a valid spendable output under the current chain and mempool view. A custom change address still must decode for the active network. A transaction still receives local profile-specific signatures and fee validation only after the final input/output shape is known.

This section should be read with the privacy boundary in Section 19. Advanced coin control improves basic user privacy by reducing avoidable linkability. It gives users visibility into UTXOs, lets them freeze sensitive coins, labels source categories locally, selects exact outputs, avoids accidental mining/exchange/prepared merges, and surfaces change risk before signing. It does not erase transaction graph history. It does not make self-splitting equivalent to CoinJoin. It does not prevent explorers from seeing public inputs, outputs, amounts, txids, block placement, or coinbase rewards. Its value is practical: it makes the safer wallet choice easier to see and easier to execute.

## 21. Address and Encoding Design

Atho uses user-facing Base56 address encoding derived from a typed Standard or
Hash commitment. The visible address carries a network-specific prefix
and checksum. The internal consensus lock is not the visible string itself. The
visible string is an interface encoding for the typed lock.

That separation matters:

- wallets and users interact with Base56 addresses
- consensus validates the canonical underlying typed lock
- network identity is visible in the address prefix
- decoding failures reject malformed user input before transaction construction

Table 11 summarizes the design tradeoffs of the current address format.

| Address Feature | Benefit | Constraint or Tradeoff |
|---|---|---|
| Base56 visible encoding | Avoids visually ambiguous characters and remains user-facing. | Slightly less conventional than Base58/Bech32 for outside tooling. |
| Visible network prefix | Makes network selection human-readable at the string level. | Wallet and exchange tooling must preserve prefix checks strictly. |
| 33-byte typed Lattice or Hash lock | Matches profile-typed canonical ownership binding in validation. | Visible address is an encoding of ownership, not ownership itself. |
| Fixed checksum suffix | Rejects malformed or mistyped input before transaction build. | Checksum is for input safety, not a substitute for consensus validation. |
| Separate internal lock vs. visible address | Keeps consensus bytes independent from UI encoding. | Developers must avoid treating display strings as canonical ledger state. |

### 21.1. Human-Readable Address Typo Check

The native Base56 checksum is authoritative for deciding whether an address is
well formed. Atho additionally derives a larger display-only typo check so two
people can compare a short, grouped value instead of reading an entire address
character by character. Both profiles use two uppercase letters and twelve
zero-padded digits, with identical display and URI lengths:

```text
XX-XXXX-XXXX-XXXX
```

For example, the testnet encoding of Lattice commitment `42` repeated 32 times is:

```text
Address:
T2AfW9nJb7xdPrSwwpeThAUkFuW5ECWSVvmwhQfCX8aWUx6AhQ5Jh

Typo check:
RD-9844-9845-9600
```

The check gives the sender and receiver a practical verbal or visual
comparison. A recipient can share the full address and separately say
“RD, 9844, 9845, 9600.” Before signing, the sender compares that value with the
one computed locally. This reduces ordinary copy, transcription, screenshot,
and wrong-recipient mistakes. It does not prove the recipient's identity and
does not protect a device whose clipboard or wallet interface has been
maliciously replaced; high-value transfers should still verify the full
address through an independent channel.

### 21.2. Derivation and Network Binding

The check is derived only after the visible Base56 address has passed its
native prefix, alphabet, length, canonical-encoding, and checksum rules. The
wallet decodes the canonical Standard payment digest and computes:

```text
SHA3-256(
  "ATHO_TYPO_CHECK_V1" ||
  network_consensus_id ||
  network_genesis_hash ||
  address_payment_digest
)
```

Hash uses the separate `ATHO_SLH_TYPO_CHECK_V1` domain and binds the network
prefix and full typed 33-byte lock. Both digests use the same formatter. The
domain separation avoids aliasing the two derivations; the short human check
is not collision-proof. Decoding the address still reveals its profile before
spending: identical check formatting is not address-type anonymity.

The two letters are selected from `A` through `Z`; byte values outside the
largest even 26-way range are rejected and rehashed. The numeric portion uses
an accepted low 40-bit value below `1,000,000,000,000`, again rehashing rejected
values, and renders exactly twelve digits with leading zeroes. Rejection
sampling avoids modulo bias. The resulting space contains
`26^2 × 10^12`, or 676 trillion, possible display values—approximately 49.26
bits. It is intentionally optimized for quick human comparison, not for use as
a cryptographic signature or authorization token.

Including both the consensus ID and the 48-byte genesis hash binds the display
to one Atho network identity. The same profile commitment on mainnet, testnet,
regnet, and prunetest therefore produces different checks. A future network
reset with another genesis anchor also produces different checks.

### 21.3. Wallet, URI, QR, CLI, and Explorer Behavior

The display check is not serialized into a block, transaction, witness,
locking script, wallet key file, or consensus state. It never changes the
address and the user does not type it as a second destination. Interfaces
recompute it from the validated address wherever comparison helps:

- receive and address-pool views show a small check beside each shareable
  address
- the QR payment-request screen displays it once next to the QR/address group
  and provides a separate copy action
- send and final-confirmation views display checks for recipients and change
  destinations before signing
- address-book entries retain a comparison snapshot but recompute it when
  displayed, exposing stale or corrupted local metadata
- address inspection and headless tools print the computed value
- explorer search and address results can show it as secondary, copyable text

Payment URIs may carry the compact form without dashes:

```text
atho:T2AfW9nJb7xdPrSwwpeThAUkFuW5ECWSVvmwhQfCX8aWUx6AhQ5Jh?chk=RD984498459600
```

The `chk` field is optional for backward compatibility. When present, the
receiver parses the address, validates its native checksum, recomputes the typo
check, and compares the exact compact value. A match is confirmation that the
URI components agree. A mismatch produces a prominent warning and requires
explicit acknowledgement before sending, but remains advisory rather than a
new consensus rule. Implementations must show both the supplied and computed
values and tell the user to verify the complete address before proceeding.

## 22. API and Developer Tooling

The project exposes multiple developer-facing layers:

- local launchers for `mainnet`, `testnet`, and `regnet`
- node APIs and RPC-like surfaces
- wallet tooling
- benchmarking and adversarial harness binaries
- desktop client integration

Developer tooling is valuable only when it routes into the same truth model as the node. Raw transaction submission must still hit canonical validation. Local mining helpers must still produce blocks that full validation accepts. Explorer endpoints must still reflect validated chainstate.

### 22.1. Practical API Boundaries

Public or semi-public APIs should:

- return validated chain and mempool information
- reject malformed raw transactions
- reject wrong-network payloads
- avoid exposing secret wallet material
- reflect the same confirmation and maturity policy enforced in code

### 22.1.1. Mobile and Light-Client Contract

Atho full nodes expose canonical headers, transaction inclusion proofs,
batched outpoint status, matched raw-block retrieval, tip-consistent wallet
synchronization, and a durable reorganization-aware change cursor. Storage
schema `1` additionally persists an `atho-gcs-v1` compact filter for every
accepted block. The filter is a Golomb-coded set with `P = 19` and
`M = 784931`, keyed by the first 16 bytes of the 48-byte block hash as two
little-endian SipHash-2-4 words. It commits to each nonempty output locking
script and input unlocking script. Duplicate elements are removed before
mapping and encoding.

Each filter hash is SHA3-384 over the `ATHO_COMPACT_FILTER_V1` domain, encoded
length, and filter bytes. Its filter header is SHA3-384 over the
`ATHO_COMPACT_FILTER_HEADER_V1` domain, current filter hash, and previous filter
header. Filters, hashes, and headers survive body pruning, so a client can scan
the header chain privately and request only matching blocks. Historical raw
blocks and Merkle branches still require an archive node after bodies are
pruned.

`/api/v1/events` upgrades to a WebSocket and delivers the same bounded,
gap-aware payload as the durable `/api/v1/network/changes` feed. The client
supplies its last sequence and known tip when connecting; after interruption,
the durable cursor is authoritative and tells the client whether a rescan is
required. This provides efficient notification without making WebSocket
delivery a source of consensus truth.

The boundary remains explicit. An outpoint-status response reports the queried
node's validated state but is not a cryptographic non-spend proof. Such a proof
would require a consensus-committed UTXO accumulator and a versioned protocol
change; Bitcoin Core's comparable `gettxout` response does not provide one
either. Checkpoints are informational unless independently pinned or verified
through a signed release artifact. Secure wallets should compare independent
operators, validate headers and accumulated work, verify filter-header and
Merkle commitments, handle reorganization gaps, and use HTTPS/WSS with an
appropriately limited public gateway.

### 22.2. Exchange and Custody Boundary

Atho follows the integration division established by Bitcoin Core and Litecoin
Core. The reference implementation supplies full-node validation, chain and
mempool queries, address and UTXO indexes, fee policy, raw transaction
broadcast, receive/change address generation, batch construction, PSAT/offline
signing, reorganization outcomes, and a persistent incremental change feed.
Those are the protocol tools an exchange needs from the chain implementation.

The exchange remains responsible for mapping deposit addresses to customers,
crediting each `(txid, output_index)` exactly once, storing its applied tip and
change-feed cursor atomically with ledger updates, choosing confirmation
thresholds, pausing on reorg or node disagreement, reserving withdrawal UTXOs,
making withdrawal requests idempotent, applying approval and compliance
policy, and operating hot/cold or HSM custody. These functions do not belong in
consensus or an unauthenticated node HTTP endpoint.

The remaining Atho-side integration work is therefore narrower than building
an exchange: freeze a versioned API schema and compatibility fixtures, publish
a small reference change-feed/deposit consumer, make event retention tunable,
test large watched-address sets and multi-node failover, and complete the
testing and signed-release gates. The operational contract is
documented in `docs/exchange-integration.md`.

### 22.3. Mining RPC and Pool-Gateway Boundary

Solo miners obtain canonical templates and submit candidates through the
authenticated node RPC surface. The separate `atho-pool` gateway can distribute
isolated nonce ranges to authenticated workers, recompute every submitted
share, reject duplicates and stale work, and forward network-target candidates
to `submitblock`. The node always performs final consensus and chainstate
validation; neither a gateway share nor its accounting record creates
chainwork.

Pool transport uses the Atho encrypted handshake and a pinned Falcon server
identity. Worker credentials are derived per worker, bounded connection and
message limits apply, and RPC credentials remain on the gateway host. The
gateway's durable share ledger is input to operator accounting, not a custody
system or automatic payout wallet. Payout construction, approval,
reconciliation, and key management remain separate wallet and operator
responsibilities. The pool protocol is Atho-specific and is not wire-compatible
with Stratum V2.

## 23. Explorer and Indexer

Explorer and indexer surfaces are presentation layers over validated node data. Their role is to help users, exchanges, and operators inspect blocks, transactions, addresses, supply behavior, and network health. They do not define spendability, and they must not present invalid or legacy data as if it were canonical.

Because Atho already separates raw block archives from indexed metadata and UTXO state, explorer-style queries can be served from indexed products without reopening every raw historical block file for normal lookups.

## 24. Security Model

Atho’s security model combines several assumptions:

- proof-of-work ordering remains costly to rewrite without sufficient hashpower
- full nodes validate blocks and transactions independently
- Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s witness verification remain correctly implemented
- canonical ownership binding prevents loose script-based spending ambiguity
- network identities remain separated
- P2P connections encrypt before application messages using X25519 plus
  ML-KEM-768 and ChaCha20-Poly1305
- storage commits remain durable and coherent
- wallets protect secret material and do not leak seeds or signing keys

The security model should be described honestly. Atho is not “quantum-proof forever.” It is a payment chain whose transaction authorization model is built around a post-quantum signature scheme and whose consensus implementation is designed to fail closed on malformed or invalid state transitions.

Table 12 summarizes the main threat categories and the repository’s current defensive posture.

| Threat Category | Defensive Posture | Remaining Dependency |
|---|---|---|
| Double-spend attempts | UTXO checks, duplicate-input rejection, first-seen no-replacement mempool policy, higher-chainwork fork choice, crash-persistent reorg intent, explicit wallet conflict states, and settlement quarantine. | Zero-confirmation order is not consensus; full nodes, miners, peer paths, and hashpower must remain independently distributed. |
| Unauthorized spend attempts | Canonical typed lock binding plus profile-specific Falcon-512 or SLH-DSA-SHAKE-128s verification over rebuilt signing digests. | Wallets and nodes must continue to agree on exact signing-message bytes and profile domains. |
| Wrong-network replay | Network-specific IDs, visible address prefixes, genesis anchors, and P2P magic values. | Operators must not intentionally disable network checks or mix state directories. |
| Address transcription or paste error | Native Base56 checksum rejection plus a network- and genesis-bound 49.26-bit display typo check shown before signing. | The display check is advisory and does not authenticate a recipient or repair a compromised device. |
| Passive P2P observation and endpoint spoofing | Default transport encryption uses ephemeral X25519, ML-KEM-768, HKDF-SHA3-256, ChaCha20-Poly1305, masked record lengths, small-record padding, and Falcon-authenticated persistent node identity before `version` / `verack`. Automatic endpoint migration uses multi-network observation, peer-reported reachability checks, identity signatures, monotonic sequence, and expiration. | Peer-reported reachability is not independent endpoint ownership proof (FABLE-084); prefer off or operator-verified explicit mode. Direct peers still see IP, timing, direction and approximate volume; encryption is not anonymity. |
| Stale manual peer, VPN, or forwarded port | Manual peers are priority targets while public DNS and static bootstrap discovery remain available by default; connection failures do not create protocol bans. | Operators can intentionally disable fallback with peer-only mode and then assume responsibility for endpoint availability. |
| Malformed peer or API input | Decoder checks, pre-authentication frame bounds, resource queues and typed validation errors. | Authenticated block/transaction element allocations remain an open hardening item; embedded HTTP slow-body deadlines require a protected proxy boundary. |
| Storage corruption or partial state drift | Hybrid block-file plus LMDB model with explicit chainstate indexing. | Crash-consistency and recovery behavior still need continuous validation. |
| Wallet secret exposure | Local signing, zeroizing memory for key material, password-based wallet encryption support, and UI/runtime defaults that require encryption. | The low-level datafile format still treats an empty passphrase as explicit plaintext mode, so operator flows should continue requiring encryption where appropriate. |

## 25. Performance and Scalability

Performance in Atho comes from removing wasted work rather than weakening validation. Important hot paths include:

- canonical transaction decode
- UTXO lookups
- lock-digest ownership checks
- Falcon verification
- mempool conflict tracking
- block validation
- commitment-root reconstruction
- storage commits
- sync scheduling and relay

The project’s performance posture should continue to favor:

- batching safe work where possible
- caching exact validation products only when correctness is preserved
- avoiding redundant serializations
- limiting lock contention around mempool and storage access
- parallelizing independent witness verification without reordering final state transitions

### 25.1. Synchronization Pipeline and Observability

Historical synchronization separates bounded download work from ordered
validation and durable commit. Headers are deduplicated and validated in branch
context before bodies enter adaptive per-peer request windows. Linear history
may be processed in contiguous batches, while the live tip keeps the immediate
validation path. Memory and commit pressure reduce request depth rather than
allowing queues to grow without bound. Peer stalls and ordinary disconnects
requeue work and apply availability backoff without incorrectly classifying a
temporary network failure as malicious behavior.

Operators can distinguish network, validation, and storage bottlenecks through
download rate, connected validation rate, header/download/validation queue
depth, and commit-latency EWMA. A falling download rate with idle validation
indicates peer or transport limits; a growing validation queue indicates CPU
or signature-verification pressure; a sustained commit-latency increase points
to storage. These measurements are exposed in diagnostics and in the desktop
connection view as lightweight status, without changing consensus behavior.

Production networks require optimized builds. Mainnet processes reject Rust
builds with debug assertions enabled. Public launchers inspect CPU and memory:
constrained machines build the complete optimized release target set with one
compilation job and without the memory-heavy Thin-LTO link phase, while larger
machines retain bounded parallelism and Thin-LTO. This changes compilation
resource use only; it does not remove node, wallet, cryptographic, or consensus
functionality. Operators should profile a fresh release sync before changing
batch sizes and should evaluate queue growth and commit latency together with
headline blocks per second.

### 25.2. Off-Chain Payment Layers and Current Boundary

Atho Launch V1 is an on-chain settlement network. The repository does not
currently implement payment channels, routed off-chain balances, watchtowers,
federated sidechains, or custodial payment hubs. An ordinary signed message
between two wallets is not an Atho payment because full nodes cannot enforce
its settlement or prevent conflicting promises.

A future non-custodial off-chain system would be a new logical protocol layer.
It could reuse Atho's encrypted sockets, persistent Falcon node identities,
peer discovery, endpoint migration, and network separation, but it should have
separate message types, service bits, queues, connection budgets, and rate
limits so payment-routing traffic cannot starve block propagation or chain
synchronization. Off-chain participants would still use the base chain to open
funding positions, close cooperatively, and resolve disputes.

Wallets would not all need public inbound endpoints. A wallet behind NAT can
maintain outbound connections to one or more routing nodes. Stable routing
nodes, liquidity providers, and watchtowers would generally need continuous
availability and reachable endpoints, often on VPS infrastructure. This
creates a topology and liquidity-centralization risk in a small network even
when routers cannot directly steal funds. Multiple independent routers,
diverse network groups, outbound-only wallet support, bounded resource use,
and portable watchtower service would therefore be design requirements rather
than optional deployment details.

The harder dependency is consensus enforcement, not connectivity. A safe
channel design needs reviewed funding conditions, joint authorization,
absolute or relative timelocks, stale-state replacement or punishment,
multi-hop conditional settlement, force-close behavior, and offline recovery.
Those rules cannot be approximated only in wallet software. Introducing them
would expand Atho's deliberately narrow Layer 1 and would require a separate
specification, threat model, activation plan, test vectors, audits, and a
coordinated ruleset upgrade.

A conservative progression would begin with narrowly scoped two-party or
merchant channels, prove cooperative and adversarial closing, add independent
watchtowers and backup recovery, and only then evaluate multi-hop routing and a
liquidity graph. Until such a proposal is implemented and activated, Atho
transactions obtain settlement only through the normal mempool, mining,
confirmation, and reorganization rules described in this paper.

## 26. Testing, Auditing, and Benchmarking

Atho benefits from layered verification:

- unit tests for protocol constants, encoding, hashing, signatures, and network identity
- integration tests for wallet, node, mempool, and storage paths
- adversarial tests for malformed inputs and replay attempts
- benchmark coverage for Falcon verification, decode paths, block validation, and storage commit behavior
- design reviews and audit reports for consensus correctness, Falcon handling, wallet behavior, storage behavior, and network behavior

This section documents verification areas rather than scoring the project. The repository’s tests and reports are useful only when they stay tied to the code paths they describe: transaction decoding, witness verification, UTXO transitions, storage recovery, chain selection, wallet construction, mining templates, API reporting, and network synchronization.

Table 13 lists the minimum testing areas that should remain in view for public network operation.

| Test Area | What Must Hold | Why It Matters |
|---|---|---|
| Transaction decode | Malformed bytes reject deterministically | Prevents parser ambiguity and bypasses. |
| Ownership binding | Wrong key or wrong lock always fails | Protects spend authorization. |
| Monetary validation | Overpaying coinbase blocks reject | Preserves emission rules. |
| Network isolation | Wrong-network addresses and blocks reject | Prevents cross-network contamination. |
| Encrypted P2P transport | Hybrid handshake, encrypted Falcon node identity auth, directional rekeying, downgrade rejection, tamper failure, `peerauth` payload caps, raw/silent peer handling, tx-inventory batching, burst-mining convergence, 25-node cluster sync/restart, and workspace regression tests pass | Keeps network privacy changes from bypassing validation or destabilizing peer churn. |
| Storage durability | Accepted state is reconstructable after restart | Preserves node trust in local chainstate. |
| Falcon verification | Malformed signatures and keys reject safely | Preserves authorization correctness. |

Rust safety requirements also deserve explicit long-form tracking because the implementation is part of the security model, not just a vehicle for the protocol. Table 14 identifies the coding standards most relevant to consensus-critical review.

| Rust Review Requirement | Why It Matters | Current Application Area |
|---|---|---|
| `#![forbid(unsafe_code)]` or equivalent in core crates | Shrinks the memory-unsafety surface for validation and state code. | `atho-core`, `atho-storage`, `atho-node`, and related binaries. |
| Typed enums for network and validation state | Prevents stringly typed rule branching. | Network IDs, versions, launch modes, and error surfaces. |
| Canonical serialization functions owned by protocol types | Prevents drift between wallet, node, and storage byte layouts. | Transactions, witnesses, blocks, addresses, and digests. |
| No panic-driven validation logic on hostile input | Keeps peer and API input from crashing the process. | P2P codec, address decode, raw transaction decode, and witness parsing. |
| Explicit activation scheduling for future rules | Makes future upgrades inspectable before activation. | Active from-genesis V1 rules; no future version is declared until a reviewed change specification exists. |

## 27. Governance and Network Upgrade Mechanism

Atho separates software releases from network rule activation. Installing a new binary can change local software immediately, but a consensus change becomes active only when the compiled consensus schedule assigns that ruleset an explicit block height. A release tag, user-agent string, miner message, peer count, wall-clock date, or operator configuration flag does not by itself change block validity.

This distinction is central to safe network evolution. Every node validates the chain under its own installed rules. Developers can publish code and miners can produce blocks, but neither group has an administrative key that can order an independently validating node to accept a rule change. A network upgrade succeeds when operators voluntarily install compatible software before the deterministic activation point and the resulting chain satisfies the rules each upgraded node enforces.

For Launch V1, these rules define the mainnet-mode chain from genesis rather
than an in-place upgrade. The 35-second cadence, seven 1,000,000-block reward eras,
0.0625 ATHO permanent tail after a 15.875 million ATHO soft cap,
adaptive 1-to-3-million-vbyte allowance, independent hard
block budgets, and pruning state are installed in V1 from genesis. All four
genesis anchors identify this rule set. The current and minimum P2P protocol
versions are `4`; ruleset, block, and transaction versions are `1`; the storage
schema is `1`.
Final V1 storage and wallet magic values plus network identity prevent
experimental files from being silently reused. Testnet, bootstrap nodes,
miners, explorers, and snapshots must start from the matching fresh anchors.
No prior history is part of the launch specification.

### 27.1. Version Domains

Atho uses separate version numbers because the software package, peer protocol, consensus rules, block format, transaction format, and local database solve different compatibility problems. Table 15 identifies each domain and its current value.

| Version Domain | Current Value | Purpose | Activation or Compatibility Rule |
|---|---:|---|---|
| Software release | `1.0.0` | Identifies the built application and all workspace crates. | Read from the workspace package version and exposed in user-agent and RPC output; it does not activate consensus. |
| P2P protocol | `1` | Identifies peer compatibility. | Both current and minimum are `1`; mandatory genesis/ruleset checks separately isolate old prelaunch histories. |
| Consensus ruleset | `1` | Names the logical set of block and transaction validity rules. | V1 is selected from genesis by the compiled fixed-height activation schedule. |
| Block version | `1` | Identifies the block-header version required by the active ruleset. | The version must equal the version selected for that exact block height. |
| Transaction version | `1` | Identifies the transaction version required by the active ruleset. | The version must equal the version selected for the validation or candidate-block height. |
| Storage schema | `1` | Identifies the Launch V1 chain database layout with pruning-safe compact filters and filter headers. | A mismatched schema or storage magic fails closed and requires a controlled rebuild/resync. |
| Encrypted wallet format | `1` | Stores both authorization branches under authenticated `ATHOWLV1` framing. | Explicit `ATHOWLT1` legacy readers preserve supported recovery without relabelling old ciphertext or retired keys. |
| Network identity | Network-specific | Separates mainnet, testnet, regnet, and prunetest histories. | Genesis hash, network ID, P2P magic, ports, and address prefixes must agree; changing identity creates another network rather than silently upgrading the existing chain. |

The software version is therefore not a substitute for any protocol version. Two releases may share consensus rules while differing in user interface or performance, and a consensus release may need coordinated changes across the node, miner, wallet, explorer, and integration tooling even when those components display one common package version.

### 27.2. Implemented Fixed-Height Activation

The current implementation uses a deterministic fixed-height schedule. The schedule is compiled into consensus code as an ordered array of entries. Each entry contains:

- a unique, stable ruleset name
- a unique ruleset version
- the exact required block version
- the exact required transaction version
- an activation height, or `None` while the entry is dormant

V1 is active from height `0`, and its canonical ruleset, block, and transaction
versions are all `1`. It is the only compiled launch schedule entry. Any future
activation requires a complete specification, a newly declared version and
explicit height, vectors, tests, ecosystem coordination, and a separately
reviewed release.

Schedule validation fails closed. A canonical schedule must begin at height `0`, use non-empty names, keep names and all version numbers unique, order active heights strictly upward, and never place an active entry after a dormant entry. Rule resolution considers only entries whose activation height is present and less than or equal to the candidate height, then selects the latest such entry. This makes the result independent of wall-clock time and peer opinion.

The candidate branch height is authoritative. During a reorganization, blocks are checked under the rules assigned to each height on the candidate branch; the node does not retain a mutable global switch that can drift away from chain context. Transactions and blocks carrying future versions are rejected before activation. At activation, the old versions cease to be the canonical versions for that height.

Atho does not currently implement Bitcoin-style version-bit voting or a miner-signaled lock-in state machine. Miner signaling has no consensus effect. A future signaling mechanism would itself be a consensus feature requiring a separate specification, implementation, activation, and audit. It must not be inferred from header versions or mining participation.

### 27.3. Upgrade Lifecycle and Release Gates

A consensus deployment should move through the following lifecycle. These are release and coordination requirements around the implemented fixed-height mechanism; the social review stages are not automated by chain consensus.

1. **Specification:** publish the exact old and new rules, affected serialization, activation semantics, security assumptions, and expected behavior of upgraded and unupgraded nodes.
2. **Classification:** identify whether the change is release-only, relay policy, P2P protocol, storage schema, fixed-height consensus, or a new-network reset. Ambiguous changes do not proceed.
3. **Dormant implementation:** add the complete rules behind a named schedule entry while leaving mainnet activation unset. Keep consensus constants centralized and eliminate alternate code paths that could disagree.
4. **Deterministic vectors:** publish valid and invalid blocks and transactions immediately before, at, and after the proposed boundary. Include reorgs that cross the boundary in both directions.
5. **Regnet and prunetest:** test activation, restart, pruning, snapshot import, chainstate reconstruction, mempool handling, mining templates, and wallet transaction creation in controlled networks.
6. **Public testnet rehearsal:** activate the same rule behavior on testnet at a testnet-specific height, observe mixed-version peers, and repeat recovery and rollback drills.
7. **Validation review:** run consensus, cryptography, storage, networking, and wallet checks appropriate to the affected surface. Resolve or explicitly disclose findings.
8. **Release freeze:** freeze rule bytes, versions, test vectors, documentation, and the proposed mainnet height. A change after freeze creates a new candidate and repeats the affected gates.
9. **Signed release:** publish signed source tags, binaries, checksums, the release-key fingerprint, schema instructions, minimum peer version, and the exact activation manifest.
10. **Upgrade window:** allow enough block and calendar time for nodes, miners, wallets, exchanges, explorers, and pools to install and verify the release. Monitor readiness externally; no observed percentage overrides consensus.
11. **Activation:** upgraded miners build the exact active block and transaction versions, while upgraded nodes enforce the new rules at the fixed height.
12. **Post-activation monitoring:** compare independently operated nodes for tip, chainwork, ruleset, peer compatibility, mempool health, reorgs, and invalid-block reports. Preserve release evidence and incident logs.

### 27.4. Upgrade Classes

Not every update requires a network fork. Table 16 defines the operational classification that should be applied before implementation.

| Upgrade Class | Examples | Network Effect | Required Treatment |
|---|---|---|---|
| Release-only | GUI changes, diagnostics, performance improvements that preserve deterministic results | No change to valid blocks or transactions | Normal signed release and regression testing. |
| Local policy | Relay limits, peer scoring, wallet confirmation preferences | Nodes may relay or display data differently but must agree on block validity | Document as non-consensus and test that policy cannot alter historical validation. |
| P2P protocol | New messages, framing, required services, minimum peer version | Incompatible peers may disconnect while still recognizing the same chain | Bump protocol compatibility fields when required and preserve explicit fallback behavior where supported. |
| Storage schema | New indexes, persisted fields, chainstate representation | Changes local files, not ledger validity | Bump schema version and provide a tested migration or documented rebuild/resync path. |
| Consensus tightening | A new restriction on blocks previously accepted by older nodes | Unupgraded nodes may accept blocks upgraded nodes reject | Schedule explicitly and treat as fork-sensitive even when sometimes described as soft-fork-style. |
| Consensus expansion or format change | New block/transaction version or newly valid behavior | Older nodes reject blocks accepted by upgraded nodes | Mandatory fixed-height upgrade with full ecosystem coordination. |
| Network identity reset | New genesis, chain ID, P2P magic, or address identity | Creates an independent history | Use only for a deliberate new network or pre-launch reset; never present it as an in-place mainnet upgrade. |

A future activation that changes accepted block or transaction versions would be mandatory-upgrade, hard-fork-style behavior because V1 nodes require version `1` and would reject the new objects. Calling such a transition a soft fork would be inaccurate. A future restriction that remains valid to V1 nodes could have soft-fork-style compatibility, but it would still require an explicit Atho specification and schedule rather than relying on terminology alone.

### 27.5. Node Behavior Around an Activation

**Before activation:** upgraded nodes continue enforcing the prior ruleset. Future-version blocks and transactions remain invalid. If the P2P protocol range and required services overlap, old and new software can remain connected. The scheduled entry is visible through node diagnostics, allowing operators to confirm the planned height before it is reached.

**For the activation block:** miners derive the next height from the validated tip, select the active rules for that height, and construct the required block header and coinbase transaction versions. Candidate selection revalidates mempool entries for the candidate height and skips entries that are stale or invalid under those rules. Full nodes independently apply the same height-derived checks to the header, transactions, witnesses, UTXO transitions, proof of work, and monetary accounting.

**After activation:** every later block remains subject to the latest scheduled rules whose height has been reached. A reorganization that crosses the boundary evaluates every candidate-branch block under the schedule entry for that block's height while reversing the prior branch through deterministic undo state. There is no grace period, peer-majority exception, checkpoint override, or runtime flag that makes a wrong-version block valid.

For a future versioned activation, an unupgraded V1 node would reject the activation block when its block or transaction versions no longer match the compiled V1 schedule. Once an upgraded peer advertised the new ruleset as appropriate for its best height, a V1 peer could also reject the handshake as a ruleset mismatch. If old miners continued extending V1, they could create a minority fork that upgraded nodes reject. This is why activation readiness and hash-power distribution must be observed before a fixed height even though those observations do not vote the rule into effect.

Wallets, exchanges, merchant systems, explorers, pools, and offline signers must be upgraded when their generated or interpreted data changes. The current V1 rules construct version-1 transaction objects; a future deployment that changes that format must update transaction construction and signing before activation. It is not sufficient to upgrade only block-producing nodes.

### 27.6. P2P Compatibility and Network Isolation

The TCP transport handshake runs before the version handshake. V1 nodes require
the default PQC-hybrid transport: an ephemeral X25519 exchange plus ML-KEM-768
feeds HKDF-SHA3-256, and the resulting directional keys protect existing Atho
frames with ChaCha20-Poly1305 records. Only regnet protocol tooling can disable
the wrapper for diagnostics; public network modes keep it required.

The practical compatibility model is:

```text
TCP connection
  -> required transport-v1 handshake succeeds?
       |
       +-- no  -> disconnect before any Atho application message is trusted
       |
       +-- yes -> encrypted peerauth node identity/features
                    |
                    v
                 encrypted version/verack
                    |
                    v
                 require network, genesis, protocol, ruleset,
                 full-block, full-witness, and NODE_PQC_TRANSPORT agreement
```

Because the transport starts before `version`, future transport upgrades need a
clear rollout plan. A wire-compatible upgrade can keep the V1 first handshake,
then negotiate additional encrypted capabilities inside the existing tunnel.
That is the least disruptive path for changes such as better padding policy,
traffic-shaping improvements, stricter known-peer policy, or a second privacy
relay mode. A wire-incompatible first-packet change is more disruptive: old V1
nodes will not know how to parse it, so the release must define whether the
network hard-requires the new transport from a known software boundary or
whether upgraded nodes attempt V1 first and switch only after encrypted
negotiation.

The recommended future upgrade ladder is:

```text
1. keep transport-v1 as the safe baseline
2. add new feature bits or encrypted capability messages above that baseline
3. test mixed old/new clusters and downgrade behavior
4. publish release notes and operator migration guidance
5. only later, if needed, raise the required transport floor
```

Possible future transport and privacy upgrades include:

- stronger padding schedules for command-size hiding under measured bandwidth
  budgets
- time-based rekey policy in addition to the implemented record and byte
  thresholds
- optional policy for operators who want to pin known node identities
- post-quantum parameter migration, for example evaluating ML-KEM-1024 or a
  future standardized KEM if risk and performance justify it
- transaction relay privacy such as staged diffusion, batching, or stem/fluff
  style relay, provided it does not delay block propagation or weaken mempool
  DoS controls
- privacy-network bootstrap options such as Tor/I2P support and signed seed
  metadata, provided they do not weaken eclipse resistance

The version handshake then carries the current protocol version, the minimum protocol version the sender can support, required service bits, network identity, genesis hash, best height, active ruleset version for that height, tip hash, and chainwork. A peer is rejected when:

- the selected network or genesis hash differs
- protocol compatibility ranges do not overlap
- mandatory full-block, full-witness, or `NODE_PQC_TRANSPORT` services are missing
- the advertised ruleset does not match the receiving node's compiled expectation for the advertised height

The active P2P protocol version and minimum supported version are both `1`.
The codec remains Launch V1-compatible, but this boundary intentionally rejects
binaries that do not implement the block-1 stalled-chain rules. Official
experimental builds that advertised minimum versions `4` or `5` also have no
overlap and are rejected. A future wire-incompatible release must define the
new version, minimum compatibility boundary, message behavior, and fallback
strategy. Raising the minimum version isolates old peers but does not by itself
activate new consensus rules.

Mainnet, testnet, regnet, and prunetest remain isolated by more than software version. They have distinct network IDs, genesis anchors, P2P magic values, ports, storage roots, and visible address prefixes. Data from one network must not become an upgrade path into another.

### 27.7. Storage and Local-State Upgrades

Storage schema versioning protects local chainstate from being interpreted under the wrong layout. The database records the expected network and genesis identity together with schema metadata. A schema mismatch fails closed rather than guessing how to decode state. The runtime recovery path can quarantine incompatible or corrupt storage before rebuilding, but operators should still back up wallet data and configuration and follow release-specific migration or resynchronization instructions.

A storage change is not automatically a consensus change. Indexes and cache layouts may change while the accepted chain remains identical. Conversely, changing consensus constants without changing the schema does not make old chain data valid under the new rules. Release notes must independently identify:

- whether the database can be opened in place
- whether an explicit migration exists
- whether a full resync is required
- whether snapshots remain compatible
- whether downgrading the binary can still read the upgraded database

Wallet backups are separate from chainstate backups. A node can resynchronize public chain data, but it cannot reconstruct lost private keys or mnemonic passphrases from the network.

### 27.8. Release Manifest and Operator Verification

Every consensus release should publish one unambiguous activation manifest containing:

- network name and genesis hash
- source commit and signed release tag
- software, P2P protocol, minimum protocol, ruleset, block, transaction, and storage versions
- testnet and mainnet activation heights
- hash or exact location of the reviewed specification and test vectors
- required wallet, miner, pool, explorer, and exchange versions
- migration, resync, mempool, backup, and downgrade instructions
- release checksums, detached signature, and independently published signing-key fingerprint

The repository provides deterministic checksum-manifest tooling and signed-tag instructions. The production release key and independently published fingerprint are not yet finalized, so the process is documented but not yet a completed mainnet trust root. The activation manifest is an operational artifact; current consensus does not download or trust a remote manifest automatically.

### 27.8.1. Verified Update Distribution

The repository already separates release signing from wallet, mining, and node
identity keys. Its release process creates a deterministic artifact manifest,
records the exact source commit and release tag, hashes each artifact with
SHA-256, and signs the exact manifest bytes with the dedicated Falcon-512
`ATHO_PACKAGE_SIG_V1` domain. Verification pins the expected public-key
fingerprint before accepting the manifest or any listed binary.

A future `atho-update` convenience tool should consume that signed release
format rather than compile a moving branch or execute the result of an
unverified `git pull`. Its safe sequence is:

```text
query a selected stable/testnet/candidate release channel
  -> download manifest, detached Falcon signature, and platform bundle
  -> verify the independently pinned release-key fingerprint
  -> verify the Falcon signature over the exact manifest
  -> verify tag, source commit, version, platform, architecture, size, and every checksum
  -> stop the local process cleanly
  -> retain the current binaries as a rollback set
  -> atomically install the verified files without touching wallet or chain data
  -> restart and perform a bounded health check
  -> roll back the binaries if startup fails
```

Automatic download is not automatic consensus activation. The updater must
refuse unsigned artifacts, unexpected files, silent downgrade, mismatched
platforms, and releases outside the selected channel. Unattended installation
should be opt-in. Wallets, configuration, chain databases, peer history, and
the persistent node identity must remain outside the replacement set unless a
release explicitly documents and verifies a separate migration.

The first trusted installation remains a bootstrap problem. A checksum served
beside a binary by the same compromised server does not establish authenticity.
Users or operating-system packages must obtain the release-key fingerprint
through an independent official channel. Key rotation must be authorized by
the existing pinned release key and independently announced. At the current
repository revision this updater workflow is a documented design target, not
an implemented background-update authority.

Operators can inspect local state through `getversion`, `getrulesetinfo`, `getconsensusstatus`, network diagnostics, and peer diagnostics. `getrulesetinfo` reports the active protocol, ruleset, block, and transaction versions together with the complete compiled schedule. Operators should compare this output across independently built nodes before and after activation rather than trusting one hosted endpoint.

When a transaction-version change is scheduled, operators should expect old-version pending transactions to stop qualifying for activation-height blocks. Wallet and exchange systems should stop creating the old format before the boundary, rebroadcast or rebuild transactions only under reviewed rules, and never mutate a signed transaction while assuming its original transaction identity or signature remains valid.

### 27.9. Rollback and Emergency Semantics

Before activation, a proposed height can be canceled or replaced only by publishing another reviewed release early enough for operators to adopt the revised compiled schedule. Competing releases that assign different rules to the same height are a chain-split risk. A last-minute schedule change is therefore an emergency coordination event, not an ordinary configuration update.

After activation, operators must not downgrade to software that lacks the active rules. A binary rollback is safe only when the rollback build still understands and enforces every rule already active on the accepted chain and can read the current storage schema. Restoring an old executable or database backup does not reverse consensus history. If an activated rule must later change, the network needs another explicit upgrade at a later height or, in an extreme failure, a separately specified recovery fork.

Atho has no central pause key, administrator override, or developer command that can rewrite an independently validated chain. Emergency releases follow the same signed distribution and local-validation model. Checkpoints and trusted snapshots may accelerate or anchor synchronization according to configured policy, but they do not authorize an otherwise invalid post-activation block.

Genesis or chain-identity changes are not rollback tools. Before a real-value launch, a project may deliberately reset an experimental network and publish new genesis anchors. After launch, changing genesis establishes a different network and leaves the original history governed by the software its participants continue to run.

### 27.10. Governance Responsibilities and Current Status

Atho currently has no on-chain governance vote and no miner-signaled activation state machine. Governance is the transparent process by which specifications are proposed, code is reviewed, releases are signed, and independent operators decide which software to run. Responsibilities are distributed:

- maintainers define candidate rules precisely, validate consensus, cryptography, storage, networking, wallet, and integration effects, keep documentation aligned, and publish signed artifacts
- miners and pools upgrade template construction and avoid producing obsolete-version blocks
- node operators verify release signatures, back up local state, test upgrades, and monitor their own validated tip
- wallets and hardware signers produce the active transaction format without exposing keys
- exchanges and merchants rehearse deposits, withdrawals, confirmations, reorgs, maintenance windows, and recovery
- explorers and monitoring services report ruleset and chain data without becoming sources of consensus truth

The mainnet schedule contains exactly one entry: V1 at height `0`. No future ruleset version or semantic placeholder is declared. The mechanism for deterministic fixed-height activation is implemented and tested; any future activation requires its own reviewed change specification, production signing identity, documented validation results, adoption window, and incident ownership before an additional schedule entry is added.

The upgrade philosophy should remain conservative:

- keep consensus rules centralized and height-derived
- make every consensus change explicit in versions, tests, and release documentation
- avoid ambiguous compatibility layers and runtime consensus toggles
- treat genesis and network identity changes as new histories
- keep wallet, API, explorer, storage, P2P, and mining behavior aligned with node validation
- preserve operator choice and independent validation throughout deployment

## 28. Development and Deployment Status

The current repository supports local development, regnet, and extended testnet
operation. Mainnet-style production deployment remains gated. Reproducible
signed releases, dependency and provenance gates, sustained hostile-network
testing, cross-platform recovery exercises, and production incident ownership
are not complete. The production deployment guide and testing document
maintain the detailed, remaining launch gates.

The following code and documentation surfaces remain part of ongoing maintenance:

- maintain public network configuration for mainnet, testnet, regnet, and prunetest
- keep wallet, node, miner, explorer, and API behavior aligned with consensus validation
- continue fuzz, differential, restart, reorg, storage, and network-synchronization testing
- document operator configuration, mining reward-address rules, RPC authentication, and wallet backup behavior
- maintain exchange, merchant, explorer, and application integration primitives
  through typed RPC/API responses while keeping customer ledgers and custody
  policy outside consensus
- complete and audit a signed binary updater before presenting automatic
  installation as a production feature
- treat payment channels and routed off-chain payments as future protocol work,
  not as an implemented Launch V1 capability
- keep public documents synchronized with consensus constants, monetary policy, transaction policy, and block-sizing rules
- keep wallet privacy documentation aligned with implemented address rotation, change handling, transaction construction, and mining reward behavior

## 29. Dual-Signature Launch Profiles

### 29.1. Cryptographic contract

Atho supports two peer authorization profiles from genesis. Lattice uses the
existing frozen Falcon-512 v0.3 backend. Hash uses Pure SLH-DSA-SHAKE-128s
from FIPS 205, implemented by the pinned native Rust library in
`vendor/fips205`. Each UTXO selects one profile; no hybrid signature is required.
Neither profile is a recovery key for the other.

| Property | Lattice | Hash |
|---|---:|---:|
| Profile ID | `0x01` | `0x02` |
| Public key | 897 bytes | 32 bytes |
| Secret key | 1,281 bytes | 64 bytes |
| Signature | 666 bytes, canonical padded Falcon | 7,856 bytes, exact |
| Target | NIST Category 1 | NIST Category 1 |
| Commitment | existing network-separated SHA3-256 | separately domain-separated SHA3-256 |
| Fee basis | full raw transaction bytes | discounted virtual transaction bytes |
| Typical one-input/two-output fee | 1,800 atoms | 2,176 atoms |

The frozen Falcon profile is Atho-specific and does not claim finalized FIPS 206
compatibility. The SLH implementation conforms to FIPS 205 but is not a
FIPS-validated cryptographic module. Both families depend on the quality of
their implementation, entropy source and operating environment. SHAKE256
and SHA3 share Keccak; a common master seed is another shared dependency.

The retired 65-byte authorization shape, its old address prefixes and its
witness lengths are rejected. Old profile identifiers are never silently
reinterpreted in a loaded wallet. The upstream Falcon source is preserved
for provenance and shared arithmetic; no retired Atho authorization wrapper
is exposed.

### 29.2. Typed locks and addresses

Every accepted payment lock is exactly 33 bytes:

```text
LatticeLock = 0x01 || existing_falcon_payment_digest[32]
HashLock    = 0x02 || SHA3-256(
  "ATHO_SLH_ADDR_V1" || 0x00 || network.domain_tag || 0x00 || public_key[32])
```

Falcon public-key commitments and deterministic key derivation remain unchanged;
the explicit tag intentionally changes transaction base bytes and visible
pre-launch address strings. Untyped 32-byte and retired 65-byte locks are invalid
for new genesis chains. Profile `0x03` is reserved for a future incompatible
final FN-DSA profile; zero and all remaining tags are currently rejected.

Both profiles use the same network letters: `A` mainnet, `T` testnet,
`R` regnet, `P` prunetest. Both are exactly 53 ASCII characters:

```text
body     = fixed_width_base56(lock[33], 46)
checksum = fixed_width_base56(first4(SHA3-256(prefix || ASCII(body))), 6)
address  = prefix || body || checksum
```

The historical Base56 name is retained; the frozen alphabet actually contains
54 symbols. The alphabet's first character is the integer zero padding digit.
Parsing checks length and ASCII before decoding, rejects overflow, validates
the network and checksum, requires an active tag, and re-encodes to reject
aliases. Addresses and compact wallet lookup identifiers never replace the
full stored UTXO lock in authorization checks.

### 29.3. Wallet derivation, persistence and user interface

The existing mnemonic entropy, PBKDF2-HMAC-SHA512 root derivation, optional
passphrase and Falcon seed/path derivation remain unchanged. The common
32-byte master seed is SHA3-256 of that root.

The Hash branch seed is
`SHA3-512("ATHO_WALLET_SEED_SLH_SHAKE128S_V1" || 0x00 || master_seed)`.
For each Hash key, hash
`"ATHO_HD_SLH_SHAKE128S_V1" || 0x00 || branch_seed || network.domain_tag ||
account_u32_le || role_u8 || index_u32_le`
with SHA3-384. Role is zero for receive and one for change. Split the 48-byte
result into three 16-byte FIPS 205 seeds: SK.seed, SK.prf and PK.seed.

One dual-profile wallet can select Lattice or Hash and retains independent receive/change
counters, reserved paths, issued addresses and labels for both branches.
The selected profile is persisted, and Receive and Send provide profile selectors.
An advanced single-profile wallet instead persists and enforces only its selected
branch; the unavailable selector is disabled. This policy does not change the
underlying mnemonic derivation or prevent deliberate dual-profile recovery.
Hash's auxiliary internal hashed-public-key label uses `SLH1`, distinct from
the legacy Falcon `V1` label. It is metadata, not a payment address or spend authority.
A profile switch never transfers value automatically. Both branches are
recoverable from the same mnemonic and passphrase; existing Falcon recovery
does not depend on the Hash implementation.

The pool contains inexpensive path reservations. SLH public keys are generated
lazily. The initial Hash discovery gap is 16 indexes per role to bound work on
the reference low-power host; extended recovery remains available. Desktop
recovery grows the two windows independently, maintaining 16 unused Hash or
32 unused Lattice indexes after observed activity, including spent addresses,
up to a 20,000-index scan ceiling. Issuance beyond an unused gap requires
explicit wider recovery. Headless commands expose an explicit discovery limit.
Dual-profile recovery must cover both branches, including previously issued
high-water marks; single-profile recovery covers the selected branch.
Exported backups use Launch V1 wallet-file version 1 and authenticated encryption.
Legacy `ATHOWLT1` versions 1/2/3 retain explicit migration paths into new
`ATHOWLV1` version 1; version 2's retired discriminator is rejected. The magic
is authenticated in the new encryption namespace. An inactive branch is encoded
as a bounded byte record; nested or duplicate-profile branches are rejected.

Private-key containers, derivation buffers, signing randomizers and encoded
inactive-branch records are zeroized on drop. Hedged
SLH signing obtains exactly 16 bytes from the OS CSPRNG before signing and
returns an error on entropy failure. There is no persistent leaf counter;
the FIPS 205 usage bound is at most 2^64 signatures per key. Deterministic
signatures are valid, while Atho's normal signing path is randomized.

### 29.4. Shared signing and consensus

All ordinary inputs in one transaction must resolve to the same profile.
Inputs controlled by the same exact lock share one signature; different keys
require separate groups. Consensus rejects duplicate full typed locks across
signer groups, even when the groups reference disjoint inputs. The witness contains no sender-selected algorithm
tag. Shape checks bound lengths before allocation, and resolved UTXOs
authoritatively confirm the profile and ownership commitment.

Falcon signing domains, SHA3-384 prehash and padded signature acceptance remain
unchanged. Hash transaction digests use the existing grouped-input construction,
wrapped as:

```text
SHA3-384("ATHO_TX_SIGN_SLH_SHAKE128S_V1" ||
  network.consensus_id_u8 || genesis_hash[48] || grouped_inner_digest[48])
```

Those exact 48 message bytes are signed with Pure SLH-DSA and empty FIPS context.
HashSLH-DSA is not used; the backend applies no additional Atho prehash.
Non-transaction message proofs use the existing network/address/key/message
digest and an explicit FIPS context matching the Atho message domain.

Validation checks canonical output profiles, unique outpoints, exact signer
coverage, sorted unique input indexes, group order, short references,
witness commitments, key/signature sizes, value conservation, fees, maturity,
resolved locks and cryptographic signatures. Positive caches retain the complete
profile-specific key, digest and signature context and never waive resource
limits. Group digests include network and genesis, preventing cross-chain replay.

Outputs can select either active profile, so Lattice-to-Hash and Hash-to-Lattice
payments use one ordinary transaction. Change normally returns to the source
profile. Mixed-profile input sets are rejected even when the wallet controls
all keys. Offline PSAT authenticates complete previous transactions, verifies
recipient amounts and fees, signs by profile and validates before finalization.

### 29.5. Exact serialization and fees

```text
N = inputs; O = outputs; G = distinct signer groups
base   = 14 + 89*N + 45*O
group  = 1575 (Falcon) or 7900 (SLH)
witness = 4 + group*G + 22*N
raw    = base + 6 + witness
weight = 3*base + raw
vbytes = (weight + 3) / 4, integer division
fee_floor_atoms = max(600, raw if Lattice else vbytes)
```

The minimum rate is one atom per chargeable byte. One ATHO is 100,000,000 atoms.
Fee selection uses input locks, not an untrusted fee flag. Contextual validation
checks those locks byte-for-byte against stored UTXOs before accepting the
discount. User tips and miner prioritization remain based on actual fees and
virtual size. Coinbase follows separate reward rules.

| Inputs/outputs/groups | Lattice raw/vB | Hash raw/vB | Minimum atoms Lattice/Hash |
|---|---:|---:|---:|
| 1/1/1 | 1755 / 550 | 8080 / 2131 | 1755 / 2131 |
| 1/2/1 | 1800 / 595 | 8125 / 2176 | 1800 / 2176 |
| 2/2/1 | 1911 / 690 | 8236 / 2271 | 1911 / 2271 |
| 5/2/1 | 2244 / 973 | 8569 / 2554 | 2244 / 2554 |
| 10/2/1 | 2799 / 1446 | 9124 / 3027 | 2799 / 3027 |
| 24/2/1 | 4353 / 2769 | 10678 / 4350 | 4353 / 4350 |
| 25/2/1 | 4464 / 2863 | 10789 / 4444 | 4464 / 4444 |
| 100/2/1 | 12789 / 9951 | 19114 / 11532 | 12789 / 11532 |
| 2/2/2 | 3486 / 1083 | 16136 / 4246 | 3486 / 4246 |
| 5/2/5 | 8544 / 2548 | 40169 / 10454 | 8544 / 10454 |
| 10/2/10 | 16974 / 4989 | 80224 / 20802 | 16974 / 20802 |

These 22 shape/profile combinations are checked against the real serializer,
not a separate fee estimator. Typical Hash fees are approximately 20.89% above
Lattice at the floor. Grouped signing makes multiple inputs under one key
substantially cheaper than the same inputs spread across many keys.

### 29.6. Resource limits and performance qualification

The 35-second target, adaptive 1–3 million vbytes, 12 million raw bytes,
12 million weight units, 250,000-byte transaction cap, input/output caps and
75% witness discount remain in force.

The verification budget is `floor(31,000 * active_vbytes / 1,000,000)` units per
block. Each Falcon group costs one unit; each SLH group costs 64. Mixed blocks satisfy
`falcon_groups + 64*hash_groups <= B(V)`. Groups count even on cache hits.
The miner and consensus validator apply the same accounting.

Space-only TPS figures in the supplied design paper are not current verified
throughput. Current one-input/two-output Hash shapes fit 458 to 1,375 payments
at 1M to 3M vbytes. The ASWB cap does not independently bound CPU for current
valid shapes; full-block benchmarks remain essential (Section 11.3).

A development build with optimized cryptographic dependencies on the local
reference host measured approximately 0.786 seconds for SLH key generation,
4.280 seconds for signing and 3.358 milliseconds per verification (Section 11.1).
These are short primitive observations, not release guarantees.
Full-block release measurements, minimum-host qualification, architecture
coverage and adversarial validation remain release gates.

### 29.7. Genesis, storage and deployment

Typed genesis payout locks require newly solved genesis commitments. The
four network profiles are regenerated and frozen by
`crates/atho-core/examples/dual_signature_genesis.rs`. They retain network
letters, consensus IDs, target cadence and monetary rules, but existing
pre-launch chain databases do not belong to these new genesis hashes.
Operators must explicitly start new test chains or archive previous test data;
this source change does not remotely wipe any database.

Witness pruning, archive serving, reorg limits and initial validation requirements
remain unchanged. A witness commitment authenticates supplied bytes but cannot
replace unavailable signature verification. Archive sources must retain complete
historical witnesses for independent validation from genesis. The complete
33-byte lock is retained in UTXOs and indexes.

### 29.8. Future standards and acceptance gates

A final incompatible FN-DSA implementation must use a distinct activated
profile, such as reserved ID 0x03, a separate HD branch and reviewed wallet
migration. Legacy Falcon remains verifiable for its history and spendable
under the announced lifecycle rules while safe. A severe cryptographic break
requires a separate coordinated emergency decision; spend-only rules do not
prevent forged legacy signatures.

Qualification includes NIST ACVP and independent vectors, Falcon regression,
wrong-key/context/network tests, mutation tests, address canonicalization,
cross-profile payments, offline signing, double-spend/value accounting,
group budgets, fee tables, wallet recovery/encryption, mainnet/testnet/pruned
sync and reorgs, cross-platform builds, fuzz campaigns and external review.
Track test results and remaining findings against the exact source revision.

## 30. Conclusion

Atho is designed as a proof-of-work payment network whose strongest traits are
not maximal complexity, but explicitness, deterministic validation,
post-quantum-aware transaction authorization, and operator-reviewable rules.
The current implementation uses SHA3-384 mining, Lattice Falcon-512 and
Hash SLH-DSA-SHAKE-128s witnesses,
canonical ownership binding, Base56 visible addresses, network-specific genesis
anchors, 35-second blocks, 1-confirmation normal transaction consensus
spendability, 200-confirmation coinbase maturity, a zero-emission genesis anchor, a
seven-era `8/4/2/1/0.5/0.25/0.125 ATHO` schedule producing the exact
15.875-million-ATHO soft cap, a permanent `0.0625 ATHO` tail, 8 decimal places,
no premine, no hard maximum supply, and an adaptive
virtual-size limit that grows from 1,000,000 to 3,000,000 vbytes while retaining
explicit hard checks at 12,000,000 weight units, 12,000,000 raw bytes, and
ASWB signature work units (31,000–93,000). Default pruned nodes discard finalized bodies while
preserving canonical headers, chainwork, UTXOs, and the bounded reorg window;
archive nodes can retain the full body history.

The codebase presents a payment-focused Layer 1 design: UTXO accounting,
locally verifiable proof-of-work, integer-only monetary rules, typed Falcon
authorization, explicit network identities, resilient peer discovery,
wallet-side transaction construction, a human-readable address typo check,
node-side consensus validation, wallet-level privacy hygiene, and indexed
explorer/API reporting. Payment-channel routing and automatic signed binary
installation remain explicitly identified future layers rather than hidden
assumptions in the Launch V1 consensus model. The paper’s role is to describe
those facts and keep the written model aligned with the repository.

## References

1. Atho contributors. *Atho reference implementation and documentation, current repository revision.*
2. S. Nakamoto. *Bitcoin: A Peer-to-Peer Electronic Cash System.* 2008. https://bitcoin.org/bitcoin.pdf
3. National Institute of Standards and Technology. *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions.* FIPS 202, 2015. https://csrc.nist.gov/pubs/fips/202/final
4. National Institute of Standards and Technology. *Post-Quantum Cryptography Standardization Process.* FIPS 206 / FN-DSA status. https://csrc.nist.gov/Projects/post-quantum-cryptography/post-quantum-cryptography-standardization
5. Falcon Team. *Falcon: Fast-Fourier Lattice-Based Compact Signatures over NTRU.* https://falcon-sign.info/
6. Rust Project Developers. *The Rust Programming Language.* https://doc.rust-lang.org/book/
7. LMDB project. *Lightning Memory-Mapped Database documentation.* https://www.openldap.org/software/repo.html
8. Thomas Pornin. *rust-fn-dsa.* Upstream implementation metadata for Atho's vendored `fn-dsa` code. https://github.com/pornin/rust-fn-dsa
9. Bitcoin Core Developers. *Bitcoin Core hashing and Merkle-tree implementation.* https://github.com/bitcoin/bitcoin/blob/master/src/hash.h and https://github.com/bitcoin/bitcoin/blob/master/src/consensus/merkle.cpp
10. Litecoin Project. *Litecoin Core Scrypt proof-of-work implementation.* https://github.com/litecoin-project/litecoin/blob/master/src/crypto/scrypt.cpp
11. National Institute of Standards and Technology. *Stateless Hash-Based Digital Signature Standard.* FIPS 205, 2024. https://csrc.nist.gov/pubs/fips/205/final
12. IntegrityChain. *fips205 native Rust implementation*, pinned v0.5.0. https://github.com/integritychain/fips205; local source and ACVP provenance: `vendor/fips205/ATHO_PROVENANCE.md`.

## Appendix A. Glossary

- **atom:** the smallest indivisible accounting unit in Atho; 1 ATHO equals 100,000,000 atoms.
- **Base56:** the user-facing visible address alphabet and encoding used by Atho addresses.
- **address typo check:** a display-only, network-bound comparison value derived from a valid address; both profiles use two letters and twelve digits. It is not consensus or recipient authentication.
- **change address:** a wallet-controlled address used to receive the unspent remainder of a transaction.
- **coinbase maturity:** the number of confirmations required before a mined subsidy output may be spent.
- **Falcon-512:** the lattice-based signature profile used by Standard Atho addresses and spends.
- **SLH-DSA-SHAKE-128s Hash:** the independent hash-based profile with 32-byte public keys, 64-byte private keys, 7,856-byte signatures, and its own commitment/signing/derivation domains. Lock and address widths match Lattice.
- **founder-hash metadata:** fixed `SHA3-384` and `SHA3-512` fields included in canonical Atho block headers.
- **HD wallet:** a deterministic wallet that can reproduce receive and change address sequences from seed material.
- **LMDB:** the key-value store used for indexed chainstate and metadata persistence.
- **linkability:** the ability of an observer to infer that addresses, outputs, or transactions share control or context.
- **bootstrap-plus-tail emission:** a monetary design where reward-bearing
  blocks follow explicit bootstrap reward eras and then a long fixed-reward
  tail phase; Atho's tail is permanent and supply has no hard maximum.
- **UTXO:** unspent transaction output; the accounting object that can later be spent exactly once.

## Appendix B. Protocol Constants

| Constant | Mainnet | Testnet | Regnet | Prunetest |
|---|---|---|---|---|
| Consensus identity | Distinct mainnet ID | Distinct testnet ID | Distinct regnet ID | Distinct prunetest ID |
| Target block time | 35 seconds | 35 seconds | 35 seconds | 35 seconds |
| Max block virtual size | 3,000,000 vbytes | 3,000,000 vbytes | 3,000,000 vbytes | 3,000,000 vbytes |
| Max block weight | 12,000,000 weight units | 12,000,000 weight units | 12,000,000 weight units | 12,000,000 weight units |
| Adaptive virtual-size range | 1,000,000 to 3,000,000 vbytes | 1,000,000 to 3,000,000 vbytes | 1,000,000 to 3,000,000 vbytes | 1,000,000 to 3,000,000 vbytes |
| Max serialized block size | 12,000,000 bytes | 12,000,000 bytes | 12,000,000 bytes | 12,000,000 bytes |
| Signature work units (Lattice 1, Hash 64 per group) | 31,000–93,000 | 31,000–93,000 | 31,000–93,000 | 31,000–93,000 |
| Prune/reorg boundary | 500,000 blocks | 500,000 blocks | 500,000 blocks | 500,000 blocks |
| Sizing model | SegWit-style vbytes | SegWit-style vbytes | SegWit-style vbytes | SegWit-style vbytes |
| Normal transaction consensus spendability | 1 confirmation | 1 confirmation | 1 confirmation | 1 confirmation |
| Default wallet confirmation filter | 6 confirmations | 6 confirmations | 6 confirmations | 6 confirmations |
| Coinbase maturity | 200 confirmations | 200 confirmations | 200 confirmations | 200 confirmations |
| Proof-of-work hash | SHA3-384 | SHA3-384 | SHA3-384 | SHA3-384 |
| Signature scheme | Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s | Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s | Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s | Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s |
| Address format | Base56 with mainnet prefix | Base56 with testnet prefix | Base56 with regnet prefix | Base56 with prunetest prefix |
| Address typo-check format | Both profiles `XX-XXXX-XXXX-XXXX` | Both profiles `XX-XXXX-XXXX-XXXX` | Both profiles `XX-XXXX-XXXX-XXXX` | Both profiles `XX-XXXX-XXXX-XXXX` |
| Founder hashes | Fixed canonical header values | Fixed canonical header values | Fixed canonical header values | Fixed canonical header values |

## Appendix C. Code Reference Map

| Module or File | Role in the Current Repository |
|---|---|
| `crates/atho-core/src/constants.rs` | Consensus constants for timing, subsidy, confirmations, and units. |
| `crates/atho-core/src/network.rs` | Network IDs, visible prefixes, ports, P2P magic values, and network parameter boundaries. |
| `crates/atho-core/src/block.rs` | Canonical block header encoding, founder-hash fields, and block serialization. |
| `crates/atho-core/src/transaction.rs` | Canonical transaction and witness object model. |
| `crates/atho-core/src/address.rs` | Base56 address derivation, native checksum and canonical decode rules, plus the network-bound display typo check. |
| `crates/atho-core/src/version.rs` | Workspace-driven software version and user-agent construction. |
| `crates/atho-core/src/consensus/rules.rs` | Launch V1 protocol/ruleset versions and fixed-height schedule validation. |
| `crates/atho-core/src/consensus/subsidy.rs` | Bootstrap-plus-tail reward policy, annual issuance helpers, tail activation math, and cumulative supply reporting. |
| `crates/atho-core/src/consensus/pow.rs` | Difficulty targeting and proof-of-work validation rules. |
| `crates/atho-core/src/consensus/signatures.rs` | Canonical signing-message construction and witness verification context. |
| `crates/atho-crypto/src/falcon.rs` | Falcon-512 key and signature wrappers plus verification behavior. |
| `crates/atho-crypto/src/slh_dsa.rs` | Hash SLH-DSA-SHAKE-128s key and signature wrappers plus verification behavior. |
| `crates/atho-storage/src/validation.rs` | Contextual transaction and block validation against chainstate. |
| `crates/atho-storage/src/block_files.rs` | Flat block archive layout, file rotation, and offset bookkeeping. |
| `crates/atho-storage/src/compact_filter.rs` | Pruning-safe `atho-gcs-v1` construction, hashing, and filter-header chaining. |
| `crates/atho-storage/src/reorg.rs` | Bounded persistent reorg events, transaction outcomes, and settlement recovery metadata. |
| `crates/atho-storage/src/settlement.rs` | Bounded advisory fork, conflict, observer, and partial-work evidence. |
| `crates/atho-storage/src/chain_events.rs` | Bounded monotonic block and mempool change history for incremental consumers. |
| `crates/atho-node/src/mempool.rs` | First-seen admission, parent/child package validation, dependency-safe mining order, and recursive removals. |
| `crates/atho-node/src/node.rs` | Higher-chainwork branch switching, package restoration, conflict classification, and atomic reorg completion. |
| `crates/atho-node/src/settlement.rs` | Fail-closed assurance policy, observer signatures, and partial-work verification. |
| `crates/atho-node/src/wallet_history.rs` | Canonical, pending, reorged, and conflicted activity with settlement quarantine policy. |
| `crates/atho-wallet/src/wallet.rs` | Wallet state, address derivation, explicit selected-UTXO spend requests, change splitting, and signed or unsigned transaction construction. |
| `crates/atho-wallet/src/psat.rs` | Versioned partially signed Atho transactions, offline profile-specific signing, signature combining, strict file validation, and fee and size policy finalization. |
| `crates/atho-wallet/src/hardware_signer.rs` | Request-bound hardware signing artifacts, exact transaction approval, response verification, and segmented QR framing. |
| `crates/atho-wallet/src/payment_uri.rs` | Bounded `atho:` payment request parsing, eight-decimal amounts, labels, messages, and required-field rejection. |
| `crates/atho-wallet/src/hd.rs` | HD wallet receive/change path model and seed wrapper. |
| `crates/atho-wallet/src/keypool.rs` | Receive/change keypool reservation and refill behavior. |
| `crates/atho-wallet/src/wallet/datafile.rs` | Datafile V1 authenticated encryption, prelaunch-format rejection, bounded reads, atomic private writes, and production plaintext rejection. |
| `crates/atho-qt/src/app.rs` | Wallet lifecycle, background jobs, persistent offline receive-address export, PSAT coordination, and client feedback. |
| `crates/atho-qt/src/app/pages/send.rs` | Desktop send controls plus the guided online-prepare, offline-review/sign, and online-broadcast PSAT workflow. |
| `crates/atho-qt/src/app/pages/receive.rs` | Receive-address generation, QR output, request history, and address pool usage display. |
| `crates/atho-node/src/mining.rs` | Mining template construction and network-checked reward address decoding. |
| `crates/atho-node/src/api.rs` | Node-facing API surface and reporting. |
| `crates/atho-node/src/service.rs` | RPC commands for software, consensus, ruleset, network, and peer-version diagnostics. |
| `crates/atho-p2p/src/config.rs` | Network bootstrap configuration, current/minimum protocol versions, encrypted-transport policy, and peer limits. |
| `crates/atho-p2p/src/encrypted_transport.rs` | X25519 + ML-KEM-768 transport handshake, ChaCha20-Poly1305 records, length masking, padding, and transport edge-case tests. |
| `crates/atho-p2p/src/external_address.rs` | Advertisement modes, observation/reachability quorum, signed endpoint announcements, expiration, and migration. |
| `crates/atho-p2p/src/protocol.rs` | Version-handshake validation for protocol range, services, network identity, genesis, and active ruleset. |
| `crates/atho-p2p/src/downloader.rs` | Bounded adaptive peer windows, ordered reassignment, delivery statistics, and penalty-aware block scheduling. |
| `crates/atho-node/src/tcp_p2p.rs` | Encrypted peer sessions, endpoint verification exchange, availability backoff, protocol-fault classification, and reconnect behavior. |
| `crates/atho-node/src/bin/atho-snapshot.rs` | Reproducible archive snapshot reports, independent-operator comparison, UTXO commitment verification, and full consensus replay. |
| `crates/atho-storage/src/db.rs` | Storage schema checks, network/genesis metadata, and fail-closed database opening. |
| `crates/atho-rpc` | Typed local RPC transport and request/response model. |
| `crates/atho-installer` | Release installation and distribution tooling. |
| `crates/atho-release` | Dedicated Falcon release-key generation plus detached manifest signing and fingerprint-pinned verification. |
| `scripts/release_checksums.py` | Deterministic signed-release checksum manifest creation and verification. |
| `scripts/checksum_and_sign.py` | Release metadata validation and orchestration around checksum creation, Falcon signing, and verification. |
| `docs/address-typo-check.md` | Canonical display/URI formats, derivation rules, vectors, UI behavior, and non-goals for the address typo check. |

## Appendix D. Transaction Validation Pseudocode

```text
function validate_transaction(raw_bytes, network, utxo_view):
    tx = decode_canonical_transaction(raw_bytes)
    reject_if_trailing_bytes(raw_bytes, tx)
    reject_if_wrong_network(tx, network)
    reject_if_duplicate_inputs(tx.inputs)
    reject_if_invalid_output_amounts(tx.outputs)
    reject_if_fee_below_serialized_byte_floor(tx)

    resolved_inputs = batch_lookup_utxos(tx.inputs, utxo_view)
    reject_if_missing_inputs(resolved_inputs)
    reject_if_immature_coinbase_spend(resolved_inputs)

    for input in tx.inputs:
        utxo = resolved_inputs[input]
        witness = parse_witness(input.witness)
        reject_if_malformed_witness(witness)
        reject_if_lock_not_canonical(utxo.lock_digest)
        reject_if_public_key_does_not_match_lock(witness.public_key, utxo.lock_digest)
        digest = rebuild_signing_digest(tx, input.index, utxo, network)
        reject_if_falcon_verification_fails(witness.public_key, witness.signature, digest)

    reject_if_created_value_exceeds_available_value(tx, resolved_inputs)
    return validated_transaction
```

## Appendix E. Block Validation Pseudocode

```text
function validate_block(raw_block_bytes, network, chainstate):
    block = decode_canonical_block(raw_block_bytes)
    reject_if_wrong_network(block.header, network)
    reject_if_bad_header_structure(block.header)
    reject_if_invalid_pow(block.header)
    reject_if_bad_timestamp_or_target(block.header, chainstate)
    reject_if_bad_coinbase_position(block.transactions)
    reject_if_duplicate_txids(block.transactions)
    reject_if_duplicate_spends(block.transactions)

    utxo_batch = batch_lookup_all_inputs(block.transactions, chainstate)
    optional_tips = 0
    for tx in block.transactions excluding coinbase:
        validated_tx = validate_transaction(tx.raw_bytes, network, utxo_batch)
        optional_tips += validated_tx.optional_tip

    reject_if_coinbase_overpays(block.coinbase, block.height, optional_tips)
    reject_if_bad_commitment_roots(block)
    atomically_apply_block(block, utxo_batch, chainstate)
    return accepted_block
```

## Appendix F. Mempool Admission Pseudocode

```text
function admit_to_mempool(raw_tx_bytes, network, chainstate, mempool):
    validated_tx = validate_transaction(raw_tx_bytes, network, chainstate.utxo_view)
    reject_if_mempool_conflict(validated_tx.inputs, mempool)
    reject_if_policy_invalid(validated_tx)
    mempool.insert(validated_tx)
    return admitted
```

## Appendix G. Flowchart Source Text

The figures in this edition are rendered locally as a mix of report-style box diagrams and monospaced text flowcharts. Their intended meanings are summarized below.

**Figures 1-5.** Figure 1 follows wallet creation through mempool admission, mining, durable storage, and downstream sync. Figure 2 separates node responsibility boundaries. Figure 3 follows canonical profile-specific signing through node-side verification. Figure 4 covers the transaction lifecycle through settlement. Figure 5 charts adaptive block-limit growth under sustained demand.

**Figures 6-10.** Figure 6 covers bootstrap issuance, tail activation, and long-horizon supply growth. Figure 7 separates the required fee, optional tip, and fee and size policy admission cost. Figure 8 follows mempool admission. Figure 9 shows ordered block validation. Figure 10 identifies parallel validation work and the ordered final commit.

**Figures 11-13.** Figure 11 covers node synchronization and block propagation. Figure 12 shows the hybrid block-file and LMDB commit model. Figure 13 covers wallet-to-node interaction from seed material to validated status.

**Figures 14-16.** Figure 14 shows the fixed-height upgrade and release gates.
Figure 15 compares how one mnemonic feeds separate Lattice and Hash branches,
their signing mechanisms, and shared consensus checks. Figure 16 compares exact
signature, transaction, and fee costs without treating cost as a security ranking.
Additional named text diagrams cover wallet privacy boundaries, HD separation,
the send builder and coinbase rotation.

Two inline flowcharts supplement them. **Adaptive Block-Limit Epoch Flow** summarizes the `864`-block expand, shrink, or hold rule under fixed hard caps. **Canonical Tip Extension and Competing Branch Flow** applies the active limit to direct tip extensions and buffers competing branches for work-and-ancestry evaluation.

## Appendix H. Documentation Coverage and Authority

This specification describes Atho's complete architectural and protocol model,
but it does not duplicate every command, deployment recipe, or incident
procedure. Consensus validity is defined by the versioned source code and its
tests. This specification explains that behavior and its design boundaries.
The focused guides below provide the changeable operational procedures. If a
guide conflicts with consensus code, the code governs validation and the
documentation defect must be corrected before release.

| Public Document | Authoritative Scope and Relationship to This Specification |
|---|---|
| `docs/README.md` | Documentation home, current release identity, readiness statement, and navigation. |
| `docs/index.md` | Task-oriented index of every maintained public guide. |
| `docs/consensus.md` | Concise consensus constants, validity rules, monetary policy, difficulty, timestamps, sizing, and versioning corresponding to Sections 7-15 and 27. |
| `docs/mainnet-readiness.md` | Current candidate checks, remaining engineering work and operational release qualification; it does not redefine consensus rules. |
| `docs/benchmarking.md` | Reproducible older-hardware baseline, measured production-path timings, modern-host comparison rules, and the boundary between local harness rates and network TPS. |
| `docs/architecture.md` | Crate ownership, runtime data flow, validation boundaries, storage, P2P, wallet, and API responsibilities corresponding to Sections 5-6 and 14-23. |
| `docs/address-typo-check.md` | Exact display-check derivation, canonical formatting, fixed vectors, UI rules, and security limitations for Section 21. |
| `docs/wallet.md` | Wallet operation, bounded coin selection, batching, confirmation policy, backup expectations, and privacy boundaries for Sections 18-20. |
| `docs/offline-transactions.md` | PSAT construction, authenticated previous outputs, offline signing, hardware-signer exchange, and finalization for Section 18.2. |
| `docs/message-signing.md` | Local Lattice and Hash address-control proofs and their non-payment security boundary for Section 18.4. |
| `docs/signature-profiles.md` | Launch V1 mechanisms, equal wallet workflows, one-phrase recovery, common typo-check formats, stateless-signing limits, costs and visibility boundaries for both profiles. |
| `docs/network-connectivity.md` | Listening, PCP/NAT-PMP, manual forwarding, advertisement modes, reachability evidence, and NAT limitations for Sections 16.6-16.7. |
| `docs/dns-seeder.md` | Independent crawler verification, DNS publication, diversity policy, and untrusted bootstrap semantics for Section 16.7. |
| `docs/p2p-hardening.md` | Transport, admission, relay, synchronization, peer selection, resource budgets, and attack resistance for Section 16. |
| `docs/reorg-safety.md` | Chain switching, bounded rollback, confirmation policy, conflict outcomes, and fail-closed recovery for Sections 16-18 and 24. |
| `docs/settlement-assurance.md` | Optional advisory risk gates, independent observer evidence, and limitations; it never replaces consensus validation. |
| `docs/mining.md` | Solo mining, reward addresses, maturity, CPU/GPU operation, and miner safety for Sections 12-13. |
| `docs/mining-rpc.md` | Authenticated template, submission, status, and metrics interfaces for Section 22.3. |
| `docs/mining-pools.md` | Atho pool gateway, worker authentication, share validation, failover, durable accounting input, and payout boundary for Section 22.3. |
| `docs/api.md` | Typed RPC/HTTP endpoints and exact request/response behavior for Section 22. |
| `docs/mobile-light-client-api.md` | Tip-consistent wallet synchronization, compact filters, proofs, batched status checks, and independent light-client verification. |
| `docs/production-api.md` | Authentication, write gating, CORS, exposure limits, and reverse-proxy policy for Sections 22 and 24. |
| `docs/exchange-integration.md` | Deposits, withdrawals, idempotency, reorganization handling, change feeds, and node/exchange responsibility boundary for Section 22.2. |
| `docs/production-sync.md` | Release-only synchronization, telemetry interpretation, profiling, batching, and constrained-hardware builds for Section 25.1. |
| `docs/production-deployment.md` | Service isolation, firewalling, monitoring, backup, recovery, and mainnet launch gates for Sections 24 and 28. |
| `docs/setup.md`, `docs/commands.md`, and `docs/configuration.md` | Installation, executable workflows, supported settings, environment variables, ports, and data paths. These are interfaces to the specified system, not new consensus rules. |
| `docs/troubleshooting.md` | Diagnosing build, synchronization, peer, wallet, API, and mining failures without weakening validation. |
| `docs/testnet-reset-2026-12-10.md` | Current 35-second testnet reset record, release hash, wallet-preservation evidence, locally mined blocks, independent difficulty audit, and AWS full-node synchronization proof. |
| `docs/testing.md` | Required local, integration, adversarial, fuzz, scale, recovery, and external assurance evidence for Sections 26 and 28. |
| `docs/whitepaper/ATHO_TECHNICAL_SPECIFICATION.md#29-dual-signature-launch-profiles` | End-to-end SLH-DSA-SHAKE-128s Hash coverage across addresses, recovery, signing, validation, indexing, APIs, and desktop display. |
| `docs/falcon-v04-migration-assessment.md` | Compatibility analysis showing why the pre-standard upstream v0.4 release cannot silently replace Atho Falcon V1 and is not designated as the eventual final-standard successor. |
| `docs/signature-profile-migration.md` | Operational stages and release evidence for evaluating final FN-DSA, introducing a versioned successor, retiring new V1 activity, preserving historical validation, and responding to a signature vulnerability under Sections 8.3 and 27. |
| Section 29, SLH-DSA-SHAKE-128s Hash Authorization Profile | Normative additive Hash profile, exact SLH-DSA-SHAKE-128s encoding and sizing, Standard/Hash interoperability, mixed-profile throughput, and deployment requirements integrated directly into this specification and its tracked PDF. |
| `docs/adaptive-signature-work-budget.md` | ASWB-01 equations, reset namespace, integrated validation/mining/persistence surfaces and remaining mainnet qualification gates (Section 11.3). |
| `docs/monetary-supply-150-years.md` | Source-derived issuance checkpoints and long-range supply calculations for Section 13. |
| `docs/release.md` | Signed tags, deterministic manifests, Falcon release signatures, fingerprints, artifact verification, and upgrade notes for Section 27.8. |
| `docs/snapshot-release.md` | Independently reproduced archive snapshots, chain replay, UTXO commitments, signatures, and fail-closed import for Sections 17 and 27. |

The concise white paper intentionally remains an overview. This technical
specification, the source reference map in Appendix C, the exact consensus and
format guides above, and the implementation tests together form the maintained
public description of Atho Launch V1. No historical proposal, marketing claim,
or superseded PDF overrides that set.
