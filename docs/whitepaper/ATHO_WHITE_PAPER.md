# Atho
## A Post-Quantum-Aware Peer-to-Peer Electronic Cash System

**Ghost Genull**<br/>
**Contact:** genull@proton.me<br/>
**White Paper | Version 1.0 | 10 December 2026**

**Software status:** Atho Launch V1 is experimental software. This paper presents the design at a high level. Exact rules, constants, formats, limitations, and implementation references are defined in the *Atho Protocol Design and Technical Specification* [1].

## Abstract

Atho is a peer-to-peer electronic cash system built as a public proof-of-work
UTXO ledger. It combines independent full-node validation with SHA3-384 mining
and Falcon-512 Lattice or SLH-DSA-SHAKE-128s Hash transaction authorization.
Both profiles reduce reliance on elliptic-curve signatures in the ownership
path; Hash uses larger signatures and has lower packing density. Transactions spend previously created
outputs, miners order valid transactions into blocks, and nodes select the
valid chain with the greatest accumulated work. The network uses encrypted,
authenticated peer connections while preserving permissionless participation
and local validation. A deterministic issuance schedule, integer accounting,
bounded transaction and block costs, pruning, and human-readable address checks
are intended to keep the system understandable to users and operators. This
paper describes the purpose and principal mechanisms of Atho. The complete
technical and operational definition is maintained separately in the Atho
technical specification [1].

## 1. Introduction

Internet commerce often depends on institutions that maintain private account
ledgers and decide whether a payment is accepted, reversed, or censored. A
public proof-of-work ledger offers another model: participants can verify the
same transaction history using published rules without appointing one ledger
operator as the source of truth. Bitcoin demonstrated this model through a
peer-to-peer timestamp chain, proof of work, and a UTXO accounting system [2].

Atho follows that conservative payment-oriented structure while changing the
cryptographic profile and several operational details. Ownership is authorized
with Falcon-512 Lattice or SLH-DSA-SHAKE-128s Hash signatures. Blocks and mining commitments use SHA3-384. Network
identities, genesis anchors, addresses, storage, and peer handshakes are
separated across mainnet, testnet, regnet, and prunetest. The base layer remains
focused on value transfer rather than general-purpose program execution.

The objective is not to claim permanent resistance to every future computing
model. Lattice and stateless hash-based signatures offer different
post-quantum-aware alternatives to conventional elliptic-curve ownership
signatures. Atho freezes each specific encoding and validation profile in its
consensus implementation; future standard or library changes cannot silently
alter which historical transactions are valid [1, Sections 7–9].

The rest of this paper describes transactions, ordering, network operation,
incentives, capacity, verification, wallet safety, and limitations. Detailed
wire formats, numeric test vectors, database behavior, APIs, deployment
procedures, and upgrade rules are intentionally left to the technical
specification [1].

## 2. Relationship to Bitcoin and Litecoin

Atho follows the UTXO-based peer-to-peer cash architecture established by
Bitcoin and adapted by Litecoin. All three systems represent spendable value as
discrete outputs, order transactions through proof of work, let independently
operated nodes enforce consensus rules, and select valid history by accumulated
chainwork. Atho therefore belongs to the same broad family of payment systems;
it is not an account-based smart-contract chain [1–3].

The principal differences are in cryptography and operating parameters. Bitcoin
uses SHA-256d proof of work and secp256k1 authorization, while Litecoin retains
the Bitcoin-derived UTXO model with Scrypt proof of work and a shorter target
interval. Atho uses SHA3-384 proof of work, Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s transaction
authorization, a 35-second target
interval, bounded adaptive block capacity,
serialized-byte fee and size policy, encrypted authenticated peer links, and
a display-only address typo check [1–3].

Bitcoin's double-SHA-256 construction, commonly called SHA256d, applies
SHA-256 twice. Bitcoin uses it not only for proof of work, but also for several
historical identifiers, Merkle commitments, and checksums. Litecoin uses
Scrypt for proof of work while retaining Bitcoin-derived SHA256d machinery in
other parts of its protocol; it does not apply Scrypt twice as a separate
consensus step. Atho instead applies one SHA3-384 operation to each canonical
consensus preimage. SHA3's sponge construction does not have the ordinary
SHA-256 length-extension property, and a second SHA3-384 pass would neither
double the 384-bit output nor double its security. Atho's exact preimages,
domain boundaries, and compatibility consequences are defined in the
technical specification [1, Section 7], with the inherited implementations
documented in [3] and [7].

| Property | Bitcoin | Litecoin | Atho |
|---|---|---|---|
| Ledger model | UTXO | UTXO | UTXO |
| Target block interval | 10 minutes | 2.5 minutes | 35 seconds |
| Target block frequency relative to Bitcoin | 1× | 4× | approximately 17.14× |
| Proof-of-work hash | SHA-256d | Scrypt | SHA3-384 |
| Ownership authorization | secp256k1 signatures | secp256k1-based signatures | Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s |
| Supply policy | 21 million hard cap | 84 million hard cap | 15.875 million ATHO soft cap, then permanent tail |
| Atho exact soft-cap milestone | — | — | 15,875,000 ATHO through height 7,000,000 |
| Transaction admission cost | Fees | Fees | Serialized-byte fee floor and bounded resource policy |

In interval terms, Litecoin targets blocks four times as frequently as Bitcoin
and Atho targets them approximately 17.14 times as frequently. That cadence relationship does
not imply a corresponding supply relationship: Atho describes the exact
15,875,000 ATHO issued by its seven finite eras as a 15.875 million ATHO
**soft cap**. It is not a hard maximum. The permanent 0.0625-ATHO subsidy then
adds 56,301.25 ATHO per 900,820-block protocol year forever, while that fixed
annual amount becomes an ever-smaller percentage of total supply. These figures describe cadence and nominal units, not
economic value, transaction throughput, or equal confirmation security.

These parameters do not establish that Atho is categorically faster or more
secure. A shorter interval creates earlier opportunities for transaction
inclusion, but one confirmation on different networks does not represent equal
settlement assurance. Falcon witnesses are substantially larger than common
elliptic-curve signatures and impose real bandwidth, storage, and verification
costs. Practical throughput and settlement confidence depend on implementation
quality, block contents, hardware, peer diversity, distributed hashpower, and
accumulated work. Atho's narrower claim is that its payment-focused UTXO design
offers predictable validation and useful opportunities for parallel processing;
production benchmarks and operating history must establish actual performance.
The current short development benchmark was measured on an Intel Core i3-2100
with two physical cores, four hardware threads, and 7.7 GiB of usable RAM.
It demonstrates both signing paths on older hardware, not a release full-node
throughput result; it does not predict a modern-system percentage or replace
multi-host network testing.

## 3. Transactions

Atho represents value as unspent transaction outputs. Each output contains an
integer amount measured in atoms and a locking digest derived from the intended
recipient's profile-specific public key. One ATHO contains 100,000,000 atoms. A later
transaction spends an output by identifying it, providing the required public
key and profile-specific signature, and creating new outputs whose total does not exceed
the value consumed after fees.

Lattice outputs use the frozen Falcon-512 authorization profile. Hash outputs
use profile 0x02 and require SLH-DSA-SHAKE-128s authorization. Both use
53-character addresses and 33-byte locks, with separate SHA3-256 domains.
Both profiles share the same UTXO ledger, fees, block validation, and chain;
Neither profile is a second network or a replacement tier for the other.

```text
previous output
  -> identifies value and ownership digest
  -> spending transaction names the output
  -> public key must derive the same ownership digest
  -> profile-specific signature must authorize the canonical transaction
  -> new outputs become spendable after confirmation policy permits
```

The signing message is reconstructed by the validating node. It commits to the
transaction, the covered inputs, the active network, and the network's genesis
identity. A wallet cannot redefine what it signed by attaching descriptive
metadata. Malformed keys, malformed signatures, duplicate inputs, nonexistent
outputs, excessive output value, wrong-network data, and noncanonical encodings
are rejected before a transaction may enter the mempool or a valid block.

Falcon public keys and signatures are larger than common elliptic-curve
equivalents. Atho therefore accounts explicitly for serialized bytes, virtual
size, signature-check work, and bounded decoding. Grouped witnesses allow one
authorization group to cover multiple inputs controlled by the same key while
preserving exact input coverage. The canonical formats and validation order are
specified in [1, Sections 8–10 and 15].

### 3.1. Two Peer Signature Constructions

Wallet owners choose Lattice (Falcon-512) or Hash (Pure FIPS 205
SLH-DSA-SHAKE-128s). Neither is an upgrade tier or a recovery key for the other.
Both target NIST Category 1 using different assumptions: Falcon uses NTRU
lattices and randomized short-vector sampling; SLH uses SHAKE256-based FORS,
WOTS+ and a Merkle hypertree. A verifier checks the Falcon equation and norm or
reconstructs the SLH public root, then applies the same UTXO ownership rules.
Atho uses pinned native Rust implementations, not a generic interchangeable
library default. The frozen Falcon profile is not a claim of final FIPS 206
compatibility; the FIPS 205 implementation is not a validated FIPS module.

| Property | Lattice | Hash |
| --- | --- | --- |
| Public / secret key bytes | 897 / 1,281 | 32 / 64 |
| Signature bytes | 666 | 7,856 |
| Persistent signing counter | None | None |
| Lock / address bytes or characters | 33 / 53 | 33 / 53 |
| Human comparison format | `XX-XXXX-XXXX-XXXX` | `XX-XXXX-XXXX-XXXX` |
| Typical 1-input/2-output fee, atoms | 1,800 | 2,176 |

Both normal signing paths use fresh randomized material and fail on entropy
failure. Stateless means no persistent leaf-use counter, not no nonce or
unlimited signing: FIPS 205 bounds a key to at most 2^64 signatures. Wallet HD
indexes, encryption nonces and proof-of-work nonces have separate purposes.
Neither scheme guarantees security after implementation compromise or future
cryptanalysis, and both share Keccak-related primitives and wallet seed risks.

### 3.2. Equal Payment Workflows, Explicit Costs

Both profiles support creation, restore, receiving, contacts, QR, cross-profile
payments, coin control, grouped signing, encrypted backup, message Sign/Verify
and offline PSAT/reference hardware exchange. Creation and recovery default to
both profiles; advanced users can restrict their wallet to one profile. Record
that mode with the backup. This is wallet policy, not cryptographic exclusion:
one mnemonic and exact seed passphrase can derive both independent receive/change
branches. Encrypted-file backups retain the scope automatically; restoring both
is a safe fallback if the mode is forgotten. Separate seeds are obtained by creating
separate wallets. A profile switch moves no coins. Inputs in one transaction
must share a profile; outputs can use either. Nodes never fall back to a
different algorithm when verification fails.

Equal functionality does not imply equal sizes, latency or TPS. Current
development-profile microbenchmarks on the documented i3-2100 host measured
median sign/verify times of 4.636/0.120 ms for Lattice and 4,280.086/3.358 ms
for Hash (three sign and 32 uncached verification samples). These are short,
non-release primitive measurements, not network performance or security ranks.
Section 7 gives work/byte capacity ceilings; `docs/benchmarking.md` records the
command, build, hardware and limits. There is no measured modern-host percentage.

## 4. Timestamp Chain and Proof of Work

Transactions become ordered when a miner includes them in a block. Each block
header commits to the previous block, transaction and witness roots, network
identity, time, difficulty target, and other versioned header fields. Changing
an accepted transaction changes its commitments and therefore the block hash.
Changing an older block requires rebuilding that block and the proof of work of
every successor while competing with the continuing honest chain.

Atho applies SHA3-384 to the canonical block header. A header is valid only
when its interpreted hash is below the target selected by the consensus rules.
Nodes compare valid branches by accumulated chainwork rather than block count
alone. The target block interval is 35 seconds. Each block retarget averages 24
committed targets, applies a damping factor of two, bounds the elapsed-time
multiplier to 68% through 148%, and finally clamps the candidate to 68% through
148% of the immediately preceding target. Thus every consecutive target can
harden by at most 32% or ease by at most 48%, even while the moving mean differs
from the tip. One or two isolated multi-window outage gaps are then neutralized. This
prevents a days-long shutdown from being interpreted repeatedly as continuing
low hashrate while still allowing sustained slow production to lower
difficulty. A block timestamp must exceed the prior 11-block median, and live
nodes independently reject or defer timestamps more than 30 minutes ahead of
their local clock. Every node verifies the proof, header context, transaction
commitments, monetary rules, and UTXO transition for itself [1, Sections
11–15].

```text
Block n-1                 Block n                  Block n+1
+----------------+       +----------------+       +----------------+
| previous hash  |<------| previous hash  |<------| previous hash  |
| commitments    |       | commitments    |       | commitments    |
| time / target  |       | time / target  |       | time / target  |
| proof of work  |       | proof of work  |       | proof of work  |
+----------------+       +----------------+       +----------------+
```

The security argument is probabilistic. An attacker attempting to replace
confirmed history must produce a valid competing branch with greater
accumulated work. Confirmation depth raises the amount of work and time at risk
but does not create mathematical finality. Users and services choose a
confirmation policy appropriate to value, observed hashpower, and network
conditions.

## 5. Network

The Atho network relays transactions, headers, blocks, and peer addresses over
direct node-to-node connections. Nodes may leave and return; after reconnecting
they request headers and missing blocks, validate them locally, and converge on
the valid branch with the greatest accumulated work.

The basic operation is:

1. Wallets create and sign transactions locally.
2. Nodes validate received transactions before retaining or relaying them.
3. Miners select valid mempool transactions and construct candidate blocks.
4. A miner finding sufficient proof of work broadcasts the block.
5. Nodes independently validate the complete block and extend or reorganize
   their local chain according to accumulated work.
6. Nodes request missing data and continue relaying valid inventory.

Atho encrypts each direct P2P connection using an ephemeral hybrid handshake
and authenticates a persistent, non-wallet Falcon node identity inside that
tunnel. Encryption protects message contents on each network hop; it does not
make traffic anonymous, conceal IP addresses from direct peers, or replace
consensus validation. Unknown identities may participate, and no central
membership authority decides which valid blocks a node must accept [1,
Section 16].

Discovery combines operator-supplied priority peers, DNS seeds, static
bootstrap addresses, previously useful peers, and relayed addresses. A stale
manual peer, VPN address, or port-forwarding endpoint does not disable public
fallback discovery unless the operator deliberately selects isolated
peer-only mode. Public nodes may explicitly advertise a stable endpoint or use
opt-in, multi-peer-observed endpoint migration with reachability checks and
short-lived identity signatures. Private wallets remain non-advertising by
default.

## 6. Incentive and Monetary Policy

Proof of work consumes resources, so the protocol rewards valid block
production. Atho has no premine and the genesis block creates no spendable
subsidy. Starting at height 1, seven equal-length issuance eras pay 8, 4, 2, 1,
0.5, 0.25, and 0.125 ATHO per block. Each era lasts 1,000,000 blocks. A permanent
0.0625 ATHO tail begins at height 7,000,001 [1, Section 13].

At the 35-second target block interval, the tail begins after about 7.77 nominal
365-day years. Actual block arrival times vary. The schedule has no maximum
supply: protocol accounting models 154.25 ATHO per day or 56,301.25 ATHO per 900,820-block year,
in addition to transaction fees.

| Phase | Block subsidy |
|---|---:|
| Heights 1–1,000,000 | 8 ATHO |
| Heights 1,000,001–2,000,000 | 4 ATHO |
| Heights 2,000,001–3,000,000 | 2 ATHO |
| Heights 3,000,001–4,000,000 | 1 ATHO |
| Heights 4,000,001–5,000,000 | 0.5 ATHO |
| Heights 5,000,001–6,000,000 | 0.25 ATHO |
| Heights 6,000,001–7,000,000 | 0.125 ATHO |
| Heights 7,000,001 onward | 0.0625 ATHO permanent tail |

Miners may also claim the fees of transactions included in their block.
Coinbase rewards mature after 200 inclusive confirmations before they can be spent. Full nodes
derive the permitted subsidy from block height using integer arithmetic and
reject blocks that create excess value. The issuance schedule is therefore a
validation rule, not a promise made by a hosted service or wallet display.

## 7. Transaction Admission and Capacity

Atho requires every non-coinbase transaction to pay at least the greater of
600 atoms or one atom per raw Lattice byte or virtual Hash byte. A wallet may add a tip above that
floor. Dust/output caps, transaction-size limits, bounded mempool/package
policy and scarce block space complement that fee floor. Transactions carry no
separate proof-of-work target or nonce; only block headers perform proof of
work [1, Sections 9 and 13–14].

Block capacity starts at 1,000,000 virtual bytes and may grow under sustained
valid demand to 3,000,000 virtual bytes. Independent hard limits bound weight,
raw serialized bytes, and profile-weighted signature work. These account for
different resources; a work allowance is not a hardware-independent CPU-time
guarantee. Nodes apply cheap
structural checks before expensive cryptographic work, bound queues and peer
responses, and preserve ordered state commits even where independent
verification can run concurrently.

For representative one-input/two-output payments, the exact minimum fees are
1,800 atoms for Lattice and 2,176 atoms for Hash. Lattice pays raw bytes;
Hash pays virtual bytes under the same 75% witness discount. Both use the
same asset, ledger and output amount encoding.

Including the typed coinbase and block wrappers, the launch 1,000,000-vbyte
limit admits at most 1,669 ordinary Lattice payments per target block
(about 47.69 TPS); at 3,000,000 vbytes it admits 5,009 payments (143.11 TPS).
Hash admits 458 / 1,375 ordinary payments at those limits, while equal-count
mixed blocks admit 718 / 2,158 payments in total. These are canonical packing
ceilings, not measured sustained throughput or latency guarantees. ASWB work
allowance scales with the active virtual limit; release performance measurements
remain necessary.

No capacity rule eliminates the need to measure real workloads. Falcon-heavy
transactions, storage latency, peer quality, bandwidth, and hardware
differences all influence observed throughput. The technical specification and
benchmark documentation provide the exact accounting model and current test
results [1, Sections 11, 14, 15, and 25].

### 7.1. Capacity-proportional signature work candidate

The Adaptive Signature Work Budget (ASWB) removes an artificial constraint on
how much of the available block space Hash and mixed-profile traffic can use.
The former fixed allowance was 5,000 work units per block, even as the active
block limit grew. At 64 units per Hash signer group, that allowed only 78
ordinary single-group Hash payments per block, about 2.23 payments per second
at the target cadence. ASWB scales the allowance with available virtual space
instead. It does not accelerate either signature algorithm, shorten the block
interval, discount fees further, or weaken transaction authorization.

ASWB-01 applies in the reset pre-mainnet network namespace. It replaces
the former fixed ceiling with `floor(31,000 * V / 1,000,000)`, where `V` is
the active virtual limit derived from the candidate's own parent branch. The
1–3 million vbyte range, 12 million raw-byte and weight limits, 1/64 group work
charges, signatures, fees and monetary rules stay unchanged. Checked Rust
resource and epoch accounting is shared by validation, mining and replay;
exact work-aware state is persisted with UTXOs and undo records.

| Candidate active limit | Work budget | Lattice payments | Hash payments | Equal-count mixed payments |
| ---: | ---: | ---: | ---: | ---: |
| 1,000,000 vbytes | 31,000 | 1,669 | 458 | 718 |
| 2,000,000 vbytes | 62,000 | 3,339 | 917 | 1,438 |
| 3,000,000 vbytes | 93,000 | 5,009 | 1,375 | 2,158 |

These are modeled one-input/two-output transaction counts, excluding coinbase,
with exact canonical serialization overhead. They are not measured network
throughput. The proposal also measures adaptive demand as the per-block maximum
of byte and work utilization, summed exactly over each 864-block epoch. It
keeps inclusive 85% growth / 35% shrink thresholds and existing bucket steps.
In other words, sustained fullness in either accounting dimension can inform
adaptation; the limit does not jump immediately to its maximum. Under the
modeled payment shape, Hash capacity becomes about 13.09 TPS at the initial
limit and 39.29 TPS at the upper limit; an equal-count mixture supports about
20.51 and 61.66 combined TPS respectively. Lattice-only capacity changes little
because transaction size was already its principal constraint. These figures
describe potential packing, not measured sustained service: input count,
signer groups, transaction demand, hardware and propagation affect real results.

### 7.2. Virtual space and physical block size

Virtual bytes are an accounting measure, not the number of bytes transmitted
or stored. Both profiles use the same rule: base data counts at full weight,
while witness data receives a 75% discount. A virtual-byte limit therefore
permits a larger physical block, especially when signatures dominate its size.
The separate raw-byte ceiling remains 12 million bytes.

Under the current accounting, weight equals raw bytes plus three times base
bytes, and virtual size is one quarter of weight, rounded up. Consequently a
block within the 3-million-vbyte maximum cannot exceed 12 million raw bytes.
Because real blocks also contain base data, virtual space is exhausted before
the raw ceiling, whether payments are Lattice, Hash, or a mixture. Here a
mixture means separate transactions of each profile in the same block, not
mixed signature algorithms within one transaction.

| Modeled payment traffic | Raw MB near 1M-vbyte capacity | Raw MB near 3M-vbyte capacity |
| --- | ---: | ---: |
| Lattice only | 3.01 | 9.04 |
| Hash only | 3.72 | 11.18 |
| Equal-count Lattice and Hash | 3.57 | 10.72 |

These decimal-MB examples use the same one-input/two-output payments and
include block and reward overhead. They stop where another whole payment
(or equal-count pair) cannot fit. Hash comes closest to the raw ceiling because
its larger witnesses receive the discount. The remaining raw room is not
additional usable transaction capacity: using it would exceed the virtual
budget. There is therefore no extra raw-size bottleneck lowering the modeled
TPS above. Other transaction shapes change packing, but not this relationship
between the virtual and raw limits. The technical specification supplies exact
byte totals, rounding and the general bound [1, Section 11.3].

The candidate work allowance is high enough that current modeled valid shapes
reach their byte ceiling first. It therefore does not independently protect
CPU time. Full contextual validation, branch/reorg and crash/replay integration,
bounded admission queues, cold full-block benchmarks, mixed-profile congestion
tests and multi-node propagation qualification are tracked release checks.
Development activation uses distinct P2P magic and ASW1 storage;
old chain data is not reinterpreted, while wallet keys and derivation remain unchanged.
The technical specification details the equations, implementation boundary and
unresolved release gates [1, Section 11.3].

## 8. Storage and Verification

A full node keeps the state necessary to decide whether new transactions and
blocks are valid. Atho stores canonical raw block bodies in flat files and
indexed chain metadata, chainwork, UTXOs, and recovery information in LMDB.
Accepted state is committed in an ordered manner so a restart can distinguish
durable chain truth from incomplete work.

Default nodes may prune finalized historical bodies after the configured
retention requirements are satisfied. They retain canonical headers,
accumulated work, current UTXOs, and the state required to validate the present
chain. Archive nodes retain complete block bodies. Atho's current pruning and
reorganization horizon is 500,000 blocks; this is an operational consensus
boundary, not a claim that economic finality suddenly occurs at that depth [1,
Section 17].

Wallets and lightweight applications can query a trusted local node or another
service, but concise proofs and API responses do not independently recreate all
full-node checks. Users requiring maximum assurance run a validating node and
verify the chain from the network identity they intend to use. Audited
snapshots may accelerate startup only under explicit policy; they cannot make
an invalid post-snapshot block valid.

## 9. Wallets and Address Safety

Atho wallets derive receive and change addresses from local seed material and
sign transactions locally. The visible Base56 address contains a network
prefix and native checksum; consensus outputs lock to a decoded 33-byte typed
commitment rather than the display string. Both profiles use 53 characters.
Mainnet and test networks use
different visible prefixes and genesis-bound signing contexts.

Long addresses are difficult to compare reliably. After validating the native
address checksum, Atho derives a display-only typo check from the network ID,
genesis hash, and payment digest:

```text
SHA3-256("ATHO_TYPO_CHECK_V1" || network_id || genesis_hash || payment_digest)
```

Hash uses a separate `ATHO_SLH_TYPO_CHECK_V1` domain binding the network
prefix and full typed lock. Both format the result as `XX-XXXX-XXXX-XXXX`;
URI checks contain 14 characters. There is no special Hash display marker,
but decoding the address still reveals its public profile before spending.

For example:

```text
T2AfW9nJb7xdPrSwwpeThAUkFuW5ECWSVvmwhQfCX8aWUx6AhQ5Jh
RD-9844-9845-9600
```

The grouped check lets a sender compare a shorter value supplied through an
independent channel before signing. It is not part of consensus, is not stored
on-chain, and does not authenticate the recipient. A compromised device could
replace both the address and its displayed check. The native checksum,
wrong-network rejection, full-address verification for high-value transfers,
encrypted wallet backups, and careful mnemonic handling remain necessary [1,
Sections 18–21].

## 10. Privacy and Limitations

Atho is a transparent ledger. Inputs, outputs, amounts, transaction
relationships, block placement, and spent public keys can be observed by full
nodes and explorers. Fresh receive and change addresses, coin control, change
separation, and local labels can reduce avoidable linkage, but they do not make
transactions anonymous. Direct peers can observe connection IP addresses and
traffic timing even though message contents are encrypted on the link.

The base protocol does not presently implement hidden amounts, ring
signatures, shielded transfers, mixing, Tor or I2P routing, payment channels,
or a routed off-chain liquidity network. Those features require separate
threat models and, where they affect settlement, explicit consensus upgrades.
They must not be implied by wallet presentation or transport encryption [1,
Sections 19, 24, and 25].

Atho's security depends on correct software, protected wallet secrets,
distributed hashpower, diverse reachable peers, reliable release signing, and
ongoing testing. A post-quantum-aware signature choice does not remove
implementation risk, side channels, supply-chain attacks, denial of service,
majority-hashpower attacks, social engineering, or future cryptanalytic
advances. These limitations are part of the design rather than marketing
exceptions.

## 11. Software and Network Evolution

Each node enforces the rules compiled into the software it chooses to run.
Atho separates the software release version from P2P, consensus, block,
transaction, storage, and network identities. Installing a binary does not by
itself activate a consensus change. A future rule change requires a published
specification, test vectors, review, compatible software across affected
participants, and deterministic activation rules [1, Section 27].

The current software release identity is `1.0.0`; it names the
application build and does not independently define or activate consensus.

### 11.1. Signature Standardization and Long-Term Compatibility

Launch V1 deliberately freezes Atho's Lattice Falcon-512 and SLH-DSA-SHAKE-128s
Hash behavior into consensus. A future final FN-DSA or FIPS 206 publication
will not automatically replace those rules. Atho will evaluate the official
standard and propose a separately versioned signature profile only when
independent review demonstrates enough security, interoperability, maturity,
or operational benefit to justify a consensus transition.

The production path preserves continuity. Existing V1 outputs remain governed
by the exact V1 rules under which they were created, while a future profile
would use new identifiers, addresses, signing domains, encodings, test vectors,
and wallet keys. Users would move value with ordinary V1-authorized transactions
into new-profile outputs; private keys would not be relabeled or silently
converted. Nodes would retain V1 verification for historical blocks even if
wallets eventually stop creating new V1 addresses or consensus later prohibits
new V1 outputs.

Publication alone is not sufficient reason to activate. A proposal must include
independent implementations and vectors, measured resource limits, wallet and
service migration, public-testnet rehearsal, ecosystem readiness, and a
deterministic activation height. If V1 remains secure, migration can be gradual.
If a practical vulnerability emerges, the response can accelerate from key
rotation and stopping new V1 outputs to an emergency fixed-height freeze and a
separately reviewed recovery process. No developer or operator key can silently
rewrite these rules [1, Sections 8.3 and 27].

Release artifacts are intended to ship with a deterministic checksum manifest
and a detached Falcon signature under a dedicated release key. The public-key
fingerprint must be distributed independently of the download location. A
future updater may automate download, verification, atomic installation, and
binary rollback, but must not replace wallets or chain data silently and must
not treat an unverified moving source branch as a release.

At the date of this paper, mainnet readiness depends on reproducible signed
releases, dependency and provenance checks, hostile-network testing,
cross-platform recovery exercises, diversified bootstrap infrastructure, and
clear operational ownership [1, Section 28].

## 12. Conclusion

Release checklist: `docs/mainnet-readiness.md`.

Atho applies the peer-to-peer proof-of-work cash model to a deliberately narrow
post-quantum-aware payment system. Lattice Falcon-512 and Hash SLH-DSA-SHAKE-128s
Hash profiles authorize UTXO ownership, SHA3-384 orders transactions through
accumulated work, and independently run
nodes validate one public history. Integer monetary rules, bounded admission
costs, pruning, encrypted peer transport, resilient discovery, and
human-readable address checks address practical operation without appointing a
central ledger authority.

The system's value depends less on the number of mechanisms it contains than on
whether its rules remain explicit, deterministic, reviewable, and independently
enforced. This paper provides the overview. The Atho technical specification,
source code, test vectors, and signed releases provide the exact definition
required by implementers and operators [1].

## References

1. Atho contributors. *Atho Protocol Design and Technical Specification*, Version 1.0, 2026. Repository source: [`ATHO_TECHNICAL_SPECIFICATION.md`](ATHO_TECHNICAL_SPECIFICATION.md); public PDF: [`ATHO_TECHNICAL_SPECIFICATION.pdf`](../../ATHO_TECHNICAL_SPECIFICATION.pdf).
2. S. Nakamoto. *Bitcoin: A Peer-to-Peer Electronic Cash System*. 2008. https://bitcoin.org/bitcoin.pdf
3. Litecoin Project. *Litecoin Core source and project documentation*. https://github.com/litecoin-project/litecoin
4. National Institute of Standards and Technology. *SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions*. FIPS 202, 2015. https://doi.org/10.6028/NIST.FIPS.202
5. National Institute of Standards and Technology. *Post-Quantum Cryptography Standardization: Digital Signatures*. https://csrc.nist.gov/projects/post-quantum-cryptography
6. Falcon Team. *Falcon: Fast-Fourier Lattice-Based Compact Signatures over NTRU*. https://falcon-sign.info/
7. Bitcoin Core Developers. *Bitcoin Core hashing implementation*. https://github.com/bitcoin/bitcoin/blob/master/src/hash.h
8. National Institute of Standards and Technology. *Stateless Hash-Based Digital Signature Standard.* FIPS 205, 2024. https://csrc.nist.gov/pubs/fips/205/final
