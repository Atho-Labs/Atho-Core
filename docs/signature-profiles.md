# Atho Signature Profiles — Launch V1

Atho supports two peer transaction-authorization schemes from genesis:
**Lattice (Falcon-512)** and **Hash (FIPS 205 SLH-DSA-SHAKE-128s)**. The wallet
owner chooses. Neither is an upgrade tier, backup key, separate coin, or
universal recommendation. Both authorize the same ATHO, public UTXO ledger,
35-second proof-of-work chain, and consensus rules.

The [adaptive signature work budget](adaptive-signature-work-budget.md)
improves shared block utilization in the reset development namespace without
changing these profiles or their fee floors. Mainnet performance qualification
is separate from this development activation.

## How the algorithms work

Lattice uses Atho's frozen Falcon-512 profile over NTRU lattices. A signer uses
the secret lattice basis and randomized sampling to produce a short vector
bound to the message; verification checks its public-key equation, encoding
and norm. Atho keeps its existing v0.3 backend, SHA3-384 prehash and domain
contexts. It is not a claim of finalized FN-DSA/FIPS 206 wire compatibility.

Hash uses Pure FIPS 205 SLH-DSA-SHAKE-128s, the standardized stateless hash-based
scheme developed from SPHINCS+. SHAKE256 drives FORS, WOTS+ and a Merkle
hypertree. The verifier reconstructs the public root from the message and
signature. Atho does not use an older SPHINCS+ wire format or HashSLH-DSA.
The implementation is native Rust, not a FIPS-validated cryptographic module.

| Property | Lattice | Hash |
| --- | --- | --- |
| Public / secret key bytes | 897 / 1,281 | 32 / 64 |
| Signature bytes | 666, padded canonical Falcon | 7,856, exact FIPS 205 |
| Intended NIST security category | 1 | 1 |
| Persistent cryptographic signing counter | None | None |
| Normal signing randomness | OS-seeded Falcon RNG, including its salt | OS-provided 16-byte hedging randomizer |
| Canonical lock / address length | 33 bytes / 53 characters | 33 bytes / 53 characters |
| Human typo check | `XX-XXXX-XXXX-XXXX` | `XX-XXXX-XXXX-XXXX` |
| Input profile tag | `0x01` | `0x02` |
| Required fee basis | `max(600, raw transaction bytes)` atoms | `max(600, transaction vbytes)` atoms |
| Shared verification work charge | 1 unit per group | 64 units per group |

The size/work differences are engineering tradeoffs, not a security ranking.
Equal features do not mean equal processing time or block packing. Current
measurements, exact fee vectors, hardware and limitations are in
[Benchmarking](benchmarking.md). A cryptographic family label is not a promise
against every future attack; both depend on correct implementations and secure
devices. SHA3 and SHAKE share Keccak; a common wallet seed is also a shared dependency.

## One phrase, independent branches

Desktop Create and Import default to both profiles; Advanced Create and Single
profile recovery restrict the wallet to Lattice or Hash. Headless creation and
restore use `--single-profile --profile lattice|hash` for the same restriction.
A dual-profile mnemonic-backed wallet retains both branches, with separate
receive/change reservations, counters and labels. Switching the active profile
does not transfer coins. The same 12-, 24- or 48-word mnemonic **and the exact
seed passphrase** reconstruct both profiles. A different seed passphrase means
a different wallet; an encryption password protects the file, not the mnemonic.

Users wanting separate seeds can create two single-profile wallets and choose
a different profile for each. That does not make one branch a recovery key for the
other. Back up each wallet's phrase/passphrase; prefer an authenticated encrypted
file backup to preserve issued-index high-water marks and labels. A phrase does
not contain labels, pending reservations, contact names or scan history.

Dual-profile recovery scans both branches; single-profile recovery scans only
the selected one. The mnemonic itself does not encode wallet scope or prevent
derivation of the other profile. Record the mode with the backup; restoring both
is a safe fallback if the mode is unknown. Encrypted-file backups retain scope
automatically. Existing dual-profile wallets remain dual. Initial Hash coverage is bounded to avoid
expensive unused key generation; the desktop extends each branch independently
as activity is found, including spent historical addresses. Unused gaps larger
than the lookahead require explicit wider recovery. Headless scans use
`--discovery-limit`. Never conclude that funds are lost from an incomplete scan.
See [Wallet](wallet.md) for the exact limits.

## Feature parity

| Workflow | Both profiles |
| --- | --- |
| Desktop / headless creation and restore | Same mnemonic choices; both profiles by default, optional single-profile scope |
| Receive, QR, payment URI, contacts, typo checks | Same visible formats and native checksum validation |
| Send, multiple recipients, coin control, change, fee previews | Same workflow; inputs stay within the selected profile |
| Cross-profile payment | Either profile can pay either address type, including mixed output types |
| Grouped inputs | One signature for each distinct full typed owner lock |
| Offline PSAT and reference hardware/QR exchange | Authenticate previous outputs, review fees and recipients, sign and finalize locally |
| Message Sign / Verify | Same armor; algorithm derived from the checked address and key shape |
| Encrypted backup, unlock, profile switching | Preserve both independent branch states |
| Node admission, mining, relay, API, indexes, reorg and pruning | Same authoritative UTXO checks; profile-aware fees and work accounting |

Reference hardware-signer exchange is a software protocol; this does not claim
commercial hardware-device firmware supports Atho or either algorithm.

## Address appearance is not anonymity

Both profiles use `A/T/R/P` network prefixes, 53-character addresses and the
same 17-character typo-check display / 14-character URI check. There is no
three-letter Hash marker. Domains remain separated and Hash checks commit to
the full typed lock. The native checksum is checked before displaying the aid.
The check is not an identity proof, payment authorization or on-chain field.

**Software can determine the profile by decoding the address before spending.**
The type is committed publicly; the matching key/signature is disclosed on
spend. Uniform presentation does not hide the type from observers, conceal
amounts, or make transactions unlinkable. Delaying type disclosure would require
a separately designed protocol, not a checksum or UI change.

## Consensus and failure handling

Validation chooses the algorithm from the resolved full UTXO lock, never from a
UI override or a claimed fee profile. Tags other than 1 or 2, untyped 32-byte
locks, retired 65-byte locks and malformed encodings fail closed. Every input
must match its spent output and owner key. Mixed-profile inputs, duplicate
outpoints, duplicate owner groups, overlapping references, missing signatures,
wrong-network/genesis digests, overspends and immature spends are rejected.
Outputs can use either active profile. Transaction IDs exclude witnesses but
witness roots commit to signatures; caches never waive work limits.

Neither scheme needs a persistent leaf-use counter. **Stateless does not mean
nonce-free, unlimited, or deterministic by default**: signatures include
randomized material, and entropy failure must abort. SLH's per-key FIPS 205
usage bound is at most 2^64 signatures. Wallet derivation indexes, UTXOs,
encryption nonces, PSAT reservations and mining nonces still have their normal
separate purposes. Duplicate transactions and double spends remain consensus
issues, not solved by signature randomness.

Signing/recovery seeds are domain separated; private material is zeroized and
redacted. Local message proofs are bounded before allocation, reject unknown
fields, bind the exact message/address/network/key and cannot authorize payment.
The reference offline signer requires exact transaction approval. Do not log,
upload, or send private keys to public node APIs.

Peer authentication and release-manifest keys are separate infrastructure
identities and currently remain Falcon-based. Wallet profile selection does not
silently change the P2P or software-release trust model. No payment fallback to
Falcon occurs when a Hash witness fails, or vice versa.

## Version and release boundaries

The software is v1.0.0 and papers are v1.0. The Launch V1 peer protocol,
storage schema and new encrypted-wallet format are all version 1. Explicit
namespaces prevent aliasing old version-1 files: storage uses `ASW1` and new
wallets use authenticated `ATHOWLV1`. Old `ATH1` databases require a rebuild.
Old `ATHOWLT1` wallet versions 1, 2 and 3 are recognized only through explicit
migration rules; retired version-2 key material is never retyped as Hash.
Existing wallet fingerprint domains remain stable identifiers, not new release
versions. Vendored dependencies retain genuine upstream versions. Historical
tests and provenance remain evidence, not active retired authorization paths.

See [Testing](testing.md) for short parity checks and outstanding independent
review, platform, side-channel, adversarial-network and desktop release gates.
