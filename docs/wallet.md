# Wallet Operation and Coin Selection

Atho's wallet is an HD, public-UTXO wallet. It derives receive and change
addresses locally, signs with the wallet's Falcon-512 Standard or SLH-DSA-SHAKE-128s
Atho Hash profile, and obtains spendable state from a
validated local node. Wallet policy can be stricter than consensus, but it
cannot bypass node validation, coinbase maturity, dust, fee, transaction-size,
or network rules.

## Sensitive data handling

Recovery phrases, seed passphrases, encryption passwords and private keys must
not appear in diagnostics. Desktop wallet/security forms, preparation results,
headless password sources and create/restore/RPC option debug output are
redacted. Intentional recovery-phrase display/export is different from logging:
the headless creation and explicit mnemonic-export commands return a phrase to
the user, so do not redirect those outputs to shared logs. Prefer password stdin
over command-line arguments or environment variables on shared machines; wiping
application buffers does not remove the operating system's process arguments.

Mnemonic parse/checksum scratch buffers, PBKDF sentence/salt buffers, desktop
password forms and background preparation credentials use explicit wiping or
drop guards. Replacing or cancelling forms wipes their guarded secrets; password
clear actions overwrite buffers rather than only changing their length.
Headless resolved passwords and argument copies are guarded as well. Callers of
APIs returning an owned mnemonic sentence or raw seed remain responsible for
protecting and wiping that returned value. Rust drop guards do not guarantee
erasure of compiler-created copies, allocator history, swap, crash dumps, OS
clipboard contents or memory after forced process termination. Use encrypted
storage, restricted diagnostics and host access controls in addition to these
application protections.

### Password encryption and file replacement boundaries

Password-protected datafiles use AES-256-GCM with a fresh OS-random 16-byte salt
and 12-byte nonce per save. PBKDF2-HMAC-SHA256 derives the 256-bit encryption key
with 600,000 iterations at the normal save/load entry points. The format identity,
version, network and encryption mode are authenticated as associated data.
Incorrect passwords and failed authentication report the same generic error;
untrusted plaintext is not parsed as wallet state before authentication succeeds.
Upstream AES, AES-GCM, GHASH and POLYVAL cleanup features are enabled alongside
application-owned key/payload guards. This is not a whole-process erasure or
hardware side-channel guarantee.

Plaintext development files cannot authenticate a password: loading one with a
nonempty password is rejected rather than silently ignoring that password.
Production-network plaintext loading follows the same policy as saving.
An authenticated recovery copy restores a missing primary using exclusive
no-overwrite publication. A primary appearing during authentication causes the
load to fail instead of overwriting it or returning a mismatched wallet.

Normal saves publish the recovery copy before replacing the primary, and fail
if recovery publication fails. A successful password change therefore updates
both adjacent files. These are two separate filesystem publications, not a
single atomic transaction: a crash or primary-publication failure can leave the
recovery copy newer than the retained primary. Independently exported or archived
backups remain encrypted with the password used when they were created.

On Unix, writer-lock acquisition rejects final-component symbolic links,
nonregular files and hard-link aliases; permissions are restricted through the
opened file handle. Locks are advisory coordination between cooperating writers,
not access control against another process running as the same user or root.
Protect the containing directories and backups with host access controls.
Encryption detects unauthenticated alteration, but cannot prevent deletion,
replacement, restoration of an older valid encrypted file, or theft after unlock.
Authenticated files are not an anti-rollback or backup-revocation mechanism.

## Shared Address Typo Checks

Every valid Lattice or Hash address has a derived check displayed as
`XX-XXXX-XXXX-XXXX`, with identical formatting for both profiles.
Receive screens and exported payment QR images place it next to the full
address. Send screens recompute it as an address is typed, pasted, scanned, or
selected from the address book, and final confirmation repeats it beside each
recipient. Payment requests include the same compact 14-character `chk=` form
for both profiles. Decoding an address still reveals its profile.

The check helps two people compare a shared address, but does not replace
checking the complete address. It is not stored with wallet keys or written to
the blockchain. See [Address Typo Check](address-typo-check.md) for the exact
algorithm, validation behavior, and fixed vectors.

## Desktop responsiveness and balances

Wallet open, profile changes, fresh receive requests, and fresh mining-reward
rotation perform key derivation and encrypted saves in a background worker.
A dimmed, input-blocking preparation overlay shows stages and progress where
known (otherwise a spinner). The client never invents percentage estimates for
password stretching. Slow work retains the single-operation gate until the
worker finishes or disconnects; a warning does not admit a second writer.
The spending/receiving page is preserved across profile changes. Recovery scan
coverage, mnemonic derivation, encryption costs, and signature validation are
not reduced for responsiveness. Fresh receive requests are published in the UI
only after their address reservation is saved. Creating one stops local mining;
restart mining explicitly when ready.

Overview totals combine the enabled profiles of the loaded wallet, not all
wallet files on the computer. Hover the balance information icon for a cached
confirmed-UTXO breakdown by profile. Pending transaction effects may differ
until the wallet scan catches up. Normal Send can combine enabled profiles in
one reviewed payment using separate homogeneous transactions; Advanced Send
can restrict the chosen source profile. Single-profile wallets show only their enabled address
pool. Credits, including mining rewards, use green and `+`; debits use red and
`-`. Appearance settings enlarge the whole UI, including explicitly sized
amounts and controls. Mnemonic entry suggests valid list words after three
letters; Enter/Tab preserves an exact valid word even when it prefixes longer
words. A stable, screen-constrained popup next to the active word shows up to
eight matches, including for long 24/48-word phrases. Clicking one fills its
numbered box and focuses the next box; moving
focus to the suggestion must not remove it before pointer release. The grid
stays aligned, and only a word index (not phrase text) is kept in temporary
suggestion UI state. Suggestions never replace checksum validation.

Default text is slightly more compact while retaining the 100–140% appearance
scale and the existing minimum control height. Address allocation stops at the
end of a branch's index range rather than wrapping or repeatedly issuing its
last path. Desktop and headless tools report exhaustion without creating a new
reservation; already-issued addresses remain derivable and spendable. Imported
wallet files reject duplicate, misordered, wrong-kind, or already-issued paths
in their unused address queues. Keep the original file when an import is
rejected; restore from a known-good backup or phrase rather than editing counters.

Click the status-bar height to fetch up to ten linked block summaries in the
background: height, abbreviated hash, local computer time with UTC offset,
transaction count, output volume, fees, and virtual size. Volume includes
coinbase and change, not just payments. Click a row to inspect its header in
Console; the preview never downloads transaction bodies. Refresh after a
chain reorganization. Missing or pruned metadata is reported as an error.

## Lattice and Hash in one wallet

Desktop Create Wallet defaults to **Both profiles. One recovery phrase.**
The simple flow opens Lattice first and retains Hash in the same encrypted
wallet. Enable **Advanced: create a single-profile wallet** to create only
Lattice or only Hash in that wallet. The encrypted file retains this scope and
rejects switching to the other profile. Back up the phrase, wallet mode
(`both`, `single-lattice`, or `single-hash`), network, address scan coverage,
and any optional seed passphrase. JSON/text recovery exports and the label on
the phrase QR include the mode; the QR payload itself remains the words only.
The seed passphrase is not included in these exports. The local wallet-encryption
passphrase serves a different purpose and does not change address derivation.

Import/recovery offers the same choices: **Both profiles (simple setup)** or
**Single profile (advanced setup)** followed by Lattice or Hash. Encrypted-file
imports retain the authenticated saved scope automatically. Earlier wallets
created with the starting-profile selector remain dual-profile; they are not
silently restricted by this update. If unsure, restore Both profiles and check
both branches, using the original network and exact seed passphrase. A wrong
profile or seed passphrase can produce a valid but empty wallet without an
error; mnemonic checksums cannot identify the original mode, network, seed
passphrase, or scan range. Wait for synchronization and extend the discovery
window if addresses beyond the gap were used. Phrase recovery does not recover
labels or counters; use an encrypted-file backup when those are needed.

Single-profile scope is enforced wallet policy, not cryptographic exclusion:
the standard mnemonic root can mathematically derive both domains. Choosing
Both during recovery deliberately remains possible to avoid hiding funds.
No HD derivation domains, address paths, or consensus rules are changed.

Creation and phrase recovery require a fresh destination: they refuse existing
wallet files or adjacent recovery copies and atomically publish the new primary
without replacing an existing file. Open an existing wallet instead of restoring
over it. New-file publication also leaves any existing recovery copy intact.
Ordinary saves of an already opened wallet retain normal atomic-update behavior.

Lattice uses frozen Falcon-512 derivation and Hash uses SLH-DSA-SHAKE-128s
under a separate HD domain. Both accept 12-, 24-, or 48-word phrases and use
53-character addresses with A/T/R/P network prefixes. Every lock is 33 bytes:
tag 0x01 or 0x02 followed by its network-separated SHA3-256 commitment.
Hash's auxiliary hashed-public-key metadata uses an `SLH1` marker; it is not a
legacy Falcon `V1` identifier or a payment address. Send to the full typed address.

The same seed can restore both branches. In dual-profile wallets, Receive and Send select the active
profile while retaining each branch's independent counters, labels, and pools.
The CLI accepts `--profile lattice|hash`; `standard` and `slh` remain aliases.
Add `--single-profile` to `atho-wallet create` or `restore` to restrict the file
to that profile. Without this flag, both profiles remain available.
Use `atho-wallet select-profile hash --wallet <path> --wallet-password-stdin`
to persist the active branch of an existing file; use `lattice` to switch back.
This command works offline and preserves both sets of reservations in a dual
wallet; it rejects the unavailable branch in a single-profile wallet.

Single-profile files use a marked `ATSCOP01` payload envelope inside the normal
authenticated Launch V1 ciphertext: eight marker bytes, one profile byte
(`0` Lattice, `1` Hash), then the existing branch encoding. A scoped payload
must match its branch profile and contain no alternate branch. Unknown tags,
truncation, mismatches, and nested alternate branches are rejected. Unrestricted
V1 payload bytes remain unchanged, and explicit legacy readers remain supported.
Older clients reject the new scoped payload rather than dropping its restriction;
use an updated client to open a new single-profile encrypted backup.
The initial Hash discovery window is 16 indexes per role to bound expensive
key generation. Desktop recovery grows each profile's window independently
when activity requires more lookahead, including spent historical addresses;
it retains 16 unused Hash indexes or 32 unused Lattice indexes after activity,
up to the configured 20,000-index scan ceiling. Explicitly increase recovery
coverage for wallets that issued addresses beyond an unused gap. Headless
commands use the explicit `--discovery-limit` rather than automatic expansion.

Both profiles can pay either address type. One transaction must use only one
input profile; change normally returns to that profile. Insufficient balances
across two profiles cannot be silently combined. Launch V1 encrypted wallet
files use authenticated `ATHOWLV1` framing and preserve both branches. Legacy
`ATHOWLT1` versions 1/2/3 have explicit loading paths, while retired version-2
authorization material is rejected rather than retyped. Loading does not
overwrite the source; a later explicit save writes the new Launch V1 format.

Library callers should provide full typed locks in `recipient_outputs`.
The legacy `recipient_digest` convenience field explicitly means a Lattice
commitment; it cannot identify a Hash recipient without a profile tag.

## Automatic Coin Selection

The desktop wallet uses a deterministic, bounded selector. It evaluates:

1. every single spendable coin;
2. largest-first prefixes within each wallet address group;
3. regular and coinbase pools independently;
4. a capped subset search over the 15 candidates nearest the payment target;
5. a deterministic largest-first fallback across all candidates.

Candidate plans are ordered by fee, address-group count, input count, whether
they mix coinbase and regular funds, change creation, and change waste.
This keeps the normal path inexpensive, finds useful exact/no-change
combinations, and avoids joining address clusters or mining history when an
equally compact plan is available. The bounded search has fixed worst-case
work; it does not perform an unbounded exponential search over a large wallet.

The confirmation screen identifies the selected strategy, input count,
address-group count, estimated fee, and estimated change. It also retains the
existing warnings for label, address, mining, exchange, prepared-coin,
weak-change, and do-not-merge combinations.

Manual coin control remains authoritative. When enabled, the wallet plans the
exact selected set and never silently adds another input. Frozen, reserved,
immature, or already-spent outputs are rejected before construction.

## Large Transaction Construction

Wallet transaction previews calculate canonical base, witness, raw, and
virtual sizes directly from the selected shape. They do not allocate dummy
profile-specific signatures, public keys, inputs, outputs, or complete placeholder
transactions. The size formula is regression-tested against canonical
`Transaction` objects.

The builder resolves input ownership and signer groups once, caches the change
scripts once, converges the fee against the no-change or change shape, and only
then allocates the final transaction. Input and output vectors are
capacity-sized. Batch planning appends and removes a trial input in place
instead of cloning the growing input list for every attempt.

These are wallet-policy and runtime changes only. They do not alter canonical
transaction bytes, txids, signatures, fee validity,
standard limits, or consensus acceptance.

Size estimates use the selected profile's exact witness shape: 666-byte
signatures and 897-byte public keys for Lattice, or 7,856-byte signatures and
32-byte public keys for Hash. They also count each 33-byte typed input or
output lock. Grouping still signs once per distinct wallet address, so many
inputs from one Hash address are materially smaller than the same input count
spread across many Hash addresses.

## Standard Limits and Batching

A single standard transaction remains limited by the active constants,
including `1,024` inputs, `64` outputs, `250,000` raw bytes, and `250,000`
vbytes. The wallet refuses an oversized shape before signing. A
single-recipient payment that cannot fit can be planned as
multiple independent standard transactions. Those transactions are not atomic:
some parts may confirm even if a later part fails.

Automatic consolidation is intentionally not performed during an ordinary
payment. Operators should consolidate low-value mining rewards only when fees
and privacy consequences are acceptable, and should keep the resulting
transaction inside standard limits.

### Large-payment construction

Signing cost depends on distinct source addresses, not just the input count:
each signer group needs its own signature. A payment split into many near-limit
Hash transactions can therefore require hundreds of SLH-DSA signing operations.
Inputs from one address still share one signature within each transaction;
there is no signature reuse across different transaction digests.

The ordinary signed-payment builder and PSAT/offline signer sign independent
groups through one process-wide bounded worker
pool (at most four workers, leaving one detected CPU available where possible).
Single-worker systems and worker-creation failures use sequential signing.
Canonical signer order, independent OS signing entropy, fee checks and node
validation are unchanged. Secret keys are derived inside each task. An authorized
batch may retain at most 32 keys for paths genuinely repeated in later parts;
unique paths are not cached. Cache identity includes wallet fingerprint, profile
and path, with network separation in the fingerprint. Keys are cleared before
broadcast and dropped on preparation errors/cancellation; no persistent signing
cache, signatures or signing randomizers are retained. Batch parts are still fully
prepared and checked before the first broadcast; separate broadcasts are not
atomic. This optimization does not change block limits, TPS or confirmation time.

Planning's input-prefix scan checks ownership once per distinct source lock and updates
canonical prefix sizes from input/signer counts, instead of repeatedly resolving
all earlier inputs. Duplicate checks and standard-size limits still apply.
The batch planner also compares a bounded address-group-first alternative with
largest-first selection. It will not replace a successful baseline with a plan
that pays more or links more distinct source addresses. It only considers the
provided eligible coins; profile choices and address rotation are unchanged.
For a reproducible synthetic serial/parallel signing and planning comparison:

```bash
cargo test --locked --offline -p atho-wallet --lib large_payment_signing_benchmark_both_profiles -- --ignored --nocapture --test-threads=1
```

That manual benchmark verifies signatures and fee parity; timings depend on CPU
availability/load and are not a guaranteed end-to-end speedup. A running desktop
process must be rebuilt/restarted before it uses changed wallet code.

During normal desktop sends, progress identifies the transaction part and the
number of completed signer groups. The progress tooltip reports key derivation
and signing durations plus derived/reused key counts; these are aggregate worker
durations, not wall time, and contain no wallet or transaction identifiers.
Cancellation is cooperative: an active cryptographic operation finishes before
its result is discarded. Cancellation and first broadcast share an atomic gate.
If cancellation wins, no part is submitted and the draft is retained for review.
If broadcast wins, cancellation is disabled for the entire batch; already
submitted or acceptance-uncertain transactions cannot be withdrawn. Closing a
preparation job requests the same cancellation. Repeated-key session APIs are
operation-scoped and must not be retained as a long-lived unlocked key cache.

The headless sender now performs selection and change preview without signing,
then signs the finalized request once. A dry run still creates a signed result,
but does not reserve or persist change. Headless batches use the same bounded
operation-scoped repeated-key reuse and verify final fees against the plan.

## Security and Privacy Boundary

### Desktop source selection and action authorization

Simple Send defaults to **Automatic**: it compares standard-size spend plans
for each initialized, enabled profile and chooses the lowest estimated fee
that covers the payment. Signer-group count is a tie-breaker before input count
in the single-transaction selector; batch alternatives also account for groups.
Frozen and mempool-reserved outputs remain excluded. Manual Lattice/Hash
selection and explicit coin control remain in Advanced Send; coin control is never
silently overridden. Fee estimates are not a confirmation-time guarantee.

Consensus requires a single input authorization profile per transaction.
Automatic does not merge Lattice and Hash inputs in one transaction. When both
balances are needed, one review/confirmation authorizes a batch of independent,
homogeneous transactions to the same recipient. Max includes eligible balances
across profiles and deducts all fees from that budget; fee-only/uneconomic coins
are not advertised as spendable. A normal amount is the recipient's total, with
fees additional unless fee-inclusive mode is selected. Each part must satisfy
the minimum output and standard-size limits.

The planner compares both source orders and bounded allocation alternatives.
Where efficient, earlier parts consume their selected inputs and only the last
part creates change. Dust or fee constraints can require earlier change too;
each change output belongs to its source profile, is fresh and wallet-owned,
and is reserved/saved before broadcast. Inputs remain unique across the batch.
All parts are built and their actual fees checked against the review before
the first submission. Offline export creates one homogeneous PSAT per part;
the signer chooses the correct branch without changing consensus.

Batches are **not atomic**: parts can confirm independently, and a connection
error can leave a submission uncertain. Accepted inputs are removed from the
spendable cache immediately. An interrupted batch reports accepted/attempted
transaction IDs and clears the full-payment draft to prevent a blind duplicate
payment. Check transaction history before paying any remainder. Within-profile
oversized-payment batching uses the same safeguards. Random reuse of old change
addresses is not the default.

Batch review includes the actual no-change remainder in the quoted fee, not
just the minimum fee floor. If paying for a change output would make that change
too small, both the signed and offline builders settle on a valid no-change
transaction instead of oscillating between fee estimates. When a standard-size
chunk would strand an uneconomic final tail, the planner retains funding inputs
for that tail and re-estimates the affected parts. Output value plus fees must
equal input value, and inputs remain unique across all parts. Size estimation
also rejects duplicate outpoints, and batch planning rejects noncanonical
recipient scripts before constructing a payment plan.

The planner is a bounded coin-selection strategy, not a proof of globally
optimal fees or a complete solver for every possible UTXO partition. Clients
must show the final aggregate fee and transaction count, honor explicit coin
control, and stop if the signed parts differ from the approved review. A final
node rejection is never bypassed to make a payment appear successful.

Message signing requires a fresh wallet encryption password for each exact
address/message reviewed. Profile filters expose both enabled profiles without
requiring a wallet switch; verification derives the profile from the proof.
The password check/signing runs in a worker while the client is dimmed and
interaction is blocked. No reusable approval is retained, and a changed active
wallet or network invalidates the result. Plaintext wallets must be encrypted
before these sensitive actions. This password is not the mnemonic seed
passphrase. A message signature proves address control, not payment approval.

These client checks do not protect against malware or another process with
access to the operating-system account, RPC credentials, configuration files,
or wallet password. Use OS access controls and isolated/offline signing for
stronger separation.

Atho transactions are public. Better coin selection reduces avoidable input
linkage; it does not hide addresses, amounts, transaction graphs, or network
origin. Address rotation can be undone by combining rewards later. Offline
PSAT and hardware signing isolate keys but do not add on-chain anonymity.

Desktop and headless wallet creation obtain the exact mnemonic entropy length
directly from the operating system CSPRNG through `getrandom`. Creation fails
closed if the operating system cannot provide randomness; it does not fall
back to clocks, process identifiers, application PRNGs, or user-interface
events. Temporary entropy is held in zeroizing memory, as are mnemonic-derived
root seeds and other wallet seed intermediates. Standard supports 128, 256, or
512 bits through 12-, 24-, or 48-word phrases; Hash accepts the same formats.
This protects software handling, but cannot
compensate for a compromised operating system or broken platform RNG.

For valuable payments:

- independently verify the destination and active network;
- review every recipient, input count, fee, and change output;
- use an encrypted wallet and verified backup;
- use PSAT with an offline or hardware signer when appropriate;
- wait for a confirmation depth suitable for the payment risk.

## Source and Tests

The shared builder is in `crates/atho-wallet/src/wallet.rs`. Desktop selection,
manual coin control, and confirmation summaries are in
`crates/atho-qt/src/app.rs`. Focused tests cover exact/no-change selection,
same-address preference, multi-address fallback, multiple change outputs,
oversized rejection, canonical size-estimator equivalence, fee convergence,
standard-size batch planning, Hash derivation/message proof, Hash PSAT
finalization, wallet-datafile V1 persistence, wallet-datafile V1/V2 migration,
and full contextual SLH-DSA-SHAKE-128s
consensus validation. See the
[SLH-DSA-SHAKE-128s Hash profile in the technical specification](whitepaper/ATHO_TECHNICAL_SPECIFICATION.md#29-dual-signature-launch-profiles)
for exact encodings and size tables.

The legacy wallet-datafile V1/V2/V3 names above are historical formats, not a future
FN-DSA consensus profile. A future signature-profile migration requires new
keys and an on-chain transfer; existing V1 private-key bytes must not be
relabeled. The complete wallet transition and emergency requirements are in
[Signature Profile Evolution and Migration](signature-profile-migration.md).
