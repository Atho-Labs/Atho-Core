# Dual-Profile Signed Releases

The current workflow is `scripts/release.py`: it hashes the release artifacts,
signs the exact manifest with **both Falcon-512 and SLH-DSA-SHAKE-128s**, then
self-verifies signatures and files. Keys are dedicated to releases, never
wallets, miners or node identities. Atho is experimental software.

## Quick workflow

### Native build candidates

The manually dispatched `Native release candidates (unsigned)` workflow builds
Linux x86_64/ARM64, Windows x86_64, and macOS Intel/Apple Silicon in separate
native runners. It runs regressions and disposable-key signing self-tests;
production keys and passwords never enter CI. The packager requires every normal
executable, including the default-enabled wallet/address tools, checks the native
OS/CPU header and workspace/lockfile/runtime version, and rechecks every ZIP entry.
An unsigned SHA-256 sidecar detects changed download bytes but does not authenticate
the publisher. CI artifacts are candidates, not automatically published releases.

After reviewing a successful run for the frozen commit, download its artifacts
and confirm their source/platform metadata and checksums. Use the local signing
workflow below for each platform. Native test success does not establish GPU
hardware support, Windows Authenticode, Apple Developer signing/notarization or
completion of the mainnet readiness checklist. Do not claim those approvals
unless separately completed. The core release signatures are independent of OS
publisher-signing credentials.

The native matrix serializes independent test cases because fixtures change
process-wide environment variables. Threads explicitly created by concurrency
tests still run normally. The optimized test profile retains debug assertions
and the actual password/signature work factors; release settings are unchanged.
macOS builds use current macOS 26 runners with a 15.0 deployment target. This
sets the binary's minimum OS target, not a certification of every OS version.
Lifecycle tests launch freshly built node/miner executables from that checkout,
not stale artifacts or background Cargo wrappers.

### Mainnet candidate preparation

Before generating production artifacts, agree on the
[frozen mainnet genesis](mainnet-genesis.md), review the
[readiness checklist](mainnet-readiness.md), and test the exact source candidate.
Keep genesis-bound wallets, explorers and bootstrap nodes on the same identity.
Do not reuse artifacts or manifests built before a genesis change. Testnet has
its own unchanged anchor and is not migrated by a mainnet release.

The default wallet feature set remains `native`. Browser consumers build the
shared library with `--no-default-features --target wasm32-unknown-unknown`;
native persistence, RPC-backed helpers and binaries are deliberately excluded
from that browser library. Transport-specific payment planning may tighten,
but never increase, the consensus transaction raw-byte limit. This is not a
separate browser consensus ruleset or a change to key derivation.

Do not erase local wallets, operator chain data or
release verification history as part of source cleanup. Temporary keys used by
tests are not production release identities. Create permanent release keys only
on the offline machine described below, after selecting the candidate.

Build the signer once from trusted source. The wrapper can also locate an
existing `atho-release` binary or invoke Cargo when it is missing:

```bash
cargo build --locked --release -p atho-release
python3 scripts/release.py --help
```

### One-time key generation — offline machine

```bash
python3 scripts/release.py keygen --keys-dir /media/offline/atho-release
```

Omit `--keys-dir` to save in `~/Desktop/Atho-Release-Keys-v1` instead.
The tool prints the absolute destination before asking for a passphrase and the
two file paths after success. Use a dedicated private directory (Unix mode `0700`);
source checkouts and existing key files are refused. It never replaces old keys.
Success ends with **Saved** and an `Open keys folder` file link; failures show
**Failed** with an explanation, including password mismatches. For a standalone
terminal window, run `python3 scripts/release.py keygen --pause` to keep that
message visible until Enter is pressed, without a numeric exit-status banner.

After successful generation the wrapper remembers only the absolute folder path
and public-key fingerprint in the local preferences file
`$XDG_CONFIG_HOME/atho-release/signing-keys.json` (normally
`~/.config/atho-release/signing-keys.json`). It does not save your password or
copy private keys. If remembering the folder fails, the keys remain saved and
the tool tells you to supply `--keys-dir` explicitly. Preferences are local to
this computer; they do not enroll a distribution trust key or go into Git.

Before saving either final file, the signer decrypts the new encrypted envelope
in memory, checksums its currently running executable with SHA-256, signs a
disposable checksum test message with both profiles, verifies both signatures,
and checks that modified messages and signatures are rejected. Plaintext keys,
test signatures and the test message are not written to temporary files. This is
a functional self-test, not proof that the executable or computer is trustworthy,
and not a signed production release. Every actual release still needs its own
manifest, signatures and independent verification. Older signer binaries are
rejected by the updated wrapper's self-test option; rebuild the signer first.

The command prompts for a passphrase and confirmation without echoing it.
New passphrases require at least 16 characters, reject obvious repetition and
the displayed example, and retry short or mismatched entries in the same window.
Use six randomly selected words or a password manager; the example illustrates
format only and must never be used. Ctrl+C cancels. These basic checks cannot
prove randomness or password strength. Existing 12-byte-minimum passwords remain
usable when decrypting an older key bundle; the new-key policy does not lock them out.
It creates `ATHO_RELEASE_KEYS.encrypted.json` and `ATHO_RELEASE_PUBLIC.json`.
The first contains both private release keys, encrypted with AES-256-GCM and
PBKDF2-HMAC-SHA256 (600,000 iterations), fresh OS-random salt and nonce, and
authenticated format metadata. It accepts a 12–4096-byte passphrase; new-key
setup applies the stronger policy above. Use a
strong passphrase, not a wallet PIN. Files are never overwritten. Unix private
and public key files use mode `0400` (owner-read-only); protect the directory and
backups with OS access controls
on every platform, including Windows. Keep at least two encrypted offline backups.
Only publish the public bundle and its printed SHA3-384 fingerprint.

Private material and Rust passphrase/KDF/decrypted buffers use zeroizing
containers. The interactive Python wrapper and OS can still retain transient
copies; this is not protection against a compromised machine or memory capture.
The wrapper disables ordinary core dumps on Unix, but does not lock RAM against
swap or prevent privileged memory access. Use an offline, trusted system with
encrypted storage/swap. Read-only permissions are not immutability: the owner or
administrator can change permissions or delete files. Keep private files out of
Git, cloud-synced Desktop folders and automatic cloud backups; only the public
bundle is intended for sharing. Desktop storage on an online computer is not
cold storage.
No passphrase is placed in command arguments, environment variables or logs.
Do not generate permanent release keys on an everyday development machine.

### One-time public trust setup

The v1 public release bundle is recorded at `config/release-public-v1.json` and
the separate SSH source-tag public key at `config/release-tag-ssh.pub`. The
README records the release fingerprint. These files are public discovery
materials, not automatic trust enrollment. Private keys stay outside Git.

Source tags use the separate protected Ed25519 SSH identity. Maintainers keep
their private tag key outside the checkout and configure a separately pinned
`gpg.ssh.allowedSignersFile` before `git verify-tag v1.0.0`. The tag key is not
a wallet key and does not replace either mandatory binary-release signature.

`config/release-trust.json` intentionally ships with **no trusted keys**.
No test key or newly generated private key is automatically trusted. Obtain the
public bundle and fingerprint through independently authenticated channels.
Enroll it once, outside both the source artifact directory and downloaded bundle:

```bash
python3 scripts/release.py trust \
  --public-key /media/public/ATHO_RELEASE_PUBLIC.json \
  --expected-fingerprint "$ATHO_RELEASE_FINGERPRINT" \
  --trust "$HOME/.atho-release-trust.json"
```

`ATHO_RELEASE_FINGERPRINT` is a public fingerprint, not a secret. This enrollment
command refuses to overwrite existing trust. For zero-input verification in a
distributed trusted verifier, maintainers provision the reviewed public bundle
in its trusted configuration before distribution. A key downloaded beside a
binary does not authenticate that binary; neither does an untrusted verifier.

### Each release — prepare, sign and publish

Finish patches and tests, increment the software version as needed, create a
clean signed source tag at HEAD, and build the selected artifacts from that
commit. Stage only the intended distributable files in a fresh `dist/` folder.
Keep private keys outside both the repository and artifact directory.

```bash
python3 scripts/release.py sign dist/ \
  --sequence 1
```

This single command uses the folder remembered at key generation and prompts
for its encryption password every time. If no folder has been remembered, it
uses `~/Desktop/Atho-Release-Keys-v1`. The tool shows the chosen folder and public
fingerprint before the password prompt. It never generates substitute keys,
silently searches for a different key set, saves the password, or changes keys
because a removable drive is disconnected. An unavailable saved folder,
changed public fingerprint, invalid preferences, or incorrect password stops
signing; reconnect the drive or deliberately choose the correct keys.

Use `--keys-dir /path/to/keys` for a one-release override (it does not change the
remembered folder). To permanently select an existing or moved key set:

```bash
python3 scripts/release.py use-keys /media/offline/atho-release
```

Check the independently recorded public fingerprint before deliberately
changing keys. The local fingerprint pin detects accidental replacement; it
cannot protect against an attacker who can replace both keys and preferences.
Existing keys created before folder remembering was added can be selected with
`use-keys`; it does not regenerate or decrypt them. Add `--pause` to `sign` to
keep the final Saved/Failed message and release-folder link on screen.

The signing sequence validates the source/tag and artifact inputs, creates the
SHA-256 checksum manifest, asks for the key password, decrypts keys only in the
signer process, signs with both profiles, verifies both signatures, and rechecks
every artifact checksum before saving the manifest and detached signatures.
No automatic upload, Git push, version bump, build or source-tag creation is
performed: prepare and review these explicitly before signing. A Git tag's
signing credential is separate from the encrypted binary-release keys.

The release tag defaults to the workspace version; production signing verifies
its signed annotated Git tag and clean source checkout. Each release uses a
strictly increasing integer `--sequence`; never reuse it for different manifest
bytes on the same platform. `--platform` defaults to the signing host, such as
`linux-x86_64`; specify the actual artifact platform when cross-building/signing.
Use one bundle per platform. Offline signing requires the staged artifacts and
the matching source/tag verification material; no network access is required.

The output is `ATHO_CHECKSUMS.json` and `ATHO_CHECKSUMS.dual.json`. The manifest
binds the source commit, version, platform, channel, sequence, public-key
fingerprint, required algorithms, artifact paths, lengths and SHA-256 checksums.
Both signatures authorize exactly the same manifest bytes under the package
domain. There is no single-profile fallback. Missing/corrupt signatures fail.
Key mismatch, symlinks and inclusion of the active key files through hard links
are rejected. Signing self-verifies both signatures and rechecks file bytes
before publication. A partial bundle without its detached signatures cannot verify.

Publish the files and both metadata files together. Do not overwrite old
releases; a changed binary needs a new version, sequence and manifest.
Keep artifact directories immutable while signing, publishing and verifying.

### User verification — one command

With the public keys already provisioned in the trusted verifier:

```bash
python3 scripts/release.py verify /path/to/downloaded-atho
```

For the locally enrolled configuration above, add
`--trust "$HOME/.atho-release-trust.json"`. No private key or passphrase is
needed to verify. Optionally use `--expected-version v1.0.0` and `--platform`.
Verification checks both signatures, signed metadata and every listed artifact;
it does not execute or install downloaded files. Unlisted files are not
authenticated and must not be executed as part of the verified release.

Successful verification stores a per-key/platform/channel sequence and manifest
digest under `$XDG_STATE_HOME/atho-release` (default
`~/.local/state/atho-release`). Later lower sequences and conflicting reuse of
the same sequence fail. A lock prevents concurrent state updates; a stale lock
after a crash requires checking no verifier is running before removing that
specific lock. Trust and history must stay outside the download directory.
Deleting/modifying local state resets or undermines rollback protection.
First-time verification uses the trusted policy's `minimum_sequence` floor;
it cannot discover an unseen newer release while offline. New-key rotation must
preserve the intended floor in the separately authenticated trust configuration.
Automatic key rotation/revocation, launcher installation and remote update
fetching are not implemented by this workflow.

Two algorithms are not two independent maintainers: both keys share one
encrypted file and signing machine. Compromising that machine/passphrase can
expose both. Checksums and signatures establish publisher/file authenticity,
not correctness or freedom from bugs.

### Test without production keys

Use temporary external keys and `sign ... --development`. This marks the signed
manifest `development` and permits a dirty checkout without a signed release tag.
Normal verification rejects it; explicitly pass `--allow-development` for tests.
Development history is separate from production history. Never publish test
keys as the production trust root.

```bash
ATHO_DUAL_RELEASE_SIGNER="$PWD/target/debug/atho-release" \
  python3 -m unittest discover -s tests -p test_dual_release.py -v
```

The real-crypto CLI tests generate temporary encrypted keys and test tampering,
both signatures, missing artifacts, trust, metadata, platform, passwords,
permissions and rollback history. Without the environment override, the fast
policy tests still run and the CLI tests are explicitly skipped.

## Legacy Falcon-only tooling

The older `checksum_and_sign.py` and `atho-release keygen/sign/verify` commands
remain compatible for existing Falcon-only packages. Their key files are not
the new encrypted dual-key format; never mistake them for dual-signed releases.
Use the new workflow above for new dual-profile packages. The retained
Falcon-only reference follows.

Start with [Mainnet Readiness](mainnet-readiness.md). Its unresolved findings
and qualification checks are tracked against the exact release commit.

Atho release artifacts should ship with a deterministic checksum manifest and a
detached Falcon signature for that manifest. The manifest proves the downloaded
files match the release bytes; the signature proves the exact manifest bytes
were approved by the dedicated Atho release key.

Complete and retain the required checks in [Testing](testing.md) before creating a release
candidate. Use the measured [Performance Baseline](benchmarking.md) for
hardware comparisons; a modern-system percentage must come from the same Atho
workload on both hosts, not a generic processor score.

## One-Time Release-Key Ceremony

Generate the release key once on an offline, encrypted machine from reviewed
source. Do not generate a new key for every version. Rotate it only through a
separately announced key-rotation procedure.

Build the small signer and generate a dedicated keypair:

```bash
cargo build --locked --release -p atho-release
python3 scripts/checksum_and_sign.py keygen \
  --signer target/release/atho-release \
  --secret-key /secure/offline/ATHO_RELEASE_FALCON_SECRET_KEY.json \
  --public-key /secure/offline/ATHO_RELEASE_FALCON_PUBLIC_KEY.json
```

The command refuses to overwrite either file. The private file is created with
mode `0600` on Unix, and the signer refuses to read it if group or other users
can access it. Keep at least two encrypted offline backups in separately
controlled locations. Never copy the private key into the repository, CI,
release directory, wallet, node data directory, or networked production host.

Copy only `ATHO_RELEASE_FALCON_PUBLIC_KEY.json` to the public release process.
Publish the printed 96-character SHA3-384 fingerprint through more than one
independent official channel before the first real-value release. A public key
downloaded from the same location as a release is not trusted until its
fingerprint matches that independently published value.

The key format is versioned. Signatures use the repository's existing
Falcon-512/FN-DSA implementation with the frozen `ATHO_PACKAGE_SIG_V1` domain.
Do not reuse a wallet, mining, settlement-observer, or P2P node-identity key.

An upstream release or final FN-DSA publication is not an ordinary dependency
update. Any successor signature profile must follow the consensus, ecosystem,
testnet, migration, historical-validation, and emergency gates in
[Signature Profile Evolution and Migration](signature-profile-migration.md).

## Per-Version Maintainer Flow

The Python maintenance tools require Python 3.11 or newer (CI uses 3.12).

The root `[workspace.package].version` is the software-version source of truth.
All 13 Atho packages inherit it; runtime version strings read through
`atho_core::version`. To prepare a future alpha, use, for example:

```bash
python3 scripts/set_version.py 1.0.0-alpha.1
python3 -m unittest discover -s tests -p 'test_versioning.py'
cargo check --locked --workspace --all-targets
```

The updater validates SemVer (including prerelease and build identifiers),
preflights the required documentation markers and package records, and updates
the root version, first-party lockfile records and README version lines together.
Third-party dependency versions and frozen wire, storage, wallet, signature
domain and consensus versions are independent and are never bumped by this
command. It does not create an activation or migrate old data. The current
software version remains `1.0.0` until a maintainer chooses another version.

Choose the release tag once in the current terminal:

```bash
export RELEASE_TAG='v1.0.0'
```

Build and collect the release artifacts. Use an empty `dist/` directory for
each release candidate:

```bash
cargo build --locked --release --workspace --bins
mkdir -p dist
cp target/release/athod dist/
cp target/release/atho-cli dist/
cp target/release/atho-mine dist/
cp target/release/atho-wallet dist/
cp target/release/atho-address dist/
cp target/release/atho-qt dist/
cp target/release/atho-release dist/
cp target/release/atho-snapshot dist/
cp target/release/atho-pool dist/
cp target/release/atho-observer dist/
cp target/release/atho-block-audit dist/
cp target/release/atho-seeder dist/
cp target/release/atho-setup dist/
cp scripts/release_checksums.py dist/
cp scripts/checksum_and_sign.py dist/
cp /secure/offline/ATHO_RELEASE_FALCON_PUBLIC_KEY.json dist/
```

The workspace release profile uses thin LTO, one codegen unit, and disabled
incremental compilation. Panic unwinding remains enabled. For an optional PGO
build trained on signed transaction, validation, mempool, command, and relay
workloads, run:

```bash
rustup component add llvm-tools-preview
scripts/build_pgo.sh
```

PGO output must pass the same release checks as the normal release build.

If the release is intended to ship GPU mining support, rebuild with:

```bash
cargo build --locked --release -p atho-node -p atho-wallet -p atho-qt --features gpu-native
```

Run the fast hygiene gates before tagging:

```bash
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings -A clippy::manual_is_multiple_of -A clippy::assertions_on_constants
```

## Recorded Dependency Baseline

### v1.0.0 backend policy (2026-12-26)

The reference build forces `curve25519_dalek_backend="serial"` and pins stable
Rust 1.95.0. RustSec's [RUSTSEC-2026-0620](https://rustsec.org/advisories/RUSTSEC-2026-0620.html)
explicitly lists this backend and X25519's x-only API as unaffected. The locked
4.1.3 dependency is used through `x25519-dalek`, not `ed25519-dalek`. This is the
single reviewed exception in `.cargo/audit.toml`; tests require re-review if its
dependency or build policy changes. Do not override the reference backend flags
when reproducing these artifacts. The exception does not suppress other advisories.

The yanked `owned_ttf_parser` 0.25.1 and `pin-project-lite` 0.2.17 locks were
updated to non-yanked 0.25.3 and 0.2.19 versions. `ab_glyph` is paired at 0.2.33
for the parser's current public API. Unmaintained-package
warnings below remain disclosed maintenance work, not a security certification.

This is a historical baseline, not a current clean-bill-of-health claim.
Track remaining work in [Mainnet readiness](mainnet-readiness.md).
Retain a fresh dependency audit
for the exact release lockfile before approving artifacts.

The `2026-11-28` audit of that checkout's `Cargo.lock` against 1,571 RustSec
advisories found no listed vulnerabilities. `cargo audit --deny warnings`
still fails because it reports 14 unmaintained-package instances represented
by these eleven advisory/dependency groups:

| Advisory | Dependency path | Mitigation and disposition |
| --- | --- | --- |
| `RUSTSEC-2025-0141` (`bincode 1.3.3`) | Direct in node, P2P, storage, and wallet code | Plan a versioned migration to `bincode 2` or another maintained codec, preserving bounded decoding and persisted-format compatibility. Allowed for testnet and release-candidate work only pending explicit release review. |
| `RUSTSEC-2026-0543` (`chrono 0.4.45`) | Transitive through networking and platform-support dependencies | Remove through coordinated upstream dependency upgrades. Transitive warning; review again for every release. |
| `RUSTSEC-2024-0388` (`derivative 2.2.0`) | `eframe -> accesskit -> zbus` | Upgrade the desktop accessibility stack when the repository moves beyond `eframe 0.28`. Transitive warning; review again for every release. |
| `RUSTSEC-2025-0121` (`gcc 0.3.55`) | `get_if_addrs -> get_if_addrs-sys` build dependency | Replace or upgrade the interface-discovery dependency to one using maintained build tooling. Target-specific transitive warning; review again for every release. |
| `RUSTSEC-2024-0384` (`instant 0.1.13`) | `eframe -> accesskit -> futures-lite` | Upgrade the desktop accessibility stack. Transitive warning; review again for every release. |
| `RUSTSEC-2022-0001` (`lmdb 0.8.0`) | Direct storage backend | Evaluate a maintained LMDB binding or another transactional backend with schema, crash-recovery, reorg, snapshot, and migration parity before replacement. Allowed for testnet and release-candidate work only pending explicit release review. |
| `RUSTSEC-2024-0436` (`paste 1.0.15`) | Desktop graphics and image dependencies | Remove through upstream `eframe`, `wgpu`, `image`, and related dependency upgrades. Transitive warning; review again for every release. |
| `RUSTSEC-2026-0192` (`ttf-parser 0.25.1`) | `ab_glyph` in the desktop UI stack | Upgrade the font and GUI dependency stack. Transitive warning; review again for every release. |
| `RUSTSEC-2026-0371` (`zbus_names 2.6.1`, `4.3.2`) | Two desktop portal/accessibility dependency generations | Upgrade the GUI and portal dependency stacks together; both locked versions are unmaintained. |
| `RUSTSEC-2026-0370` (`zvariant 3.15.2`, `5.10.1`) | Two desktop portal/accessibility dependency generations | Upgrade the GUI and portal dependency stacks together; both locked versions are unmaintained. |
| `RUSTSEC-2026-0372` (`zvariant_derive 3.15.2`, `5.10.1`) | Two desktop portal/accessibility dependency generations | Removed only by the same coordinated GUI/portal upgrade; both locked versions are unmaintained. |

Track each dependency warning and its remediation against the release commit.
The audit history found actionable advisories in `zip`, `zstd`, `ctutils`,
`tokio`, `rustix`, and `url`, plus yanked `async-executor` and `clipboard-win`
versions. The lockfile and directly controlled requirements were upgraded;
the latest remediation moves `url` from `2.5.8` to `2.5.9`, and a
workspace-wide locked compile passed after the changes.
Release owners must retain fresh `cargo audit` and `cargo tree -i` output and
explicitly accept, mitigate, or remove every remaining warning for the exact
release lockfile.

Create a signed release tag:

```bash
git tag -s "$RELEASE_TAG" -m "Atho $RELEASE_TAG"
git verify-tag "$RELEASE_TAG"
```

On the offline signing machine, generate the deterministic checksum manifest
and sign its exact bytes in one operation. The script fails if the release tag
does not equal `v` plus the workspace version. It also requires a clean source
tree, verifies the signed Git tag, requires the tag to point to `HEAD`, and
records that exact source commit in the signed manifest:

```bash
python3 scripts/checksum_and_sign.py sign \
  --release-tag "$RELEASE_TAG" \
  --base-dir dist \
  --output dist/ATHO_CHECKSUMS.json \
  --signature dist/ATHO_CHECKSUMS.json.falcon.json \
  --secret-key /secure/offline/ATHO_RELEASE_FALCON_SECRET_KEY.json \
  --all-binaries release_checksums.py checksum_and_sign.py \
  ATHO_RELEASE_FALCON_PUBLIC_KEY.json
```

The checksum algorithm defaults to SHA-256 for broad artifact compatibility.
The Falcon signing implementation internally uses SHA3-384, and the detached
signature metadata records a SHA3-384 digest of the manifest for diagnostics.
These are separate layers and should not be conflated.

`--all-binaries` discovers the complete normal executable set from workspace
manifests: `athod`, `atho-cli`, `atho-mine`, `atho-wallet`, `atho-address`,
`atho-qt`, `atho-release`, `atho-snapshot`, `atho-pool`, `atho-observer`,
`atho-block-audit`, `atho-seeder`, and `atho-setup`. Missing executables fail
before manifest creation or signing. Feature-gated attack/benchmark binaries
are excluded; separately distributed development tools must be listed explicitly.
Use a separate empty directory and signed manifest for each target and feature
set. Never infer that an existing `target/release` file belongs to the current
checkout just from its filename. Cross-target artifacts must be built and
verified on their target platform; `.exe` inventory follows the host platform.

For an **unsigned local inventory only**, before the signed-tag ceremony:

```bash
python3 scripts/release_checksums.py create --all-binaries \
  --base-dir dist --output dist/LOCAL_CHECKSUMS.json --release-tag "$RELEASE_TAG"
python3 scripts/release_checksums.py verify dist/LOCAL_CHECKSUMS.json
```

Keep this local inventory outside the final artifact selection. A checksum is
not publisher authentication, reproducibility evidence or a security audit.
Official manifests still require the clean signed source tag
at HEAD, recorded source commit, dedicated offline release key and independently
pinned public-key fingerprint. No new release key is generated by checksumming.

Generation and verification reject symlink files/directories, ambiguous relative
paths, duplicate entries/JSON keys, invalid digest encodings and Boolean sizes.
Size and digest are read from one file descriptor, and detected changes while
hashing fail. The signing helper also rejects artifact paths hardlinked to the
selected private release-key file. Keep staging directories quiescent and access-controlled: these
checks are not a sandbox against hostile concurrent parent-directory replacement.

Move only the artifacts, public key, manifest, and detached signature back to
the publishing machine. Publish the release artifacts, both Python scripts,
`atho-release`, `ATHO_RELEASE_FALCON_PUBLIC_KEY.json`,
`ATHO_CHECKSUMS.json`, and `ATHO_CHECKSUMS.json.falcon.json` together. Never
move the secret-key file into `dist/`.

Verify the completed release locally, then push the already-verified source tag
and publish the exact signed artifacts. Do not move or recreate the tag after
the manifest records its commit:

```bash
python3 scripts/checksum_and_sign.py verify dist/ATHO_CHECKSUMS.json \
  --signer target/release/atho-release \
  --signature dist/ATHO_CHECKSUMS.json.falcon.json \
  --public-key dist/ATHO_RELEASE_FALCON_PUBLIC_KEY.json \
  --expected-fingerprint "$ATHO_RELEASE_FINGERPRINT"
git push origin "$RELEASE_TAG"
```

## Upgrade Note

The Launch V1 formats assign version `1` to the consensus ruleset, block,
transaction, wallet, PSAT, pool protocol, and explorer snapshots. The current
and minimum P2P compatibility version is `1`, with an independent mandatory
genesis/ruleset check rejecting earlier chains. Chain databases use distinct
`ASW1` storage magic and schema `1`, including persistent, pruning-safe compact
filters and chained headers. Wallets use authenticated `ATHOWLV1` framing and
format `1`. These namespaces distinguish prior version-1 files rather than
reusing an incompatible identity.

Wipe and resync experimental chain databases, preserving wallet files. Legacy
`ATHOWLT1` versions 1/2/3 have explicit authenticated loading paths; unsupported
retired key profiles require compatible historical recovery tooling, never a
silent reinterpretation. A subsequent save writes a new V1 datafile. Mnemonic
recovery remains available for supported branches. Recreate outstanding PSAT files,
upgrade pool clients and servers together, and allow the explorer cache to
rebuild under its V1 filename. The fail-closed header and metadata checks are
intentional: an older experimental file must not be silently reinterpreted as
the final format merely because its old counter happened to contain `1`.

This hardening line also requires the exact block height in every coinbase
transaction from height `1` onward. Pre-hardening local chains whose coinbases
used another `lock_time` are not valid under the frozen rule even though their
database bytes may use the same schema. Wipe and resync those development
chains; do not reuse them as production history. Sync peers must also advertise
full-block, full-witness, and `NODE_PQC_TRANSPORT` services.

Release candidates that support automatic public endpoint migration also
advertise `NODE_ENDPOINT_MIGRATION`. This is an optional V1 transport feature:
older V1 peers remain compatible, while supporting peers can verify and relay
short-lived identity-signed endpoint changes. Rehearse `off`, `explicit`, and
`auto` modes and confirm that private wallet nodes remain non-advertising by
default.

Launch V1 transactions contain no transaction-level work target or nonce.
Upgrade every node, miner, and wallet together, clear pending transactions,
and rebuild any development chain created with the retired transaction wire
format. The November 2026 permanent-tail monetary-policy reset
does perform a deliberate identity reset and replaces all four network anchors.
Wipe every older chain database; it is a different history, not an in-place
migration.

The storage-integrity hardening also adds an atomically maintained UTXO
fingerprint and checksummed block undos. An older archival database without the
fingerprint is replayed from its complete block history before the fingerprint
is installed. An older pruned database cannot prove its historical UTXO image;
unchecked old undo records cannot be trusted for reorganization. These states
fail closed and the recovery path preserves the original database in quarantine
before a fresh sync. Back up node data, leave wallets untouched, and budget a
resync for pruned testnet nodes when rolling out this build. The local
fingerprint detects disk corruption, not a forged database plus forged
metadata; it is not an independently audited mainnet checkpoint.

Old `ATH1` databases have no in-place migration to `ASW1` schema `1`, even if
an old numeric schema also says `1`. Metadata namespace and genesis checks
reject them before normal block use. Back up the
configuration, preserve the separately stored wallet directory, and rebuild
or resynchronize chain data. Archive/mobile-service operators must budget a
full archive resync; copying only recent bodies would leave historical proof
service incomplete. Do not delete wallet data during this chain reset.

## User Verification

Put the downloaded files, public key, `ATHO_CHECKSUMS.json`, and
`ATHO_CHECKSUMS.json.falcon.json` in the same directory.

A real release must publish its signing-key fingerprint through independent
official channels. Set the value below from one of those channels, not from the
release download page:

```bash
export ATHO_RELEASE_FINGERPRINT='<96-character-published-SHA3-384-fingerprint>'
```

Verify the pinned public key, Falcon signature, and then every artifact in one
command:

```bash
python3 checksum_and_sign.py verify ATHO_CHECKSUMS.json \
  --signer ./atho-release \
  --signature ATHO_CHECKSUMS.json.falcon.json \
  --public-key ATHO_RELEASE_FALCON_PUBLIC_KEY.json \
  --expected-fingerprint "$ATHO_RELEASE_FINGERPRINT"
```

Signature verification runs before artifact checks. A wrong public key,
fingerprint, signature, manifest, missing artifact, or one-byte artifact change
produces a non-zero exit code.

For strongest assurance, build `atho-release` and use both Python scripts from
the independently verified Atho source tag that matches the release. A verifier
binary from the same untrusted download cannot establish trust by itself.

## Reproducibility Rules

`scripts/release_checksums.py` writes stable JSON. It sorts file paths, stores
only relative paths, records file sizes, and omits timestamps and local machine
paths. Running the same command on the same release bytes with the same
`--release-tag` produces the same manifest content.

Use `sha256` unless a release specifically documents another supported
algorithm. The script also accepts `sha3-384`.

Falcon signatures are randomized, so two valid signatures of the same
deterministic manifest need not have identical signature bytes. Verification,
the manifest digest, the release-key fingerprint, and the artifact checksums
remain deterministic.
