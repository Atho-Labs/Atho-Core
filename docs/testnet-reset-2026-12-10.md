# Launch V1 dual-signature testnet reset

Date: 10 December 2026 (America/Los_Angeles).

Historical dual-profile reset: deployed and live-verified at height 0.
The subsequent [ASWB reset namespace](adaptive-signature-work-budget.md)
supersedes this record's chain/storage identity; its evidence is not ASWB qualification.

## Identity and version boundary

- Software: Atho `1.0.0`.
- Current/minimum peer protocol, storage schema, wallet format, ruleset,
  block and transaction: version `1`.
- Storage identity at this checkpoint: `ATV1`; old `ATH1` databases rejected.
- New encrypted-wallet identity: authenticated `ATHOWLV1` version 1. Explicit
  legacy `ATHOWLT1` decoding preserves supported wallet recovery paths.
- Testnet genesis:
  `00006f7abea3c676bff95b632e00dc0c4a4a2d1ba9339e54b288b650ffcd4cbec7ea46c09ec3331c35070eede5750786`.
- Genesis nonce: `118,174`; zero spendable genesis subsidy.
- Block target: 35 seconds; initial subsidy 8 ATHO; coinbase maturity 200.
- Finite issuance soft cap: 15,875,000 ATHO; permanent tail 0.0625 ATHO.
- Both Lattice/Falcon-512 and Hash/SLH-DSA-SHAKE-128s are active from genesis.

## Scope and preservation

Only selected testnet chain directories are reset. Wallets, mnemonic recovery
files, encrypted backups, SSH credentials, operator configuration backups, and
other networks are preserved. Old selected chain directories are moved to
explicit reset-backup directories rather than permanently deleted.

Before reset, the local wallet/backup/recovery manifest contains 17 files. Its
combined SHA-256 is:

`3f7f2f42181b27b55164086dcc054648cc9a7b4f489d83f4ea17a1ff5aa85aa0`

The same 17-file manifest matched after reset and after client restart. The
client additionally created its ordinary testnet traffic-history log; excluding
that new runtime log reproduces the original manifest. No existing wallet,
backup or recovery file was rewritten.

AWS's wallet directory contains no files; its empty manifest SHA-256 is
`e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`.

## Deployment roles

AWS `3.148.250.86` remains an archive/full node only, pinned to one CPU. No miner
is enabled or installed there. P2P uses 9100; authenticated RPC remains loopback
9110; the existing loopback read-only API remains on 18080 behind its existing
deployment boundary.

The local desktop uses the same optimized build and testnet genesis, explicitly
connects to the AWS bootstrap, and keeps private wallet data local. No mining
is required for this height-zero reset.

## Validation evidence

Both deployed/running `athod` binaries match the optimized build SHA-256:

`0ffbad05a93fd5415602f7f62e4a3a7ec558981508f6403c3e099885fbd30764`

At reset verification, the running local client matched the rebuilt `atho-qt` SHA-256
(the subsequent branding rebuild is recorded in the
[pre-mainnet checkpoint](releases/v1.0.0-pre-mainnet.md)):

`48f38d95f6a398eaa2f3204b60c377bf4f1cbf20f6aef1f14b79c2b281fbe3d3`

Both APIs report software 1.0.0, height 0, the genesis above as their current
tip, `chain_synced=true`, `chain_validation_status=synced`, and zero validation
lag. Local authenticated RPC reports current/minimum peer protocol 1 and a
ready outbound bootstrap session with `3.148.250.86:9100`, ruleset 1 and user
agent `/Atho:1.0.0/`. AWS has one peer, and its mining and wallet broadcast APIs
remain disabled. No miner process runs on either host.

Focused checks passed: 20 wallet-file tests, 31 database tests, all 135 P2P
tests, two wipe preflight tests, the newly pinned consensus fingerprint,
70 repository tests, monetary freeze and strict workspace/all-target Clippy.
The new fingerprint is
`7a05057fab8413f9a8d426b6289991717e439163bdbc4759092da4aaf7b00213e0e28e19a8568c9ab8c325caa6d721ba`.

Recoverable reset backups are retained by their operators, including the
previous server binary and configuration. Backup locations belong in private
operator records, not public repository documentation.

This verifies a height-zero restart and peer handshake, not fresh block relay,
load capacity or mainnet readiness. Neither node was instructed to mine, so the
reset remains at genesis. A two-node testnet intentionally still reports low
peer-diversity warnings; it is not independent production seed infrastructure.
