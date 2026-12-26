# FN-DSA Vendor Provenance

This directory is an auditable consensus dependency. It is not an untracked
copy of whichever `rust-fn-dsa` release is newest.

## Frozen base

- Upstream: <https://github.com/pornin/rust-fn-dsa>
- Release: `v0.3.0`
- Base commit: `daf14859b5aa3f8d75c42966ba7de83e6eb59997`
- Package version: `0.3.0`
- Upstream license: Unlicense, preserved in `LICENSE`

Workspace-inherited package metadata was expanded into each local manifest so
the five vendored packages build without the upstream workspace. Atho SPDX
headers and `#![allow(clippy::all)]` annotations were added, and the Rust source
was mechanically formatted. Those changes are not cryptographic changes.

## Reviewed semantic backports

Two fixes from later upstream history are deliberately present:

| Upstream commit | Local file | Purpose |
|---|---|---|
| `e06720efc7b3f0e0583a18851011dc21d59ed7c2` | `fn-dsa-sign/src/sampler.rs` | Saturate the shift count to `0..=63`; upstream describes the prior behavior as mostly harmless in practice. |
| `b0c78e874d745be79a6068fdffd6bfafff3d653d` | `fn-dsa-sign/src/sampler.rs` | Correct the 32-bit x86/SSE2 sampler subtraction to use `z1` instead of `z2`. |

No other semantic difference was found after stripping Atho headers, removing
the local Clippy annotation, applying `rustfmt`, and comparing all Rust source
against the base commit.

## Integrity and independent compatibility

`config/crypto/fn-dsa-v0.3.0-vendor.sha256` pins every Rust source file,
package manifest, benchmark source, and the upstream license. Run:

```bash
python3 scripts/verify_fn_dsa_vendor.py
```

The independent compatibility gate uses Thomas Pornin's separately implemented
C code at commit `745ee05b17167335c346e5e7edcc15b4a367d112`, which corresponds to the
same January 2025 prospective FN-DSA profile:

```bash
scripts/verify_falcon_c_reference.sh
```

That gate verifies Rust-produced signatures in C, C-produced signatures in
Rust, all nine Atho domain contexts, SHA3-384 prehash identification, both
Standard/Vault parameter sets, mainnet/testnet message separation, malformed
signatures, changed messages, and wrong domains. The resulting public corpus is
frozen at `tests/vectors/atho_falcon_reference_v1.tsv`.

## Upgrade rule

Never replace this tree merely because upstream publishes a newer version.
Keys, signatures, addresses, wallet files, and consensus validation depend on
these exact encodings. Any semantic update requires a named consensus upgrade,
independent vectors, wallet migration analysis, activation rules, and a full
network rollout.
