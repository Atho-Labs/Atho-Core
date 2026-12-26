# Vendored FIPS 205 source

Upstream: https://github.com/integritychain/fips205
Version: 0.5.0; archive commit `8eba1259c5e6bf9c7d7a3bcf2dcc9ddfe0acd190`.
Input: user-supplied `fips205-main.zip`.
Archive SHA-256: `744598b2d64e8a11086ff3d70ae6e59779a3692cf3843a409d33a36b842dbbd8`.

Only the Rust core, tests, licenses, and upstream documentation are retained.
Unused FFI, WASM, benchmarks, fuzz workspaces and automation are omitted.
Manifest patches replace the nested FFI workspace declaration with an empty
standalone workspace and omit the unused benchmark target declaration.
Cryptographic algorithms and ACVP vector data are unmodified. The changelog
has one trailing space removed; its text is otherwise retained. The ten `src/*.rs`
files and `tests/nist_vectors/main.rs` have repository-wide rustfmt layout and
trailing-comma changes only, reproduced with
`rustfmt 1.9.0-stable (59807616e1 2026-04-14)`. Each formatted file was compared
byte-for-byte with that formatter's stdout for the original ZIP member
(`--edition 2021 --emit stdout --config skip_children=true`). The three gzip
ACVP data files remain byte-identical to the ZIP.
Atho enables only `slh-dsa-shake-128s`, with OS entropy supplied by its adapter.
This is an implementation of FIPS 205, not a validated FIPS cryptographic module.

From the repository root, reproduce the enabled parameter set's complete ACVP
campaign with:

```sh
CARGO_TARGET_DIR=target cargo test --manifest-path vendor/fips205/Cargo.toml --release --no-default-features --features slh-dsa-shake-128s --test nist_vectors --offline -- --nocapture
```

The December 10 run executed 10 key-generation, 52 signature-generation and 42
signature-verification cases with no smoke skips. Cases for the eleven disabled
parameter sets are explicitly feature-skipped, not claimed as tested. The nested
lockfile pins this independent test workspace; the root lockfile pins Atho's
production dependency graph.
