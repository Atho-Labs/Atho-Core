# Vendored Dependencies

This directory contains source dependencies that are pinned in the repository
because they participate in Atho's consensus-critical cryptography.

- `fn-dsa/` is the upstream Rust FN-DSA/Falcon implementation used by
  `crates/atho-crypto`. Its own license, provenance, package boundaries, and
  source history must remain intact when it is updated.

Do not place generated build output in this directory. Cargo build artifacts
belong under the ignored `target/` directory.
