# Repository Data Files

This directory holds tracked, machine-readable project data rather than user
configuration or runtime state.

- `error-codes.json` is the public error-code registry generated from
  `crates/atho-errors`.
- `consensus/monetary-cadence-freeze-v1.sha256` pins the consensus files that
  define the Launch V1 monetary schedule. Validate it with
  `python3 scripts/verify_consensus_freeze.py`.

Runtime configuration, wallets, keys, databases, and peer state must not be
committed here. Their locations and environment variables are documented in
`docs/configuration.md`.
