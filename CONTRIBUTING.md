# Contributing to Atho

Atho is a consensus-sensitive Rust workspace. Small, reviewable changes with
clear tests are easier to verify than broad refactors. See the
[documentation index](docs/index.md) for the current protocol and operator
guides, and [architecture](docs/architecture.md) for crate responsibilities.

## Before changing code

- Keep network, serialization, monetary, block-validity, and wallet-signing
  changes separate from unrelated UI or documentation cleanup.
- Treat consensus constants, genesis identities, frozen test vectors, and
  persisted formats as compatibility boundaries. Never change them as a side
  effect of refactoring.
- Include a regression test for a bug fix. For a consensus-rule change, add
  valid and invalid boundary vectors and update the specification and release
  notes in the same change.
- Do not commit wallets, keys, node identities, RPC cookies, chain databases,
  logs, or local configuration secrets. Use a test network and temporary data
  directory for experiments.

## Local checks

### Keep private data out of Git

Ignore rules cover wallet exports, private signing keys (including encrypted
ones), SSH/cloud credentials, RPC cookies, real `atho.conf` files, local databases
and secret-scan reports. Public trust configuration and reviewed public test
vectors remain versioned. Never put real secrets in examples, issue reports,
screenshots, logs or commit messages; use obvious placeholders.

`.gitignore` does not remove files already tracked and does not prevent
`git add --force`. Before committing, inspect `git status --short` and
`git diff --cached`, then run `python3 -m unittest tests.test_repository_hygiene`.

The Repository Secret Protection workflow scans Git history using Gitleaks
8.30.1 with a checksum-pinned download, full redaction and default detection
rules. Exceptions are limited to the public RFC 6455 sample nonce in protocol
tests and three exact historical public-key vector findings. Do not add broad
file/commit exclusions or suppress findings without checking them. To reproduce
with that trusted scanner installed:

```bash
gitleaks git --config .gitleaks.toml --gitleaks-ignore-path .gitleaksignore \
  --ignore-gitleaks-allow --redact=100 --no-banner --log-opts="--all" .
```

Detection is a guard, not proof that all possible credentials or personal data
are absent. If a real secret reaches a commit, revoke or rotate it first;
removing the current file does not erase history, forks or existing clones.
Coordinate any history rewrite separately. Never post the secret in a report.

### Build and test

Run the focused tests for the changed crate, then the repository checks before
proposing a release:

```bash
cargo fmt --all --check
cargo check --workspace --all-targets
python3 -m unittest discover -s tests -q
python3 scripts/verify_consensus_freeze.py
```

The complete test, lint, dependency, and multi-node gates are in
[Testing](docs/testing.md). A passing local check is evidence for its scope,
not a claim that every network or recovery condition has been exercised.

## Documentation and generated papers

Edit the Markdown sources in `docs/whitepaper/`, not the PDFs alone. Regenerate
both public PDFs with `python3 scripts/render_public_documents.py` when a
paper or specification changes. Keep the white paper concise; put exact rules
and implementation references in the technical specification. Every maintained
guide belongs in `docs/index.md`, and local links and shell examples must pass
the documentation tests.

## Repository organization

- Use lowercase kebab-case for general documentation filenames. Branded paper
  sources under `docs/whitepaper/` retain their published names.
- Put Atho workspace code in `crates/`, pinned third-party source and licenses
  in `vendor/`, and tracked machine-readable registries in `config/`.
- Keep public release PDFs at the root; keep their editable Markdown sources in
  `docs/whitepaper/`.
- Do not commit `target/`, `build/`, virtual environments, editor settings,
  runtime databases, fuzz corpora, logs, wallets, keys, or generated caches.
- Do not duplicate vendored code or packaged assets merely to rename them.
  Preserve upstream licenses and explain any intentionally duplicated source
  and runtime assets in the architecture documentation.

## Release boundaries

Do not publish a source checkout as a signed release. Follow
[Release](docs/release.md) for tags, manifests, signatures, provenance, and
operator handoff. Document known limitations and unresolved findings plainly;
do not remove a warning merely to make a release appear ready.
