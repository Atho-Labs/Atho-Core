# Validated Snapshot Release Process

Atho snapshot activation is fail closed. A bootstrap file is not trusted merely
because a project server supplied it. The release gate is the tuple of network,
genesis hash, height, tip hash, ruleset, and canonical UTXO commitment reproduced
by independent archive nodes.

On mainnet, testnet, and prunetest, startup also requires the exact bundle
SHA3-384 configured by the release. Both gates must pass. Regnet alone permits a
locally pinned bundle so the complete workflow can be regression tested without
inventing a public checkpoint.

## Produce Independent Reports

Stop each archive node at the agreed height, then run:

```bash
cargo run -p atho-node --bin atho-snapshot -- export \
  --network testnet --data-dir "$HOME/.local/share/Atho" \
  --out atho-testnet-HEIGHT.snapshot --report operator-HEIGHT.json \
  --operator "independent-operator-name" --archive-confirmed
```

`--archive-confirmed` asserts that the node retained complete genesis-to-tip
block bodies. Export refuses genesis-only state and never overwrites artifacts.
Another operator can independently recompute a report:

```bash
cargo run -p atho-node --bin atho-snapshot -- inspect \
  --input atho-testnet-HEIGHT.snapshot \
  --operator "second-independent-operator" --report second-HEIGHT.json
```

Compare at least two distinct operator reports:

```bash
cargo run -p atho-node --bin atho-snapshot -- compare \
  --report operator-HEIGHT.json --report second-HEIGHT.json
```

Comparison requires exact agreement on the bundle hash and every consensus
identity field. A match is only a release candidate. Activation requires a
reviewed protocol change record, authenticated reports, checkpoint-height
review, and a release that explicitly adds the tuple to
`audited_snapshot_commitments`. That release must update the consensus-freeze
manifest. Historical validation continues in the background after fast
activation.

## Mainnet activation checklist

Do not populate a mainnet commitment until mainnet has stable history. For each
candidate height, retain the two signed operator reports and the exact snapshot
artifact, verify both operators used archive nodes with distinct infrastructure,
and run `compare` in the release CI job. The activation change must include the
network, genesis hash, height, tip hash, ruleset version, UTXO commitment and
bundle SHA3-384 exactly as emitted by the matching reports. A second reviewer
must reproduce the comparison before the commitment is merged.
