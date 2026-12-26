# Settlement Assurance

Atho Launch V1 includes an optional, advisory settlement-assurance layer for
operators evaluating a low-value transaction after its first canonical
confirmation. It does not change consensus spendability, the six-confirmation
wallet default, coinbase maturity, or chainwork. It never reports consensus
finality and cannot prevent a majority-hashpower reorganization.

The feature is disabled by default. Missing policy, stale evidence, a failed
health gate, or an unavailable observer always denies fast eligibility. Normal
wallet settlement continues to use six confirmations.

## Defense Layers

1. Fork choice switches only for strictly greater accumulated chainwork. An
   equal-work fork cannot replace the branch a node accepted first.
2. Complete competing branch bodies are retained in a bounded in-memory sync
   pool and summarized in a bounded persistent evidence ledger before a reorg.
3. A rejected mempool double spend is persisted only after the candidate passes
   normal transaction, signature, fee, size-policy, and UTXO validation.
4. Independent observers sign network-scoped transaction and chain views with
   separate Falcon-512 observer keys.
5. The convergence delay is the configured floor or twice the measured block
   header-to-body propagation p99, whichever is greater, subject to a cap.
6. Peer network-group diversity, minimum estimated hashrate, mining
   concentration, recent reorgs, and the durable reorg guard are hard gates.
7. Pool share receipts prove partial SHA3-384 work on a canonical parent. They
   are advisory only and never add consensus chainwork.
8. RPC, HTTP, and the desktop transaction view expose eligibility and exact
   blocker codes. Integrations must enforce the result themselves.

The persistent ledger retains at most 128 competing forks, 512 validated
conflicts, 256 observer reports, and 512 partial-work receipts. Fork and work
evidence expire after 10 minutes. Rejected conflicts expire after 24 hours.
Observer reports use their signed expiry, with a maximum 10-minute lifetime.

## Enable An Operator Policy

Use measured values from the public testnet soak. Do not copy the example
hashrate or amount into mainnet without review.

```bash
export ATHO_SETTLEMENT_ASSURANCE_ENABLED=1
export ATHO_SETTLEMENT_MAX_EXPOSURE_ATOMS='<reviewed-low-value-limit>'
export ATHO_SETTLEMENT_MIN_HASHRATE_HPS='<measured-mainnet-floor>'
export ATHO_SETTLEMENT_OBSERVER_QUORUM=3
export ATHO_SETTLEMENT_MIN_PEER_GROUPS=3
export ATHO_SETTLEMENT_MAX_MINER_SHARE_BPS=2500
export ATHO_SETTLEMENT_MIN_MINING_SAMPLE_BLOCKS=20
export ATHO_SETTLEMENT_RECENT_REORG_BLOCKS=20
export ATHO_SETTLEMENT_BASE_CONVERGENCE_SECS=15
export ATHO_SETTLEMENT_MAX_CONVERGENCE_SECS=60
export ATHO_SETTLEMENT_MIN_SHARE_BITS=12
```

`ATHO_SETTLEMENT_MAX_MINER_SHARE_BPS=2500` means 25%. Coinbase destinations
are only a lower-bound concentration heuristic because one operator can rotate
destinations. `ATHO_SETTLEMENT_MIN_HASHRATE_HPS=0` and a zero exposure limit
are treated as unconfigured and deny eligibility.

## Independent Observers

Each observer must run under a different operator and network group. Generate a
separate observer identity; never use a wallet key or P2P node-identity key.

```bash
cargo run -p atho-node --bin atho-observer -- init \
  --network testnet \
  --observer-id exchange-observer-a \
  --network-group operator-a \
  --identity ./observer-a.json
```

The command creates an owner-only identity and prints its public allowlist
entry. On Unix, signing refuses an identity readable or writable by group or
other users. Configure the settlement node with a JSON array containing at
least the quorum number of unique observer IDs, public keys, and network groups.
The trust set is bounded to 16 entries:

```bash
export ATHO_SETTLEMENT_OBSERVERS_JSON='[
  {"observer_id":"exchange-observer-a","network_group":"operator-a","public_key_hex":"..."},
  {"observer_id":"exchange-observer-b","network_group":"operator-b","public_key_hex":"..."},
  {"observer_id":"exchange-observer-c","network_group":"operator-c","public_key_hex":"..."}
]'
```

An observer signs the view from its own fully synced node:

```bash
cargo run -p atho-node --bin atho-observer -- sign \
  --network testnet --identity ./observer-a.json \
  --txid "$TXID" --block-height "$BLOCK_HEIGHT" --block-hash "$BLOCK_HASH" \
  --tip-height "$TIP_HEIGHT" --tip-hash "$TIP_HASH" --chainwork "$CHAINWORK" \
  --ttl 120 > observer-report.json
```

Submit the complete JSON through authenticated local RPC:

```bash
cargo run -p atho-node --bin atho-cli -- --network testnet \
  submitobserverreport "$(cat observer-report.json)"
```

The receiving node verifies the Falcon signature, network/genesis domain,
allowlisted key, expiry, transaction block, observer tip, and exact tip
chainwork against its local canonical chain. An older or duplicate signed view,
a signer replayed on another Atho network, a modified field, an unknown key, a
stale report, or a noncanonical view is rejected. Quorum counts unique observer
IDs and unique configured network groups.

## Query Assurance

```bash
cargo run -p atho-node --bin atho-cli -- --network mainnet \
  getsettlementassurance "$TXID" "$EXPOSURE_ATOMS"

cargo run -p atho-node --bin atho-cli -- --network mainnet \
  getsettlementevidence 20

curl "http://127.0.0.1:8080/api/v1/tx/$TXID/assurance?exposure_atoms=$EXPOSURE_ATOMS"
curl 'http://127.0.0.1:8080/api/v1/network/settlement-evidence?limit=20'
```

`fast_settlement_eligible=true` requires every configured gate. The response
also reports normal wallet eligibility, confirmations, assessed exposure,
observer and peer-group counts, propagation p99, convergence delay, hashrate,
mining concentration, fork/conflict evidence, and machine-readable blockers.
`consensus_finality` is always `false`.

The optional exposure argument is the value the integration is about to credit.
If omitted, the evaluator conservatively uses the transaction's total outputs.
An integration must not understate its actual exposure to bypass the configured
limit.

## Pool Work Receipts

`atho-pool serve` automatically samples at most one accepted-share receipt per
worker connection every 10 seconds and always submits block-candidate receipts.
Set a stable public identifier for each independently operated pool:

```bash
cargo run -p atho-node --bin atho-pool -- serve \
  --network testnet --pool-id pool-operator-a \
  --listen 0.0.0.0:29951 --token-file ./pool-master.secret
```

The node recomputes the header hash and checks the share target, minimum share
difficulty, network, receipt freshness, height, and canonical parent. A receipt
on a branch that later becomes noncanonical blocks fast eligibility while it
remains live.
Aligned pool IDs remain diagnostic because the V1 connection identity does not
sign the locally submitted receipt or prove control of the label. They do not
satisfy observer quorum and never increase chainwork, confirmation count, or
block validity.

## Limits

This layer reduces uncertainty from propagation races, visible double spends,
known forks, weak topology, and inconsistent observers. It cannot detect a
private fork before anyone reveals it, prove that two hosts have independent
ownership, or make one confirmation equivalent to six under majority
hashpower. High-value payments should continue to use 20 or more confirmations
and operator review appropriate to their exposure.
