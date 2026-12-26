# Atho Mining Pool Gateway

`atho-pool` is an operator-preview pool-facing layer above Atho's existing
`getblocktemplate` and `submitblock` RPC methods. It is intentionally separate
from `athod`: exposing a pool listener never exposes the node's administrative
RPC credentials. Pool qualification includes public testnet soak and operator
review alongside the release node.

## Security Model

- Every connection uses Atho's hybrid X25519 + ML-KEM-768 handshake and
  ChaCha20-Poly1305 records before worker credentials or jobs are sent.
- The server signs the encrypted transcript with its persistent Falcon node
  identity. Miners require the expected 64-character identity pin.
- A worker must authenticate with a credential derived for that exact worker;
  the pool master secret is never distributed to miners.
- Each worker receives a deterministic isolated nonce range so workers do not
  duplicate the same search space.
- The gateway recomputes every submitted share hash on CPU.
- Duplicate-share history is memory-bounded without making an active job's old
  nonces creditable again. Stale jobs are checked against a fresh node template
  before any credit is recorded.
- A network-target candidate is submitted through `submitblock`; the node then
  independently performs normal consensus and chainstate validation before the
  share is credited.
- Accepted-share totals and candidate counts are atomically written to a JSON
  ledger after validation. Failed persistence rolls in-memory credit back. The
  ledger is accounting input, not an automatic custody or payout wallet.
- The listener caps total and per-IP connections, concurrent cryptographic
  handshakes, active workers, message size, handshake time, message time, and
  duplicate-share state.
- Accepted shares are sampled at most once per worker connection every 10
  seconds, while block candidates always produce a bounded partial-work receipt
  submitted to the local node. The node recomputes the SHA3-384 share and
  canonical parent. Receipts are advisory settlement evidence only and never
  add chainwork or make a block valid.

This is Atho Pool Protocol V1. It follows the security and job lifecycle goals
of Stratum V2 but is not wire-compatible with Stratum V2.

## Start A Node And Gateway

Run a synced node with RPC authentication enabled. Keep RPC bound to localhost.

```bash
umask 077
openssl rand -hex 32 > pool-master.secret
chmod 600 pool-master.secret

atho-pool identity --network testnet
atho-pool credential --worker company.rig-01 \
  --token-file ./pool-master.secret > company.rig-01.token
chmod 600 company.rig-01.token
```

```bash
cargo run -p atho-node --bin athod -- --network testnet

cargo run -p atho-node --bin atho-pool -- serve \
  --network testnet \
  --pool-id pool-operator-a \
  --listen 0.0.0.0:29951 \
  --rpc-addr 127.0.0.1:19850 \
  --token-file ./pool-master.secret \
  --share-leading-zero-bits 12 \
  --ledger ./pool-ledger.json
```

The serve-side token file is a master secret and must be readable only by the
pool account. `ATHO_POOL_TOKEN` is also accepted for supervised deployments.
Avoid command-line tokens because process listings can expose them. Generate a
different derived token for each worker and rotate the master if it is
disclosed. The `identity` command must use the same network data directory as
the server; publish its output to miners through an authenticated channel.
Firewall the pool port to intended miners where practical. The gateway loads
the node's RPC cookie or configured RPC authentication from the normal Atho
data directory. Use a stable `--pool-id` for diagnostics. Pool receipts do not
cryptographically authenticate ownership of that label, so aligned receipts
cannot satisfy the independent observer quorum.

## Connect Miners And Failover Pools

```bash
PRIMARY_FALCON_ID="replace-with-primary-64-hex-falcon-id"
FAILOVER_FALCON_ID="replace-with-failover-64-hex-falcon-id"
cargo run -p atho-node --bin atho-pool -- mine \
  --network testnet \
  --worker company.rig-01 \
  --token-file ./company.rig-01.token \
  --server-id "$PRIMARY_FALCON_ID" \
  --pool primary.example:29951 \
  --server-id "$FAILOVER_FALCON_ID" \
  --pool failover.example:29951
```

Supply one `--server-id` for all endpoints only when they intentionally share
one node identity; otherwise supply one ID per pool in matching order. The
miner requests a fresh job after every accepted share. A changed template
cancels the previous job. Connection or protocol failure rotates to the next
endpoint and retries with a bounded delay.

## Integrating Existing Pool Software

Pool software can either invoke `atho-pool` as its authenticated job gateway or
implement the versioned messages in `crates/atho-node/src/pool.rs`. The minimum
flow is `Authorize`, `GetJob`, repeated `SubmitShare`, and another `GetJob` after
acceptance or cancellation. Message sizes are bounded and trailing bytes are
rejected.

Payout construction remains a separate wallet operation. A production operator
should convert immutable ledger intervals into reviewed payout batches, retain
the source interval and transaction IDs, and reconcile paid totals before
marking an interval complete.
