# Exchange Integration

This guide defines the boundary between Atho's reference software and an
exchange's custody and accounting system. It is written for exchange engineers,
listing reviewers, custodians, and Atho release operators.

Atho follows the Bitcoin and Litecoin integration model: the reference software
provides validated chain data, wallet and transaction primitives, signing
formats, fee information, broadcast, and reorganization signals. An exchange
owns its customer ledger, custody policy, withdrawal approvals, compliance
controls, and operational availability. Those responsibilities must not be
placed inside consensus code or an unauthenticated public API.

## Readiness Summary

The repository already contains the fundamental protocol tooling required to
build an exchange integration:

- canonical full-node validation and accumulated-chainwork fork choice;
- block, transaction, address, UTXO, mempool, fee, and health queries;
- raw transaction decoding and broadcast through the normal validation path;
- deterministic receive and change address generation;
- headless balance, `listunspent`, `send`, and `sendmany` workflows;
- PSAT V1, offline profile-specific signing, signature combining, hardware-signer
  request/response artifacts, and canonical transaction finalization;
- persistent reorganization records and explicit transaction outcomes;
- a sequenced block/mempool change feed with cursor-gap and rescan detection;
- settlement quarantine fields and a fail-closed depth-2 reorg guard;
- cookie or HMAC-authenticated local RPC and loopback-only HTTP defaults.

That is comparable to the role Bitcoin Core and Litecoin Core play for an
exchange. Atho does **not** need to put customer balances, trading accounts,
identity checks, or a centralized withdrawal approval system into `athod`.

Exchange qualification tracks a frozen
versioned API contract, compatibility fixtures, sustained public-testnet
evidence, stable integration contracts, and signed production artifacts. An
exchange must still build or operate the custody services described below.

## Responsibility Boundary

| Capability | Atho reference software | Exchange or custodian |
| --- | --- | --- |
| Validate consensus and choose the higher-work chain | Yes | Verify through independently operated nodes |
| Query blocks, transactions, addresses, UTXOs, fees, and health | Yes | Consume and reconcile responses |
| Detect reorgs, conflicts, cursor gaps, and unsafe settlement | Yes | Pause credits/withdrawals and apply recovery policy |
| Generate addresses and construct/sign/broadcast transactions | Yes | Decide who may authorize a withdrawal |
| Offline transaction approval through PSAT/hardware artifacts | Yes | Secure keys and operate the signer ceremony |
| Customer balances and trade accounting | No | Yes |
| Deposit ownership mapping | No | Yes |
| Withdrawal idempotency, approval, and limits | No | Yes |
| HSM vendor integration and key ceremony | Generic artifacts only | Yes |
| KYC, AML, sanctions, fraud, and jurisdictional controls | No | Yes |
| Service-level objectives, incident response, and customer support | No | Yes |

This is intentionally similar to Bitcoin and Litecoin. Their node software
offers RPC, wallet, raw-transaction, fee, and chain-notification primitives;
exchanges build the customer ledger and production custody system around those
primitives.

## Recommended Exchange Topology

Do not combine the public node, customer database, hot-wallet signer, and cold
wallet on one host.

```text
public P2P nodes in independent networks
             |
             v
private archive/index nodes A and B
             |
       compare tip, height,
       chainwork and reorg state
             |
             v
deposit indexer + customer ledger
             |
             v
withdrawal coordinator -- limited hot signer
             |
             +---------- offline/HSM cold signer
```

Minimum production posture:

1. Run at least two archive nodes in different failure domains.
2. Keep node RPC and HTTP bound to loopback or a private service network.
3. Put remote access behind authenticated, encrypted, rate-limited transport.
4. Require node agreement before high-value settlement or withdrawal.
5. Keep only an intentionally limited operating balance in the hot wallet.
6. Keep treasury keys offline or in an independently controlled HSM.
7. Maintain a third recovery/staging node for upgrade and restore rehearsals.

An archive node is recommended for deposit history and investigations. A
pruned node can provide current UTXOs and recent history, but it can explicitly
report that an older confirmed-spender lookup is incomplete.

## Deposit Processing

### Address assignment

Assign a unique wallet-owned receive address to each customer or deposit
account. Persist at least:

- customer/account identifier;
- address and network;
- HD receive index or equivalent derivation reference;
- creation and retirement timestamps;
- address typo check shown to operators where applicable.

Addresses can be reserved ahead of time with the encrypted headless wallet or
exported through the desktop offline-address workflow. Exported addresses are
public routing data, not a wallet backup. Back up the advanced encrypted wallet
state and ensure mnemonic recovery scans through the highest reserved index.

### Canonical snapshot and incremental feed

Start from one canonical snapshot of the addresses being watched. Then consume
`getchainchanges` or `/api/v1/network/changes` in order.

Persist the following in the same database transaction as the customer-ledger
updates produced by a page:

- `next_after_sequence`;
- `applied_tip.hash` and height;
- every processed deposit outpoint;
- its current pending, confirmed, reorged, or conflicted state.

Identify deposits by `(txid, output_index)`, not only by transaction ID. Make
crediting idempotent with a unique database constraint on that outpoint.

Process every page while `has_more=true`. Stop automated settlement and rebuild
from canonical state when any of these fields require it:

- `gap_detected=true`;
- `cursor_ahead=true`;
- `feed_continuous_from_known_tip=false`;
- `rescan_required=true`.

Clear projected unconfirmed state after a `mempool_reset`. Atho's mempool is
deliberately not persisted across process restarts.

The feed currently retains 4,096 events. Gap detection makes missed history
fail closed, but exchange operators should poll continuously. Configurable,
larger retention and a reference consumer are recommended Atho improvements;
they are operational convenience and recovery improvements, not changes to
consensus validity.

### Confirmation and reorganization policy

Normal outputs are consensus-spendable after one confirmation. That is not an
exchange credit recommendation. The default wallet policy is six confirmations,
and Atho exposes 20 confirmations as the high-value recovery depth.

At a new-network launch, an exchange should choose confirmation tiers from
observed hashpower, miner concentration, peer diversity, deposit value, and its
risk tolerance. A conservative starting policy is at least 20 confirmations
for ordinary exchange credit, with higher thresholds or manual approval for
large deposits. Coinbase outputs remain immature until 200 inclusive confirmations.

Never credit an unconfirmed transaction as final. First-seen, no-replacement
mempool policy does not prevent another miner or partition from confirming a
conflicting spend.

When `automated_settlement_safe=false`, stop automated credits and withdrawals.
For a depth-2-or-greater reorg, review the retained transaction outcomes,
acknowledge the event through the confirmed local-write RPC command, and wait
for the reported 20-block recovery gate. The node reports the guard; the
exchange must enforce it.

## Withdrawal Processing

The reference wallet can select coins, send to multiple recipients, prepare
PSAT files, sign offline, validate the final fee and signatures, and broadcast. Production exchange
software must add a durable state machine such as:

```text
requested -> policy_checked -> approved -> inputs_reserved
          -> prepared -> signed -> broadcast_ready -> broadcast
          -> confirmed | rejected | quarantined_for_review
```

The exchange database should enforce:

- a unique immutable withdrawal request ID;
- an idempotency key for every external request;
- durable UTXO reservations before signing;
- exact recipient, amount, fee, and change approval records;
- a unique canonical transaction ID after finalization;
- safe rebroadcast of the same bytes without constructing a second spend;
- explicit handling for partial multi-transaction batch success;
- reconciliation after restart, reorg, rejection, or operator cancellation.

Atho Launch V1 has no replace-by-fee policy. Choose a sufficient fee before
signing and do not assume a low-fee transaction can be mutated while retaining
its transaction identity. Final fee validation runs after signatures because the
preimage commits to signed witness material.

Use PSAT and offline/hardware signing for treasury movement. The node and public
API should receive only the finalized signed transaction, never seed material,
mnemonics, wallet passwords, or HSM credentials.

## Interfaces to Use

Recommended node and integration calls include:

| Purpose | RPC / HTTP interface |
| --- | --- |
| Readiness and sync | `gethealth`, `getblockchaininfo`, `/api/v1/health`, `/api/v1/status` |
| Compare canonical tips | `getblockcount`, `getbestblockhash`, `getchainwork` |
| Initial and incremental indexing | address/UTXO endpoints plus `getchainchanges` or `/api/v1/network/changes` |
| Transaction lookup | `getrawtransaction`, `/api/v1/tx/<txid>` |
| Conflict investigation | `gettxspendingprevout`, `/api/v1/tx/<txid>/spending/<vout>` |
| Reorg safety | `getreorginfo`, `getreorghistory`, `/api/v1/network/reorgs` |
| Fee policy | `getmempoolfeeestimate`, `/api/v1/mempool/fee-estimate`, `/api/v1/fees` |
| Address validation | `validateaddress` or `validateathoaddress` |
| Broadcast | `sendrawtransaction` or local-only transaction broadcast HTTP routes |
| Peer and network diversity | `getnetworkinfo`, `getpeerinfo`, `/api/v1/peers/summary` |

Use local authenticated RPC for privileged operations. The embedded HTTP API
has no built-in authentication layer; its write routes are disabled by default
and must remain local unless an external authenticated gateway is deliberately
provided.

## Exchange Integration Work Remaining

These are the meaningful repository-level gaps. They should not be confused
with exchange-owned customer accounting:

1. Freeze and publish a formal versioned RPC/HTTP schema with compatibility
   fixtures and an error-code contract.
2. Publish a small reference deposit-indexer/change-feed consumer that
   demonstrates atomic cursor storage, outpoint idempotency, and reorg replay.
3. Make chain-change retention configurable and load-test large watched-address
   sets and long consumer outages.
4. Publish multi-node comparison and failover examples for tip, chainwork,
   reorg state, and settlement safety.
5. Complete independent consensus, cryptography, wallet, storage, and API
   review.
6. Complete sustained multi-host testnet, reorg, restart, hostile-network, and
   withdrawal-recovery rehearsals.
7. Ship reproducible signed binaries, checksums, SBOM, provenance, release
   rollback instructions, and an incident-response contact.
8. Publish the listing package: genesis identity, ports, address format,
   decimals, block cadence, maturity, fee rules, confirmation guidance,
   source commit, release signature fingerprint, and upgrade policy.

Items 1-4 make integration safer and easier. Items 5-8 are release-assurance
requirements. A built-in centralized exchange, customer ledger, or compliance
engine is neither required nor desirable in Atho Core.

## Testnet Acceptance Checklist

Before approving a listing or custody integration, demonstrate all of the
following on public testnet:

- unique addresses credit the correct customer outpoints exactly once;
- multiple outputs to one address and one transaction are handled correctly;
- pending deposits become confirmed only at the configured threshold;
- depth-1, depth-2, depth-6, and depth-20 reorgs reverse and restore ledger
  entries correctly;
- the settlement guard stops automation and requires the documented recovery;
- a process restart and `mempool_reset` do not create or lose customer credit;
- a deliberately expired change-feed cursor triggers a complete rescan;
- duplicate withdrawal requests do not create duplicate transactions;
- restart between input reservation, signing, broadcast, and confirmation is
  recoverable;
- batch partial failure is visible and reconciled;
- offline or HSM signing verifies exact recipients, amounts, fee, change,
  network, ruleset, and transaction ID;
- two independent nodes agree on height, tip hash, and chainwork before
  automated high-value settlement;
- node disagreement, sync lag, clock faults, disk pressure, and weak peer
  diversity generate operator alerts.

Related references:

- [API Reference](api.md)
- [Production API Guide](production-api.md)
- [Reorg Safety](reorg-safety.md)
- [Offline Transactions and PSAT](offline-transactions.md)
- [Production Deployment](production-deployment.md)
- [Testing](testing.md)
