# P2P Runtime Hardening

This document describes Atho's local network-resource, peer-selection, and
transport-privacy policy. These controls do not change consensus validity,
accepted blocks, accepted transactions, network magic, or wallet/RPC behavior.

## Runtime Controls

The integrated audit also caps announced-block tracking, validation-state maps
and persisted peer health; limits unsolicited disconnected blocks; enforces the
30-second identity deadline during partial frame reads; and bounds discovered
endpoint retry workers. Authentication does not eliminate hostile input:
authenticated message allocation limits and other remaining findings are listed
in [Mainnet Readiness](mainnet-readiness.md). These controls are not Sybil proof.

Defaults are centralized in `crates/atho-p2p/src/config.rs`.

| Control | Default | Behavior |
| --- | ---: | --- |
| Per-peer accounting window | 60 seconds | Accounts bytes, messages, transaction units, header units, and expensive requests independently for every connection. |
| Inbound bytes | 1 GiB per peer/window | Disconnects a peer that exceeds the transport budget; the roughly 13 MiB maximum frame applies first and includes headroom above the 12 MB canonical raw block cap. |
| Messages | 30,000 per peer/window | Bounds high-rate small-message traffic. |
| Transaction units | 150,000 per peer/window | Charges transaction-bearing payloads and inventory by contained item count. |
| Header units | 50,000 per peer/window | Charges headers and block inventory by contained item count. |
| Expensive request units | 200,000 per peer/window | Weights transaction verification, block bodies, data requests, and full-mempool requests by expected work. |
| Response budget | 256 MiB and 500,000 work units per peer/window | Charges the encoded bytes and payload complexity actually returned, independently of the request frame size. |
| Outbound queue | 4,096 messages / 80 MiB per peer | Prioritizes handshake, ping, header, and block-recovery traffic over address and transaction relay. Higher-priority traffic can evict lower-priority traffic. |
| Validation dispatch | 4 jobs / 40 MiB total | Bounds queued untrusted validation data by both count and aggregate bytes. Enqueue wait is 1 second; response timeout is 2 minutes. |
| Cryptographic handshakes | 16 inbound / 16 outbound | Separate slot pools prevent inbound saturation from consuming outbound handshake capacity. Local slot exhaustion is not a peer failure. |
| Frame delivery | 2-minute inactivity / 3-minute absolute | Stops both silent and byte-drip peers; progress cannot extend the absolute whole-frame deadline. |
| Ready-session inbound idle | 90 seconds | Tolerates brief route, Wi-Fi, VPN, or host pauses before replacing a silent session. Idle and transport failures are availability signals, not peer misconduct. |
| Inbound admission | 32 total, 8 per IP, 16 per network group | Normalizes source ports away and enforces total, IP, and IPv4 `/16` or IPv6 `/32` limits before encrypted handshakes consume cryptographic work. Developer-only regnet/prunetest allow the full 32-peer cap from one host for local cluster testing. |
| Address-message ingress | 8 messages per IP/minute on public networks | Covers one discovery message from every permitted same-IP session, then drops excess gossip and aggregates abuse across changing source ports. Regnet/prunetest raise the allowance to 32 for local clusters. |
| `getdata` block request | 5 block hashes per request | The downloader caps each request by both the 8-response count ceiling and the 64 MiB response ceiling using the 12 MB maximum raw block size. It refills bounded batches as bodies arrive instead of leaving unservable hashes in flight. |
| `getdata` block response | 8 blocks / 64 MiB per request | Bounds simultaneously materialized block replies; encoded responses are immediately admitted to the bounded priority queue and charged to the response budget. |
| Block response timeout | 60 seconds | Allows a 12 MB body to arrive over a modest link before retrying another peer; the stale-sync watchdog derives its threshold from this value. |
| Compact block relay fanout | 6 peers per new tip | Sends compact blocks to the selected subset. Other ready peers receive lightweight block inventory and fetch through bounded `getdata`, so sparse or star topologies still converge. |
| Persisted anchors | up to 16, 14-day age | Recent healthy outbound peers receive bootstrap priority across restarts. Degraded peers do not retain active-anchor priority. |
| Feeler connection | one temporary slot every 2 minutes | Probes a non-anchor address outside the regular outbound limit, then disconnects after a successful handshake. |
| Peer-address clock skew | 10 minutes maximum future time | Rejects public peer records with implausibly future timestamps. Peer-advertised DNS names are rejected; configured DNS seeds resolve in the outbound connector and explicitly advertised DNS endpoints resolve to IPs before public accounting. |

## Encrypted Transport

Public P2P sockets use an automatic PQC-hybrid encrypted transport before the
normal `version` / `verack` handshake. The application message layer is still
the same Atho wire protocol; the transport wraps already encoded frames.

| Layer | Current choice | Purpose |
| --- | --- | --- |
| Classical key agreement | X25519 ephemeral | Fast forward secrecy against classical passive observers. |
| Post-quantum key agreement | ML-KEM-768 | NIST-standard lattice KEM for long-horizon confidentiality against store-now/decrypt-later attackers. |
| Packet encryption | ChaCha20-Poly1305 | Authenticated encryption for each P2P record. |
| Key derivation | HKDF-SHA3-256 over both shared secrets and the network-bound transcript | Separates client-to-server and server-to-client keys, record-length masks, and nonce prefixes. |
| Fingerprint reduction | no plaintext Atho frame header, masked encrypted-record lengths, bounded random padding for small records | Hides command names, checksums, exact short-message lengths, and unencrypted block/tx payloads from passive observers. |
| Peer identity authentication | Falcon-512 node identity over the encrypted transport transcript | Proves continuity of a node identity without using wallet keys or consensus keys. |
| Directional rekeying | deterministic per-direction rekey after `1,000,000` records or `1,073,741,824` bytes | Limits long-lived session key lifetime without an extra round trip. |
| Tx-origin timing reduction | small encrypted tx-inventory batch window | Makes first-seen transaction timing less exact while keeping block/header/compact relay immediate. |

The first transport messages are fixed-size, magic-free handshake records:
`X25519 public key || ML-KEM-768 public key || random || version` from the
initiator and `X25519 public key || ML-KEM-768 ciphertext || random || version`
from the responder. The transcript includes the selected Atho network ID and
P2P magic, so cross-network handshakes derive different record keys.

The local service bit `NODE_PQC_TRANSPORT` is now part of
`LOCAL_NODE_SERVICES`. Because Atho is still pre-launch, the V1 public network
default is to require this transport rather than preserve legacy plaintext
compatibility. Local protocol tooling can explicitly set
`ATHO_P2P_TRANSPORT_ENCRYPTION=off` or `plaintext` only on regnet. Mainnet,
testnet, and prunetest ignore plaintext downgrade attempts and keep transport
encryption required.

After the encrypted transport is derived, peers exchange an encrypted
`peerauth` message before `version` / `verack`. The message contains a public
Falcon-512 node identity key, a network-bound node fingerprint, transport
privacy feature settings, and a Falcon signature over the transport transcript,
role, feature block, fingerprint, and public key. The identity is local node
identity only: it is not a wallet key, not a mining key, not a consensus key,
and not an authorization token.

The node identity is created automatically at
`<network data root>/node-identity.json` and stored with owner-only permissions
on Unix. If the file is lost, the node creates a new identity; funds,
chainstate, and consensus validity are unaffected. Peers accept unknown
identities by default. Outbound identities selected by the node are recorded in
the bounded `peer-identities.json` continuity book and a change for the same
endpoint is lightly discouraged. Ephemeral inbound source ports are
authenticated for the session but never persisted as identities. Runtime
identity, sync, address-rate, compact-relay, observation, and health cache
entries are removed at disconnect; durable outbound health history stays
available for reputation and backoff decisions.

Outbound selection excludes endpoints that resolve to a local listener or to
an explicitly configured advertised address. After authentication, the node
also rejects any peer presenting its own Falcon node identity. This identity
check is the final backstop for NAT, DNS, and multi-address cases where endpoint
comparison alone cannot reliably recognize a connection back to the same node.

The setup order is:

```text
TCP connect
  -> fixed-size X25519 + ML-KEM-768 transport-v1 handshake
  -> ChaCha20-Poly1305 encrypted records begin
  -> encrypted peerauth identity/features exchange
  -> encrypted version/verack application handshake
  -> normal sync, compact-block relay, mempool relay, and validation
```

This layer provides link confidentiality, record tamper detection, and node
identity continuity for each direct TCP peer connection. It does not hide IP
addresses, global timing, total byte volume, or the transaction graph after a
peer decrypts its own hop. Consensus security remains based on local
validation, accumulated proof-of-work, network identity, and chainstate rules.

## Peer-Verified Endpoint Migration

Endpoint advertisement is opt-in. `off` is the default for wallets, desktops,
and private nodes. `explicit` publishes an operator-configured static IP or DNS
endpoint. `auto` is for deliberately public nodes whose reachable address can
change.

Auto mode does not trust one peer or immediately relay a local-interface or
router-mapping candidate. Three authenticated node identities spanning at
least two IPv4 `/16` or IPv6 `/32` network groups must agree on the observed
endpoint, and peers from at least two groups must successfully connect back.
Only then does the node sign an announcement containing its persistent node
identity, endpoint, increasing sequence number, creation time, expiration, and
Falcon signature.

Announcements are short-lived, periodically re-verified, bounded in memory,
and accepted only when the signature, lifetime, public endpoint, and monotonic
sequence are valid. A newer identity-bound announcement replaces the old
endpoint, which stops being relayed. The negotiated
`NODE_ENDPOINT_MIGRATION` service bit keeps older V1 peers compatible: peers
without support continue ordinary P2P operation and receive no migration
messages.

The validation worker keeps chainstate mutation serialized and deterministic.
Socket threads submit bounded jobs instead of competing to perform expensive
message processing under the shared node write lock.

## Eclipse Resistance

Outbound selection applies these layers:

1. recent healthy persisted anchors,
2. IPv4, IPv6, and DNS-family diversity when available,
3. distinct IPv4 `/16` and IPv6 `/32` network groups,
4. source-diverse address-manager candidates,
5. periodic feeler probes for untried groups.

The peer book reserves 32 entries for operator/manual and trusted bootstrap
connections. When untrusted gossip reaches its capacity, the oldest
never-connected sourced record is evicted. Address-source accounting follows
the normalized source IP rather than an attacker-controlled ephemeral port.

Built-in DNS seeds remain available. Operators can add independently operated
seed names without replacing those defaults:

```bash
export ATHO_P2P_DNS_SEEDS="seed-a.example.org,seed-b.example.net"
```

This uses the host's configured resolver path. Production deployments should
also use resilient host DNS configuration and seed names controlled by
independent operators. `ATHO_P2P_PEERS` supplies priority peers without
disabling public discovery, preventing a stale VPN or dynamic address from
stranding the node. Deliberately isolated deployments can opt into the strict
behavior with `ATHO_P2P_PEER_ONLY=1` or `peeronly=1`.

## Peer Quality

Peer health is persisted with backward-compatible migration from the earlier
record format. Quality is based on useful blocks, headers, and transactions,
plus separate penalties for invalid responses, stalls, and resource-limit
violations. Raw byte volume does not improve a peer's score. A handshake alone
records availability and clears connection-only retry backoff, but does not
increase protocol quality. Useful protocol work is required to improve quality.

DNS failures, refused routes, timeouts, resets, idle sessions, and handshake
I/O drops remain availability failures: they receive bounded reconnect backoff
without reducing quality or adding a ban score. Malformed frames, invalid
encrypted records, invalid remote identity proofs, protocol violations, and
resource abuse retain their normal penalties. This prevents one local network
outage from making every previously healthy peer appear malicious.

`GET /api/v1/peers/summary` reports anchor state, successful sessions, useful
work counters, invalid responses, stalls, resource-limit hits, dropped outbound
messages, and average validation latency.

## Sync And Relay Efficiency

Established peer sessions poll pending block and mempool announcements on every
peer-loop cycle, independently of whether inbound traffic is continuous or the
socket reaches its idle timeout. A locally accepted RPC, API, desktop, or PSAT
transaction therefore enters the normal inventory/getdata relay path without
waiting for another block. Public networks retain the configured 250 ms
origin-batching jitter. Per-peer announced-transaction sets prevent duplicate
inventory spam, and transaction relay remains gated while the node is not fully
synchronized.

The current downloader uses bounded adaptive windows rather than treating every
peer as equally capable. Successful throughput and latency measurements expand
assignments for healthy peers. Timeouts, invalid responses, and stalls reduce a
peer's window and penalty-aware scheduling reassigns the work. Disconnects,
`notfound` replies, and stale requests return block hashes to ordered pending
work so one weak peer cannot strand initial sync.

Each block `getdata` message is small enough for a conforming peer to answer in
full under both response ceilings. With the Launch V1 limits, the worst-case
byte calculation is `floor(64 MiB / 12,000,000 bytes) = 5` blocks per request.
Multiple bounded exchanges remain pipelined as bodies arrive. Once headers are
known through the advertised target, connected-body progress does not reopen
header sync. An empty response at that already-known header tip is expected
while bodies catch up and is not evidence that the peer lied about its height.

Archive nodes advertise `NODE_NETWORK`; pruning-mode nodes advertise
`NODE_NETWORK_LIMITED`. Both retain mandatory witness and encrypted-transport
service bits. Historical block assignments require a full-history peer, while
limited peers remain useful for recent blocks they can actually serve.

A peer that advertises a height and then returns a terminal header sequence
below that height is excluded as a source for the unresolved range while the
global sync target remains unchanged. That availability inconsistency is
recorded for diagnostics and scheduling, but it does not by itself add a
permanent ban score: an honest peer can reorg, restart, prune, or race a status
update. Invalid headers, invalid blocks, malformed responses, and proven
protocol abuse retain their normal penalties. This distinction prevents
initial-sync reconnect loops from eventually banning otherwise valid peers.

When both peers negotiate the feature, mempool reconciliation exchanges sorted,
salted 64-bit transaction fingerprints and requests only the difference.
Duplicate or unsorted sets are rejected, local short-ID collisions are omitted,
and ordinary inventory remains the fallback. Negotiated Zstandard compression
is restricted to compressible control/history messages such as headers,
addresses, inventory, and reconciliation. Receivers enforce a declared output
bound and a `128:1` ratio limit before allocation; whole Falcon-heavy blocks are
not compressed by default.

Compact-block performance is tracked per peer. Repeated poor mempool overlap
switches that peer to immediate full-block fallback instead of repeatedly
spending bandwidth on unsuccessful reconstruction.

Transaction announcements honor the remote peer's `relay=false` preference.
Compact-block delivery and transaction/address announcements use their
configured fanout limits. Other ready peers receive lightweight block
inventory and fetch through the bounded `getdata` path.

## Verification

Run these checks after changing P2P framing, encrypted transport, peer
selection, sync scheduling, compact blocks, or peer diagnostics:

```bash
cargo test -p atho-p2p --lib
cargo test -p atho-storage peer_health
cargo test -p atho-rpc peer_diagnostics_decode_responses_from_before_quality_metrics
cargo test -p atho-node --lib validation_dispatcher_
cargo test -p atho-node --lib bootstrap_
cargo test -p atho-node --lib tcp_p2p::tests
```

For a release candidate, include these in the broader gate:

```bash
cargo fmt --all --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings -A clippy::manual_is_multiple_of
cargo test --workspace --all-targets --no-fail-fast
python3 -m unittest discover -s tests -v
```

Release verification must also include adversarial harnesses and sustained
multi-host testing. Passing local tests reduces known regression risk; it does
not prove that regressions are impossible.
