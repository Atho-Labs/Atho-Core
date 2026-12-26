# Inbound Connectivity

## Shared bounded socket I/O

`atho-net-io` is a dependency-free Rust socket helper shared with the mobile
bridge. It does not link the database, miner, wallet or full-node runtime.
Full-node frame reads retain their existing idle/stall/whole-frame limits;
established writes now apply an absolute budget using the configured write
timeout. A slow reader cannot renew that budget indefinitely. Encoded-frame
reuse, compression caches and encrypted record sequencing are unchanged.

Lean clients can use `IoControl` to bind connect/read/write work to one deadline
and shut down an attached socket on cancellation. DNS uses at most two bounded
resolver workers; platform DNS itself cannot be forcibly cancelled. An in-flight
OS TCP connect is bounded to five seconds or the remaining operation budget.
Cancellation therefore does not promise instantaneous termination of every OS
call. No wire version, consensus rule, signature scheme or fee rule changes.

Validation for this change: eight shared-I/O tests passed (slow trickle,
blocked reader, cancellation, safe cancellation-ownership transfer, EOF/idle
distinction and write-timeout policy),
all 52 full-node TCP networking tests passed, and five event-related tests
passed, including a real WebSocket upgrade/cursor response. The event upgrade
now requires a valid 16-byte Base64 nonce and a `Connection: Upgrade` token.
These are targeted regression results, not a throughput benchmark, exhaustive
audit or mainnet security certification. Remote running nodes are not upgraded
by a repository push.

For mobile relay session reuse and third-party compatibility requirements, see
[the light-client contract](mobile-light-client-api.md#transport-lifecycle).

Atho listens for inbound P2P peers and makes outbound connections at the same
time. The listener is on by default; router port mapping is off by default.
Outbound connectivity is enough to sync, relay transactions, and mine. An
inbound-reachable node helps other nodes discover and connect to the network.

| Network | Default P2P TCP port |
| --- | ---: |
| Mainnet | 56000 |
| Testnet | 9100 |
| Regnet | 9200 |
| Prunetest | 9300 |

## Desktop Setup

1. Open **Settings > Node** and find **P2P connectivity**. Check the actual
   listener address and outbound/inbound peer counts. A listener on
   `127.0.0.1` accepts only local connections.
2. To ask a compatible home router to forward the port automatically, enable
   **Request router port mapping (PCP/NAT-PMP)**, save node settings, and
   restart the managed local node. This changes your router's exposure. Leave
   it off if you do not want that.
3. Alternatively, forward the reported TCP P2P listener port on the router to this
   computer's LAN address, and allow the same TCP port through the computer's
   firewall. No mapping setting is required for manual forwarding.
4. From another internet connection, connect a remote Atho node to your public
   IP or DNS name and P2P port. If the router reported a mapped endpoint, use
   its external port, which can differ from the local listener port. A currently
   connected public inbound peer makes the client report **observed from a
   public peer**. A router mapping alone
   is not proof of inbound reachability.

The desktop client may select a local-only ephemeral P2P port if another node
already owns the network's default port. In that case, stop the competing node
and restart the managed node before attempting inbound setup.

## Headless Setup

In `atho.conf`, use `advertisemode=auto` for a public dynamic-IP full node and
`portmapping=1` only when you want Atho to request PCP or
NAT-PMP mapping. The equivalent environment override is
`ATHO_P2P_AUTO_PORT_MAPPING=1`. The default is `0`. The node maps the TCP port
of its actual P2P listener and renews the lease while running. `ATHO_P2P_ADDR`
can override the bind address; on a VPS the normal wildcard bind is already
public, subject to the host firewall and provider firewall.

An automatically discovered or router-reported endpoint remains private until
authenticated peers from independent network ranges agree on the observed IP
and independently connect back to the proposed port. Atho then publishes a
short-lived, Falcon-signed endpoint announcement. For a static manually
forwarded endpoint, set `advertisemode=explicit` and `advertiseaddr=HOST:PORT`.
Keep `advertisemode=off` (the default) on private/client nodes.

## Interpreting Status

### Custom ports and address diversity

The externally reachable forwarded port need not equal the network's default
P2P port. Configure the actual public `HOST:PORT` explicitly; IPv6 endpoints use
`[IPv6]:PORT`. A bare IPv6 literal uses the default port and is not split at its
last numeric address segment. DNS advertisement resolves to IP endpoints while
preserving the configured port. Router discovery does not make an unreachable
CGNAT or firewall path reachable by itself.

IPv4-mapped IPv6 addresses and their ordinary IPv4 spellings share IP, subnet
and address-source accounting. Rotating source ports or address spellings must
not create fresh discovery quotas. These controls, independent peer selection,
anchors and connection backoff reduce Sybil/eclipse opportunities; they do not
prove that separate IP ranges belong to independent operators. Compare chainwork
and tips through independently operated peers, not just multiple connections to
one operator. Port mapping never opens the operator RPC or HTTP listeners.

- **Off**: no automatic router request was made.
- **Requesting mapping**: PCP/NAT-PMP is being tried.
- **Router mapping obtained**: the router reported an external endpoint; the
  internet path is still unverified.
- **No mapping obtained**: the router may not support the protocols, or another
  network layer may block them. Outbound activity continues normally.
- **Observed from a public peer**: a public-address peer completed an inbound
  P2P session. This is stronger evidence than a router response, but not a
  guarantee that every internet path can reach the node.

Headless `athod status` also reports `advertise_mode`, `advertised_endpoint`,
`endpoint_source`, `endpoint_verified`, `endpoint_observers`, and the last
verification/expiration times. In auto mode, treat a candidate as public only
after `endpoint_verified=true`. A changed address receives a newer signed
sequence, replaces the previous identity-bound endpoint, and must pass quorum
and reachability checks again.

Security qualification: `endpoint_verified=true` records the implemented
peer-observation checks, not independently established endpoint ownership.
FABLE-084 remains open. For production preparation use advertisement off or an
explicit endpoint whose ownership and external reachability you verify yourself;
see [Mainnet Readiness](mainnet-readiness.md).

Carrier-grade NAT (CGNAT), double NAT, ISP firewalls, and local firewalls can
prevent inbound access even when the home router reports a mapping. The
mapping worker does not alter consensus or wallet security settings, and never
opens Atho's loopback-only RPC or HTTP API ports.
