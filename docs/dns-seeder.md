# DNS Seeder Crawler

`atho-seeder` is an independent endpoint-discovery service. Its scope is
deliberately narrow: find Atho nodes that accept inbound P2P connections,
verify them with the real Atho protocol, and return their IP addresses to new
nodes through DNS.

It is not a consensus service, trusted node list, proxy, NAT traversal system,
block indexer, or replacement for local validation. A node treats every DNS
answer as an untrusted bootstrap hint and performs the normal encrypted P2P
handshake itself.

## Discovery Flow

```text
configured bootstrap endpoints + previous crawler database
                         |
                         v
                  TCP endpoint probe
                         |
                         v
 X25519 + ML-KEM-768 -> encrypted Falcon peerauth -> version/verack
                         |
                         v
                  getaddr -> addr
                         |
                         v
        newly learned IP endpoints enter the bounded probe queue
                         |
                         v
 repeated successful probes -> diverse DNS A/AAAA bootstrap answers
```

Only a successful outbound connection from the crawler proves that an endpoint
is reachable. An address appearing in `addr`, a DNS record, or a configuration
file is only a candidate until it passes the probe.

Outbound-only home nodes are not published because a new node cannot connect
to them. They still validate and relay normally, and they contribute indirectly
when addresses they learned reach an inbound-capable peer. The crawler later
retrieves those addresses from that reachable peer with `getaddr`.

## Publication Rules

By default an endpoint must:

- use the selected network's fixed P2P port;
- have a publicly routable IPv4 or IPv6 address on a public network;
- complete the encrypted transport and Falcon node-identity exchange;
- return a compatible `version` for the selected network and genesis;
- advertise witness, PQC transport, and block-serving capability;
- pass two consecutive probes and retain at least a 50 percent success ratio;
- have succeeded within the last 30 minutes.

The database retains the last 32 observations per endpoint. DNS selection
prefers reliable, low-latency endpoints and takes one endpoint from each IPv4
`/16` or IPv6 `/32` group before returning another address from the same group.
This reduces, but cannot eliminate, Sybil and hosting-provider concentration.
Independent operators and independently controlled seed domains remain
necessary.

The UDP DNS listener answers only one configured name, only A and AAAA data,
returns at most 16 records, limits each source IP to 120 queries per minute,
and never exposes crawler health records through DNS. Operators should still
place the service behind normal authoritative-DNS and network-level DDoS
controls. DNSSEC is deployed by the domain operator, outside this binary.

## Build and Run

Build only the standalone service:

```bash
cargo build --release -p atho-seeder
```

Perform one testnet crawl and update the persistent database:

```bash
target/release/atho-seeder crawl \
  --network testnet \
  --database /var/lib/atho-seeder/testnet.json \
  --seed testnet-node1.atho.io:9100 \
  --seed testnet-node2.atho.io:9100
```

Continuously crawl and serve an exact DNS seed name on a non-privileged local
port:

```bash
target/release/atho-seeder run \
  --network testnet \
  --database /var/lib/atho-seeder/testnet.json \
  --zone seed-testnet.example.org \
  --bind 127.0.0.1:5353 \
  --seed testnet-node1.atho.io:9100 \
  --seed testnet-node2.atho.io:9100
```

Use a production DNS frontend or an explicit privileged-service configuration
to expose UDP port 53. Do not run the crawler as root merely to bind that port.

`serve` answers from an existing database without crawling. It reloads the
database periodically, which permits separate crawler and DNS-service
processes:

```bash
target/release/atho-seeder serve \
  --network testnet \
  --database /var/lib/atho-seeder/testnet.json \
  --zone seed-testnet.example.org \
  --bind 127.0.0.1:5353
```

Run `atho-seeder --help` for the complete option list.

## Node Consumption

Normal Atho nodes already resolve network DNS seeds and connect to the returned
IPs on the network's fixed P2P port. Operators can add independent seed names:

```bash
export ATHO_P2P_DNS_SEEDS="seed-a.example.org,seed-b.example.net"
```

Multiple seeders should start from multiple independent endpoints. They should
not exchange private scores or create a shared allowlist. Agreement comes from
each crawler independently proving endpoint reachability with the public Atho
protocol.

## Operational Boundaries

- The crawler never publishes DNS names learned through peer gossip; it
  publishes verified IP addresses only.
- Mainnet and testnet databases must never be reused across networks.
- A changed Falcon endpoint identity is recorded by the latest successful
  probe, but identity is not an authorization mechanism or proof of honesty.
- Passing a seeder probe proves protocol compatibility and current inbound
  reachability, not valid future behavior.
- Nodes must retain static/manual bootstrap fallbacks because every DNS source
  can fail or be censored.
