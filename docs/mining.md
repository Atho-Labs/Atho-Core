# Mining

Atho includes a standalone miner binary named `atho-mine`.

For the simplest path, start the desktop client with `python3 run/runmainnet.py`, `python3 run/runtestnet.py`, or `python3 run/runregnet.py` and mine from the client after the managed local node finishes syncing. This page covers the standalone miner and GPU-related operator flow.

The miner connects to a running `athod` node over local RPC, requests a block template, solves Proof-of-Work, and submits the solved block back to the node.

If you are integrating pool-side software, monitoring, or external operator
tooling instead of the bundled miner, also see
[Mining RPC And Operator Endpoints](mining-rpc.md).
For encrypted pool jobs, worker authentication, share accounting, and miner
failover, see [Mining Pool Gateway](mining-pools.md).

## Desktop payout and rotation controls

Settings → Mining groups payout controls with backend selection. Select a
prepared receive address by profile/index, or enter a same-network address.
Owned-wallet payouts are the default. The explicit advanced external-payout
override permits a fixed external address; such rewards are not recoverable
with this wallet's phrase. External payouts cannot use wallet rotation.

Optional rotation runs after each **accepted local block**, not after stale or
rejected work. Choose current payout profile, Lattice only, Hash only, or both
profiles alternating fresh rewards. The first reward uses the configured
address; the policy governs subsequent rewards without changing the wallet's
spending profile. Only profiles enabled in the wallet may be generated.
Fresh rotation derives one address and saves its reservation in a background
worker before the next template is requested. Save failures stop mining.
During that exclusive save, Overview and transaction history remain viewable;
wallet mutations stay disabled. Rotation preserves the public wallet snapshot
and discovery window rather than reopening the wallet after every block.
The next template is requested only after runtime payout acknowledgement, on
the mining worker rather than the UI thread.

Locked/background mining cannot derive secret keys. It cycles a bounded cached
receive-address pool filtered by the requested profile and may reuse addresses;
mixed mode there includes both prepared profiles, rather than guaranteeing
fresh alternation. An empty matching pool is an error, not permission to pay
an unrelated profile. Unlock to prepare additional addresses. This avoids
unbounded Hash address generation. Rotation is address hygiene, not transaction
unlinkability: distinct reward owners also require more signing groups when
consolidated, especially significant for Hash transaction size and fees.

## Build A GPU-Enabled Miner

On Debian or Ubuntu, install the OpenCL build headers and loader first. The GPU
vendor's OpenCL runtime/ICD must also be installed for actual mining:

```bash
sudo apt-get update
sudo apt-get install -y build-essential opencl-headers ocl-icd-opencl-dev clinfo
clinfo
```

On macOS, install the command-line toolchain; Atho links the system OpenCL
framework:

```bash
xcode-select --install
```

Build the standalone node and miner with OpenCL-backed GPU support:

```bash
cargo build --release -p atho-node -p atho-wallet --features gpu-native
```

If you also want the desktop client in the same build pass:

```bash
cargo build --release -p atho-node -p atho-wallet -p atho-qt --features gpu-native
```

### Windows OpenCL build prerequisites

Use the Visual Studio x64 C++ build tools and a vendor OpenCL runtime/driver.
An SDK supplies build headers/import libraries; it does not install a working
GPU driver. Point to an already installed SDK in PowerShell, for example:

```powershell
$env:ATHO_OPENCL_SDK = 'C:\OpenCL-SDK\your-sdk'
# If the SDK uses different directories, set these explicitly:
$env:OPENCL_INCLUDE_DIR = "$env:ATHO_OPENCL_SDK\include"
$env:OPENCL_LIB_DIR = "$env:ATHO_OPENCL_SDK\lib"
python run\runtestnet.py --rebuild
```

The include directory must contain `CL/cl.h`; the library directory must
contain the matching x64 `OpenCL.lib`. These variables also work with direct
Cargo builds. No SDK is downloaded automatically. On Windows, the launcher
defaults to a per-checkout build directory under `%LOCALAPPDATA%\Atho\build`,
outside OneDrive. `CARGO_TARGET_DIR` overrides this default; wallet and chain
directories are unchanged. Close the running client before rebuilding: Windows
can still lock an executing binary outside OneDrive. A direct Cargo build still uses Cargo's own target
directory unless explicitly configured. GPU build failures visibly fall back
to a CPU-only launcher build, not a pretend GPU backend.

### Kernel correctness and hardware qualification

The fixed kernel writes its nonce at the compiled canonical header offset,
with explicit little-endian bytes. The ABI offset must match that layout.
Winner election is atomic. Workgroup selection respects device and kernel
limits; failed kernel events invalidate the fixed session. Rust independently
checks each returned winner's nonce range, CPU SHA3-384 hash and inclusive
target before accepting the native result. Consensus validation is unchanged.

Run the independent reference harness without a GPU:

```bash
python3 -m unittest discover -s tests -p 'test_gpu_kernel_vectors.py' -v
cargo test -p atho-gpu-native
cargo test -p atho-node mining_backend --lib
```

The harness executes the actual OpenCL kernel source through a test-only C++
shim at two optimization levels, comparing with Python `hashlib.sha3_384`.
It covers fixed/template input, nonce/decimal boundaries, target equality and
rejection, SHA3 rate/padding boundaries and padded work items, plus bounded
host-thread winner contention. This is **not**
AMD/NVIDIA/Intel emulation: host scheduling does not qualify a
vendor compiler, concurrent scheduling, driver recovery or Windows stability.
Clang OpenCL syntax is checked separately when available.

Real-device qualification is still required on each supported Windows vendor
driver: run native tests with `--features gpu-native`, confirm no skipped
device paths, verify a CPU-matching nonce greater than zero, exercise stop and
stale-template handling, and submit a block accepted by a test node. Record
device/driver versions. A driver hang cannot safely be killed as a Rust thread;
adaptive bounded batches improve responsiveness but cannot guarantee recovery
from a vendor-driver hang. A startup probe reports detection, not completed
hardware qualification. The reported Windows GUI access violation remains
unconfirmed without a crash dump and reproduction on that machine.

Set `ATHO_REQUIRE_GPU_TESTS=1` when running the native/kernel smoke tests for
hardware qualification: missing GPUs then fail instead of returning early.
Use `-- --nocapture` to expose explicit skip messages in ordinary CPU-only CI.

## Configure A Reward Address Without The GUI

Generate or restore a headless wallet datafile and issue a receive address with
the examples in [Commands](commands.md).

Use the printed `issued_primary_address` value in either of these flows:

- set `ATHO_MINING_REWARD_ADDRESS` before starting `athod`,
- or pass `--reward-address "$REWARD_ADDRESS"` to `atho-mine`,
- or pass `--reward-addresses "$REWARD_ADDRESSES"` to rotate a list,
- or run `atho-cli setminingrewardaddress "$REWARD_ADDRESS"` against an already running node.

Set the value once in each terminal that needs it:

```bash
export REWARD_ADDRESS='paste-the-issued-testnet-address-here'
```

For a headless round-robin payout list, use same-network addresses separated by
commas. Blank, duplicate, malformed, and wrong-network entries are rejected
before mining starts.

```bash
export REWARD_ADDRESSES='first-testnet-address,second-testnet-address,third-testnet-address'
cargo run -p atho-node --bin atho-mine -- \
  --network testnet --reward-addresses "$REWARD_ADDRESSES" --backend cpu --loop
```

The current address advances only after the node accepts a mined block. A stale
template, rejected submission, retry, or RPC interruption keeps the same
address, so every address receives one accepted coinbase before the list wraps.

## Start A Node

```bash
cargo run -p atho-node --bin athod -- --network testnet
```

Wait until the node reports that it is safe to mine.

```bash
cargo run -p atho-node --bin athod -- status --network testnet
```

## CPU Mining

```bash
cargo run -p atho-node --bin atho-mine -- \
  --network testnet --reward-address "$REWARD_ADDRESS" --backend cpu --loop
```

## Auto Backend

```bash
cargo run -p atho-node --bin atho-mine -- \
  --network testnet --reward-address "$REWARD_ADDRESS" --backend auto --loop
```

`auto` is the default backend. It can use GPU support when the binary was built with `gpu-native` and the host supports it.

## GPU Probe

```bash
cargo run -p atho-node --features gpu-native --bin atho-mine -- --network testnet --probe-gpu
```

Expected result: the miner prints whether a GPU backend is usable and why if it is not.

The canonical mining header prefix is 323 bytes and the full header with nonce
is 331 bytes. GPU builds receive that size from the core consensus constant,
and every nonce returned by a GPU is verified again by the CPU before the block
can be submitted.

## Useful Options

- `--cores N`: number of CPU worker cores
- `--rpc-addr HOST:PORT`: connect to a non-default node RPC address
- `--reward-address BASE56`: update the node runtime reward address before mining
- `--reward-addresses BASE56,BASE56,...`: rotate validated addresses after accepted blocks
- `--loop`: keep mining continuously
- `--retry-delay SECS`: wait before retrying failed continuous rounds

If you mine from the desktop client, open **Options** first and set a same-network miner address. When the node returns `ATHO-MINE-003`, it is telling you that a valid payout address is required before the miner can build a production template. The standalone CLI path can satisfy that requirement without the GUI through `--reward-address`, `ATHO_MINING_REWARD_ADDRESS`, or `setminingrewardaddress`.

Locking an active desktop wallet erases its decrypted private state but does not
stop the node or an active miner. The client continues scanning cached public
addresses and displays balances, incoming payments, and transaction history.
Sending, signing, recovery export, and other private operations remain blocked
until unlock. While locked, mining can pay only a cached address owned by that
wallet; the manual reward-address field cannot select an external address. If
coinbase rotation is enabled, accepted blocks rotate through the wallet's
cached receive addresses without deriving or retaining private keys.

## Rewards

Mined blocks include a coinbase reward plus any optional miner tips actually paid by included transactions. Coinbase outputs mature after 200 inclusive confirmations.

Atho uses seven finite halving eras followed by a permanent 0.0625-ATHO tail reward.
The finite eras establish the 15.875 million ATHO soft cap: exactly
15,875,000 ATHO through height 7,000,000.
Genesis is a zero-emission anchor and spendable subsidy starts at height `1`.
The live schedule is:

- heights `1 ..= 1,000,000`: `8 ATHO`
- heights `1,000,001 ..= 2,000,000`: `4 ATHO`
- heights `2,000,001 ..= 3,000,000`: `2 ATHO`
- heights `3,000,001 ..= 4,000,000`: `1 ATHO`
- heights `4,000,001 ..= 5,000,000`: `0.5 ATHO`
- heights `5,000,001 ..= 6,000,000`: `0.25 ATHO`
- heights `6,000,001 ..= 7,000,000`: `0.125 ATHO`
- heights `>= 7,000,001`: `0.0625 ATHO` permanent tail

Coinbase validation allows only the scheduled subsidy plus optional miner tips
actually paid by included transactions, rejects over-minting by 1 atom, and
keeps all reward math in integer atoms. The canonical coinbase `lock_time` must
equal the exact block height; template builders fail closed when the height no
longer fits that frozen `u32` field.

At the 35-second target cadence, Atho theoretically averages about 2,468.57
blocks per wall-clock day; protocol annualization uses 2,468 whole blocks per
day and 900,820 blocks per 365-day year. The soft-cap issuance through
height `7,000,000` totals exactly `15,875,000 ATHO`. First-era annualized
issuance is `7,206,560 ATHO` before optional miner tips, and the
permanent tail annualizes to `56,301.25 ATHO`.
There is no hard maximum supply.
The soft cap is not a hard ceiling: the fixed tail adds 56,301.25 ATHO per
protocol year, so absolute tail issuance stays constant while its annual
percentage of existing supply declines forever.

Block templates preserve the consensus founder-hash header metadata across all four network anchors: mainnet, testnet, regnet, and prunetest.

Block templates read the mempool in effective tip-rate order and respect the
current adaptive vbyte limit for the next block. The active limit launches at
1,000,000 vbytes, can expand toward 3,000,000 vbytes across 4,171 completed
864-block epochs when usage stays high, can shrink back toward 1,000,000 vbytes
across 1,043 low-usage epochs, and remains subject to explicit 12,000,000-raw-byte,
12,000,000-weight, and 93,000-signature-work-unit hard ceilings (Lattice 1,
Hash 64 per group). Weight and the hard
3,000,000-vbyte check have the same integer boundary. Because every block has
base bytes and `weight = raw + 3 * base`, raw bytes cannot become the first
packing limit under the current equal raw/weight constants.
Consensus requires every non-coinbase
transaction to pay at least `max(600 atoms, 1 atom per raw Lattice byte or virtual Hash byte)`. The
miner reads the mempool in effective fee-rate order, so transactions paying
higher total fees and tips are selected ahead of floor-only transactions when
space is tight. Wallet tip-rate controls and estimator field names still use
atoms/vbyte compatibility labels for priority guidance. Dust, transaction-size,
output-count and bounded mempool rules complement the serialized-byte fee floor.

The miner always builds on the node's current canonical tip and its current
active adaptive limit. Competing branches are a sync and chainstate concern:
they may be buffered and compared later, but block template assembly itself
does not invent a separate branch-local size rule.

Template assembly performs incremental raw-size, vsize, weight, and signature-work
budgeting while scanning candidate transactions. It includes the header,
transaction count, coinbase, and every four-byte transaction wrapper, sums base
and raw bytes across the complete candidate, and rounds aggregate weight to
vbytes once. An oversized candidate is skipped in place instead of forcing the
miner path to rebuild the whole block candidate from scratch, so a smaller later
transaction can still consume the remainder.

Current typed-serialization vectors fit 1,805 one-input/one-output Lattice
payments into 999,919 vbytes; the next reaches 1,000,472 vbytes and fails the
launch budget. Hash uses a different size and work charge: 458 / 1,375
one-input/two-output Hash payments fit at 1M / 3M active vbytes under ASWB.
See [Benchmarking](benchmarking.md) for current
exact vectors and short measurements; full-block production measurements must
be rerun on this dual-profile identity before release sign-off.

When `--cores` is omitted, CPU mining reserves one logical CPU for node, sync,
wallet, and operating-system work. An explicit `--cores N` remains authoritative,
including selecting every visible logical CPU. The hash loop yields periodically
so RPC and sync remain responsive under saturation. The desktop warns when all
logical CPUs are selected but does not prohibit that choice.

Loop mining is persistent user intent. A stale template, temporary peer loss,
RPC startup delay, or sync transition pauses work and requests a fresh template
after the node returns to a safe synced tip. The GUI does not clear the loop
toggle, and its detached background miner retries until the user stop file is
set. One-shot mining still returns an error instead of becoming a hidden loop.

## Stop Mining

### Desktop payout changes

Stop mining, unlock an encrypted wallet, then use Settings → Mining to choose
the payout address and rotation policy. Edits remain drafts until the exact
settings are reviewed and authorized with a fresh wallet encryption password.
This includes the external-payout override and rotation profile. The Node
Settings summary links to the same protected control; saving unrelated node
settings cannot bypass payout authorization. Normal rotation within the
previously authorized policy does not prompt for every block.

This protects against someone casually changing payouts in an unlocked client,
not an attacker controlling the OS account, RPC cookie, or configuration files.
Keep those protected. A save failure is reported and mining remains stopped;
review the saved settings before restarting after an error.

Press `Ctrl-C` in the miner terminal.

## Common Errors

- RPC connection refused: start `athod` first or pass `--rpc-addr`.
- Node not synced: wait for sync to finish before mining.
- GPU unavailable: run `--probe-gpu`, install OpenCL prerequisites, or use `--backend cpu`.
- Block rejected: check node sync state and peer health with `athod status`.
