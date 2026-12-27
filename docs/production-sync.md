# Production Sync Operations

Mainnet processes must be compiled with `cargo build --release`. `athod` and
`atho-qt` refuse to start mainnet when Rust debug assertions are enabled. Check
an artifact before deployment with:

```bash
target/release/athod --version
```

The metrics and `getnetworkinfo` outputs expose the build profile, production
build flag, downloaded and connected block rates (thousandths of a block per
second), commit-latency EWMA, and download/validation/header queue depths.
Alert on a growing validation lag, a continuously full queue, or a commit EWMA
that remains above 750 ms.

## Release sync profile

Profile a dedicated syncing node, never a validator or mining node that is
serving production traffic:

```bash
scripts/profile_release_sync.sh /path/to/dedicated/profile-node 900 testnet
```

Use a fresh data directory for a full genesis-to-tip profile. The script does
not erase or reset the directory. Compare the report and the exported metrics
before and after each tuning change; block rate alone is not sufficient if
queue growth or commit latency regresses.

Measure HTTP responsiveness alongside synchronization on an already running
node with a bounded, read-only check:

```bash
python3 scripts/check_node_performance.py --samples 3 --require-synced
```

Use `--url http://127.0.0.1:PORT/api/v1` for another local API port. Each
request defaults to a five-second timeout. The check exits nonzero for API
errors or responses over one second, and `--require-synced` also fails if any
health/status observation reports incomplete synchronization. Omit that flag
while measuring initial catch-up. JSON output preserves individual timings,
height, target, peer count and validation lag; compare measurements taken under
equivalent traffic. A short successful sample is not sustained-load qualification.

Block requests use batches of up to eight while memory and commit pressure can
reduce that limit automatically. Historical linear extensions are committed in
contiguous batches; live-tip blocks retain the immediate validation path.

## Regression test isolation

Run Rust regression suites with both node and wallet roots isolated:

```bash
bash scripts/test_isolated.sh --locked -p atho-node -p atho-storage --lib -- --test-threads=1
```

The runner creates a private temporary directory, sets separate node and wallet
paths plus XDG fallbacks, and retains artifacts for inspection. A custom node
data directory alone does **not** redirect wallet storage. Never point test
roots at a running node or an operator wallet. Node unit tests also initialize
isolated roots internally; this runner provides an outer boundary for other
crate/integration tests. See `1.01 version.md` for the local test-isolation
incident and recovery status.

## Building on constrained hardware

The public launchers detect CPU and available/total memory before invoking
Cargo. Machines with 8 GiB RAM or less build one compilation unit at a time and
disable only the memory-heavy Thin-LTO link phase. They still build the complete
optimized release target set with debug assertions disabled; consensus,
cryptography, and runtime safety checks are unchanged. Larger machines retain
the full Thin-LTO release profile, with Cargo parallelism capped at four to
avoid desktop lockups.

Operators may override detection when necessary:

```bash
ATHO_BUILD_JOBS=1 ATHO_LOW_MEMORY_BUILD=1 python3 run/runtestnet.py
```

Use `ATHO_LOW_MEMORY_BUILD=0` only when the machine has enough free RAM for the
Thin-LTO linker. Closing other memory-heavy applications and keeping swap
enabled is recommended during the first full build. Subsequent builds reuse
Cargo's existing dependency artifacts.
