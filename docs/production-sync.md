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

Block requests use batches of up to eight while memory and commit pressure can
reduce that limit automatically. Historical linear extensions are committed in
contiguous batches; live-tip blocks retain the immediate validation path.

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
