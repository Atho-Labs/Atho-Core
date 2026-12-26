#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT_DIR"

if command -v llvm-profdata >/dev/null 2>&1; then
  LLVM_PROFDATA=${LLVM_PROFDATA:-llvm-profdata}
elif rustup which llvm-profdata >/dev/null 2>&1; then
  LLVM_PROFDATA=${LLVM_PROFDATA:-$(rustup which llvm-profdata)}
else
  printf '%s\n' \
    'llvm-profdata is required for PGO.' \
    'Install it with: rustup component add llvm-tools-preview' >&2
  exit 1
fi

PGO_ROOT=${ATHO_PGO_DIR:-"$ROOT_DIR/target/pgo"}
RAW_PROFILES="$PGO_ROOT/raw"
MERGED_PROFILE="$PGO_ROOT/merged.profdata"
BENCH_DATA="$PGO_ROOT/benchmark-data"
BASE_RUSTFLAGS=${RUSTFLAGS:-}

rm -rf "$RAW_PROFILES" "$BENCH_DATA"
mkdir -p "$RAW_PROFILES" "$BENCH_DATA"

printf '%s\n' 'Building the instrumented Atho benchmark...'
RUSTFLAGS="$BASE_RUSTFLAGS -Cprofile-generate=$RAW_PROFILES" \
  cargo build --release -p atho-node --features devtools --bin atho-benchmark

printf '%s\n' 'Collecting profiles from validation, mempool, RPC, and relay workloads...'
LLVM_PROFILE_FILE="$RAW_PROFILES/atho-%p-%m.profraw" \
  target/release/atho-benchmark \
    --network regnet \
    --tx-count "${ATHO_PGO_TX_COUNT:-256}" \
    --inputs-per-tx "${ATHO_PGO_INPUTS_PER_TX:-2}" \
    --samples "${ATHO_PGO_SAMPLES:-5}" \
    --data-dir "$BENCH_DATA" \
    --wipe-first \
    --output "$PGO_ROOT/workload-report.md"

"$LLVM_PROFDATA" merge -o "$MERGED_PROFILE" "$RAW_PROFILES"/*.profraw

printf '%s\n' 'Building production binaries with the merged profile...'
RUSTFLAGS="$BASE_RUSTFLAGS -Cprofile-use=$MERGED_PROFILE -Cllvm-args=-pgo-warn-missing-function" \
  cargo build --release -p atho-node -p atho-wallet -p atho-qt

printf 'PGO build complete. Profile: %s\n' "$MERGED_PROFILE"
