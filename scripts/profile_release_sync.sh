#!/usr/bin/env bash
set -euo pipefail

if [[ $# -lt 1 || $# -gt 3 ]]; then
  echo "usage: $0 DATA_DIR [SECONDS=300] [NETWORK=testnet]" >&2
  exit 2
fi

sync_data_dir=$1
profile_seconds=${2:-300}
profile_network=${3:-testnet}
profile_root="sync-profile-$(date -u +%Y%m%dT%H%M%SZ)"
profile_data="${profile_root}.data"
profile_report="${profile_root}.report.txt"

if ! command -v perf >/dev/null 2>&1; then
  echo "perf is required (install the Linux perf package for this kernel)" >&2
  exit 1
fi

cargo build --release -p atho-node --bin athod
target/release/athod --version | tee "$profile_report"
if ! target/release/athod --version | grep -q "release build"; then
  echo "refusing to profile a non-release athod" >&2
  exit 1
fi

echo "profiling ${profile_network} sync for ${profile_seconds}s; data dir is not deleted or reset" | tee -a "$profile_report"
set +e
timeout --signal=INT --kill-after=20s "${profile_seconds}s" \
  perf record --call-graph dwarf --output "$profile_data" -- \
  target/release/athod run --network "$profile_network" --data-dir "$sync_data_dir"
profile_status=$?
set -e

if [[ $profile_status -ne 0 && $profile_status -ne 124 && $profile_status -ne 130 ]]; then
  echo "profiled node exited with status ${profile_status}" >&2
  exit "$profile_status"
fi

perf report --stdio --input "$profile_data" >> "$profile_report"
echo "wrote $profile_data and $profile_report"
