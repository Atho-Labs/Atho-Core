#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/compare_consensus_versions.sh <reference-ref> [--expect-compatible|--expect-incompatible]

Runs the frozen Launch V1 consensus probe from this checkout against both the
reference Git revision and the current worktree. Compatible releases must emit
the same fingerprint. Use --expect-incompatible only while verifying that an
intentional pre-launch consensus change is detected.
EOF
}

if [[ $# -lt 1 || $# -gt 2 ]]; then
  usage >&2
  exit 2
fi

reference_ref=$1
expectation=${2:---expect-compatible}
case "$expectation" in
  --expect-compatible|--expect-incompatible) ;;
  *)
    usage >&2
    exit 2
    ;;
esac

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
probe_relative=crates/atho-node/tests/consensus_compatibility.rs
probe_source="$root/$probe_relative"
if [[ ! -f "$probe_source" ]]; then
  printf 'missing consensus probe: %s\n' "$probe_source" >&2
  exit 1
fi

temporary_root=$(mktemp -d "${TMPDIR:-/tmp}/atho-consensus-compare.XXXXXX")
reference_tree="$temporary_root/reference"
cleanup() {
  git -C "$root" worktree remove --force "$reference_tree" >/dev/null 2>&1 || true
  rm -rf "$temporary_root"
}
trap cleanup EXIT

reference_commit=$(git -C "$root" rev-parse --verify "${reference_ref}^{commit}")
git -C "$root" worktree add --detach "$reference_tree" "$reference_ref" >/dev/null
mkdir -p "$(dirname "$reference_tree/$probe_relative")"
cp "$probe_source" "$reference_tree/$probe_relative"

run_probe() {
  local checkout=$1
  local label=$2
  local target_dir=$3
  local output
  if ! output=$(
    cd "$checkout"
    ATHO_CONSENSUS_FINGERPRINT_PRINT_ONLY=1 \
      CARGO_TARGET_DIR="$target_dir" \
      cargo test --quiet -p atho-node --test consensus_compatibility \
        consensus_fingerprint_is_stable -- --nocapture 2>&1
  ); then
    printf '%s\n' "$output" >&2
    printf '%s consensus probe failed\n' "$label" >&2
    return 1
  fi

  local fingerprint
  fingerprint=$(printf '%s\n' "$output" \
    | sed -n 's/^ATHO_CONSENSUS_FINGERPRINT_V1=//p' \
    | tail -n 1)
  if [[ ! "$fingerprint" =~ ^[0-9a-f]{96}$ ]]; then
    printf '%s\n' "$output" >&2
    printf '%s consensus probe did not emit a valid SHA3-384 fingerprint\n' "$label" >&2
    return 1
  fi
  printf '%s' "$fingerprint"
}

reference_fingerprint=$(run_probe \
  "$reference_tree" \
  "reference" \
  "$root/target/consensus-compatibility/$reference_commit")
candidate_fingerprint=$(run_probe "$root" "candidate" "$root/target")

printf 'reference %s %s\n' "$reference_ref" "$reference_fingerprint"
printf 'candidate worktree %s\n' "$candidate_fingerprint"

if [[ "$reference_fingerprint" == "$candidate_fingerprint" ]]; then
  if [[ "$expectation" == "--expect-incompatible" ]]; then
    printf 'unexpected compatibility: the fingerprints match\n' >&2
    exit 1
  fi
  printf 'consensus-compatible: fingerprints match\n'
else
  if [[ "$expectation" == "--expect-compatible" ]]; then
    printf 'consensus drift detected: fingerprints differ\n' >&2
    exit 1
  fi
  printf 'expected consensus incompatibility detected\n'
fi
