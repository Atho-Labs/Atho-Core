#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) Atho contributors

set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

run_filtered_test() {
  local package="$1"
  local filter="$2"
  local listed

  listed="$(cargo test -p "$package" --lib -- --list)"
  if ! grep -Fq -- "$filter" <<<"$listed"; then
    printf 'error: no %s library test matches %q\n' "$package" "$filter" >&2
    return 1
  fi

  cargo test -p "$package" --lib "$filter" -- --nocapture
}

commands=(
  "cargo fmt --all --check"
  "run_filtered_test atho-node headers_from_one_peer_keep_other_ready_peer_pipeline_full"
  "run_filtered_test atho-node headers_stage_only_near_tip_blocks_in_small_batches"
  "run_filtered_test atho-node low_peer_stale_block_request_retries_without_disconnect"
  "run_filtered_test atho-node block_refill_stays_on_current_peer_socket"
  "run_filtered_test atho-node buffered_out_of_order_block_frees_download_slot"
  "run_filtered_test atho-node stalled_headers_request_retries_without_disconnect"
  "run_filtered_test atho-node far_ahead"
  "run_filtered_test atho-node compact_future_header_advances_sync_target_before_body_reconstruction"
  "run_filtered_test atho-p2p sync::tests"
  "run_filtered_test atho-p2p downloader::tests"
  "cargo check -p atho-p2p -p atho-node"
)

printf '\n== %s ==\n' "$root"
for command in "${commands[@]}"; do
  printf '+ %s\n' "$command"
  (cd "$root" && eval "$command")
done
