#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Run Rust regressions without exposing an operator's chain or wallet roots.
set -euo pipefail

task_root=$(mktemp -d "${TMPDIR:-/tmp}/atho-tests.XXXXXX")
export ATHO_DATA_DIR="$task_root/node"
export ATHO_WALLET_DIR="$task_root/wallet"
export XDG_DATA_HOME="$task_root/data"
export XDG_CONFIG_HOME="$task_root/config"
printf 'Isolated test artifacts (retained): %s\n' "$task_root"
exec cargo test "$@"
