#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0

set -euo pipefail

repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
reference_commit=745ee05b17167335c346e5e7edcc15b4a367d112
expected="$repo_root/tests/vectors/atho_falcon_reference_v1.tsv"
mode=${1:-verify}
if [[ "$mode" != verify && "$mode" != --update ]]; then
    echo "usage: scripts/verify_falcon_c_reference.sh [verify|--update]" >&2
    exit 2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

git -C "$work" init --quiet c-fn-dsa
git -C "$work/c-fn-dsa" remote add origin https://github.com/pornin/c-fn-dsa.git
git -C "$work/c-fn-dsa" fetch --quiet --depth 1 origin "$reference_commit"
git -C "$work/c-fn-dsa" checkout --quiet --detach FETCH_HEAD
actual_commit=$(git -C "$work/c-fn-dsa" rev-parse HEAD)
if [[ "$actual_commit" != "$reference_commit" ]]; then
    echo "unexpected c-fn-dsa commit: $actual_commit" >&2
    exit 1
fi

cargo run --quiet --release -p atho-crypto --example falcon_reference_vectors -- emit \
    > "$work/reference-input.tsv"

cc -std=c11 -O2 -Wall -Wextra -Werror -Wno-unused-function \
    -D_GNU_SOURCE -DFNDSA_AVX2=0 \
    -I "$work/c-fn-dsa" \
    "$repo_root/tests/reference/falcon_c_oracle.c" \
    "$work/c-fn-dsa/codec.c" \
    "$work/c-fn-dsa/mq.c" \
    "$work/c-fn-dsa/sha3.c" \
    "$work/c-fn-dsa/sysrng.c" \
    "$work/c-fn-dsa/util.c" \
    "$work/c-fn-dsa/kgen.c" \
    "$work/c-fn-dsa/kgen_fxp.c" \
    "$work/c-fn-dsa/kgen_gauss.c" \
    "$work/c-fn-dsa/kgen_mp31.c" \
    "$work/c-fn-dsa/kgen_ntru.c" \
    "$work/c-fn-dsa/kgen_poly.c" \
    "$work/c-fn-dsa/kgen_zint31.c" \
    "$work/c-fn-dsa/sign.c" \
    "$work/c-fn-dsa/sign_core.c" \
    "$work/c-fn-dsa/sign_fpoly.c" \
    "$work/c-fn-dsa/sign_fpr.c" \
    "$work/c-fn-dsa/sign_sampler.c" \
    "$work/c-fn-dsa/vrfy.c" \
    -lm -o "$work/falcon-c-oracle"

"$work/falcon-c-oracle" "$work/reference-input.tsv" > "$work/actual.tsv"
cargo run --quiet --release -p atho-crypto --example falcon_reference_vectors -- \
    verify "$work/actual.tsv"

if [[ "$mode" == --update ]]; then
    mkdir -p "$(dirname "$expected")"
    cp "$work/actual.tsv" "$expected"
    echo "updated $expected"
else
    awk -F '\t' '$1 ~ /^#/ || ($1 == "falcon512" && $3 != "ATHO_TX_SIGN_VAULT_FALCON1024_V1")' "$expected" > "$work/retained.tsv"
    cmp --silent "$work/retained.tsv" "$work/actual.tsv" || {
        awk -F '\t' 'NR == FNR { expected[$1 FS $2 FS $3]=$0; next }
            { key=$1 FS $2 FS $3; split(expected[key], fields, FS);
              for (i=1; i<=NF; i++) if ($i != fields[i])
                  print key " field " i " differs" }' "$work/retained.tsv" "$work/actual.tsv" >&2
        echo "frozen Falcon C-reference corpus drifted; inspect with:" >&2
        echo "  diff -u '$expected' '$work/actual.tsv'" >&2
        exit 1
    }
    echo "Falcon C-reference corpus matches $reference_commit"
fi
