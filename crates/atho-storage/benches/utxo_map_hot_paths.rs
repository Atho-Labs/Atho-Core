// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use atho_storage::utxo::UtxoKey;
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion};
use std::collections::{BTreeMap, HashMap};

fn keys(count: usize) -> Vec<UtxoKey> {
    (0..count)
        .map(|index| {
            let mut txid = [0u8; 48];
            txid[..8].copy_from_slice(&(index as u64).to_be_bytes());
            txid[8..16].copy_from_slice(&(index as u64).rotate_left(17).to_le_bytes());
            UtxoKey {
                txid,
                output_index: (index % 8) as u32,
            }
        })
        .collect()
}

fn utxo_map_hot_paths(c: &mut Criterion) {
    let mut group = c.benchmark_group("utxo_map");
    for count in [10_000usize, 100_000] {
        let keys = keys(count);
        let ordered = keys
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, key)| (key, index as u64))
            .collect::<BTreeMap<_, _>>();
        let hashed = keys
            .iter()
            .cloned()
            .enumerate()
            .map(|(index, key)| (key, index as u64))
            .collect::<HashMap<_, _>>();
        let probes = keys
            .iter()
            .step_by((count / 1_000).max(1))
            .collect::<Vec<_>>();

        group.bench_with_input(BenchmarkId::new("btree_lookup", count), &count, |b, _| {
            b.iter(|| {
                for key in &probes {
                    black_box(ordered.get(*key));
                }
            });
        });
        group.bench_with_input(BenchmarkId::new("hash_lookup", count), &count, |b, _| {
            b.iter(|| {
                for key in &probes {
                    black_box(hashed.get(*key));
                }
            });
        });
        group.bench_with_input(BenchmarkId::new("btree_iter", count), &count, |b, _| {
            b.iter(|| black_box(ordered.values().copied().sum::<u64>()));
        });
        group.bench_with_input(BenchmarkId::new("hash_iter", count), &count, |b, _| {
            b.iter(|| black_box(hashed.values().copied().sum::<u64>()));
        });
    }
    group.finish();
}

criterion_group!(benches, utxo_map_hot_paths);
criterion_main!(benches);
