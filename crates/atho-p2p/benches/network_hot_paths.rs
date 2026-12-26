// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

use atho_core::block::{merkle_root, witness_root};
use atho_core::consensus::rules;
use atho_core::genesis;
use atho_core::network::Network;
use atho_p2p::codec::WireCodec;
use atho_p2p::config::MIN_SUPPORTED_PROTOCOL_VERSION;
use atho_p2p::downloader::BlockDownloadScheduler;
use atho_p2p::protocol::{
    compact_block_from_block, compact_short_id, reconstruct_compact_block,
    CompactTransactionLookup, Hash48, MessagePayload, NetworkMessage, VersionMessage,
    LOCAL_NODE_SERVICES,
};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

fn version_message() -> NetworkMessage {
    NetworkMessage::new(
        Network::Regnet,
        MessagePayload::Version(VersionMessage {
            protocol_version: rules::PROTOCOL_VERSION,
            min_protocol_version: MIN_SUPPORTED_PROTOCOL_VERSION,
            services: LOCAL_NODE_SERVICES,
            timestamp_unix: 1_700_000_000,
            network: Network::Regnet,
            user_agent: atho_core::version::user_agent("Atho"),
            best_height: 512,
            ruleset_version: rules::RULESET_VERSION_V1,
            relay: true,
            genesis_hash: Hash48::from(genesis::genesis_hash(Network::Regnet)),
            tip_hash: Hash48::from([9; 48]),
            chainwork: Hash48::from([7; 48]),
        }),
    )
}

fn bench_p2p_hot_paths(c: &mut Criterion) {
    let message = version_message();
    let encoded = WireCodec::encode(&message).expect("encode version");

    c.bench_function("p2p_wire_encode_version", |b| {
        b.iter(|| black_box(WireCodec::encode(black_box(&message)).expect("encode version")))
    });

    c.bench_function("p2p_wire_decode_version", |b| {
        b.iter(|| black_box(WireCodec::decode(black_box(&encoded)).expect("decode version")))
    });

    let mut scheduler = BlockDownloadScheduler::default();
    scheduler.note_peer_ready("left");
    scheduler.note_peer_ready("right");
    scheduler.note_headers("left", (0..128).map(|value| [value as u8; 48]));
    scheduler.note_headers("right", (0..128).map(|value| [value as u8; 48]));

    c.bench_function("p2p_downloader_assignments_128", |b| {
        b.iter(|| {
            let mut local = scheduler.clone();
            black_box(local.assignments(black_box(64), black_box(16)))
        })
    });

    let mut compact_fixture = genesis::genesis_state(Network::Regnet).block;
    let base = compact_fixture.transactions[0].clone();
    compact_fixture.transactions = (0..512)
        .map(|index| {
            let mut transaction = base.clone();
            transaction.lock_time = index;
            transaction
        })
        .collect();
    compact_fixture.header.merkle_root = merkle_root(&compact_fixture.transactions);
    compact_fixture.header.witness_root = witness_root(&compact_fixture.transactions);
    let compact = compact_block_from_block(&compact_fixture);
    let compact_frame = WireCodec::encode(&NetworkMessage::new(
        Network::Regnet,
        MessagePayload::CompactBlock(compact.clone()),
    ))
    .expect("encode compact block");
    let identities = compact_fixture
        .transactions
        .iter()
        .skip(1)
        .map(|transaction| transaction.witness_commitment_hash())
        .collect::<Vec<_>>();
    let lookup = compact_fixture
        .transactions
        .iter()
        .skip(1)
        .map(|transaction| {
            (
                compact_short_id(&compact.header, transaction.witness_commitment_hash()),
                Arc::new(transaction.clone()),
            )
        })
        .collect::<HashMap<_, _>>();

    c.bench_function("compact_wire_decode_512", |b| {
        b.iter(|| black_box(WireCodec::decode(black_box(&compact_frame)).expect("decode compact")))
    });
    c.bench_function("compact_short_ids_511", |b| {
        b.iter(|| {
            black_box(
                identities
                    .iter()
                    .map(|identity| compact_short_id(black_box(&compact.header), *identity))
                    .collect::<Vec<_>>(),
            )
        })
    });
    c.bench_function("compact_lookup_build_511", |b| {
        b.iter(|| {
            black_box(
                compact_fixture
                    .transactions
                    .iter()
                    .skip(1)
                    .map(|transaction| {
                        (
                            compact_short_id(
                                black_box(&compact.header),
                                transaction.witness_commitment_hash(),
                            ),
                            Arc::new(transaction.clone()),
                        )
                    })
                    .collect::<HashMap<_, _>>(),
            )
        })
    });
    c.bench_function("compact_reconstruct_512", |b| {
        b.iter(|| {
            black_box(
                reconstruct_compact_block(
                    black_box(&compact),
                    |short_id| {
                        lookup
                            .get(&short_id)
                            .cloned()
                            .map(CompactTransactionLookup::Unique)
                            .unwrap_or(CompactTransactionLookup::Missing)
                    },
                    &BTreeMap::new(),
                )
                .expect("reconstruct compact"),
            )
        })
    });
}

criterion_group!(benches, bench_p2p_hot_paths);
criterion_main!(benches);
