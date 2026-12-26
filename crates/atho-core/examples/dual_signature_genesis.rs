// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors
use atho_core::{genesis::regenerate_genesis_profile, network::Network};
fn main() {
    for network in [
        Network::Mainnet,
        Network::Testnet,
        Network::Regnet,
        Network::Prunetest,
    ] {
        let p = regenerate_genesis_profile(network);
        println!(
            "{:?}\naddress={}\nnonce={}\ntxid={}\nhash={}",
            network,
            p.reward_address,
            p.nonce,
            hex::encode(p.coinbase_txid),
            hex::encode(p.block_hash)
        );
    }
}
