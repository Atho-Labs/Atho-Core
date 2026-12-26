// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Disposable, disk-backed UTXO state for independent archival replay.
//!
//! This store is never used as canonical chainstate. Each block is validated
//! against an in-memory view containing only its referenced old outputs, then
//! applied in one LMDB transaction. Memory therefore scales with a block, not
//! with the total number of unspent outputs in the chain.

use crate::error::StorageError;
use crate::utxo::{UtxoEntry, UtxoSet};
use atho_core::block::Block;
use atho_core::network::Network;
use lmdb::{
    Cursor, Database, DatabaseFlags, Environment, Error as LmdbError, Transaction, WriteFlags,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

const INITIAL_MAP_SIZE: usize = 64 * 1024 * 1024;
const MAX_MAP_SIZE: usize = 1 << 40;

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn create(parent: &Path) -> Result<Self, StorageError> {
        for _ in 0..16 {
            let mut nonce = [0u8; 16];
            getrandom::getrandom(&mut nonce).map_err(|_| StorageError::PathUnavailable)?;
            let path = parent.join(format!("atho-verifychain-{}", hex::encode(nonce)));
            #[cfg(unix)]
            let result = {
                use std::os::unix::fs::DirBuilderExt;
                let mut builder = fs::DirBuilder::new();
                builder.mode(0o700);
                builder.create(&path)
            };
            #[cfg(not(unix))]
            let result = fs::create_dir(&path);
            match result {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(StorageError::PathUnavailable)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A temporary UTXO index for `verifychain 3 0`.
pub struct ReplayUtxoStore {
    // Drop the environment before the directory, including on Windows.
    env: Option<Environment>,
    db: Database,
    map_size: usize,
    network: Network,
    directory: ScratchDir,
}

impl ReplayUtxoStore {
    pub fn new_in(network: Network, parent: &Path) -> Result<Self, StorageError> {
        let directory = ScratchDir::create(parent)?;
        let (env, db) = Self::open(directory.path(), INITIAL_MAP_SIZE)?;
        Ok(Self {
            env: Some(env),
            db,
            map_size: INITIAL_MAP_SIZE,
            network,
            directory,
        })
    }

    fn open(path: &Path, map_size: usize) -> Result<(Environment, Database), StorageError> {
        let mut builder = Environment::new();
        builder
            .set_max_dbs(1)
            .set_max_readers(4)
            .set_map_size(map_size);
        let env = builder.open(path)?;
        let db = env.create_db(Some("replay_utxos"), DatabaseFlags::empty())?;
        Ok((env, db))
    }

    fn env(&self) -> &Environment {
        self.env.as_ref().expect("replay environment is open")
    }

    /// Load only persisted inputs needed by this block. Outputs made earlier
    /// in the same block are supplied by the consensus validator's overlay.
    pub fn input_view(&self, block: &Block) -> Result<UtxoSet, StorageError> {
        let txn = self.env().begin_ro_txn()?;
        let mut view = UtxoSet::new(self.network);
        let mut seen = BTreeSet::new();
        for input in block.transactions.iter().flat_map(|tx| &tx.inputs) {
            let key = key(input.previous_txid, input.output_index);
            if !seen.insert(key) {
                continue;
            }
            match txn.get(self.db, &key) {
                Ok(bytes) => {
                    let entry: UtxoEntry =
                        bincode::deserialize(bytes).map_err(|_| StorageError::CorruptData)?;
                    if entry.network != self.network
                        || entry.txid != input.previous_txid
                        || entry.output_index != input.output_index
                    {
                        return Err(StorageError::CorruptData);
                    }
                    view.insert(entry)?;
                }
                Err(LmdbError::NotFound) => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(view)
    }

    /// Compare the replay result to the node's live UTXOs without collecting
    /// either complete set. Both iterators use the same outpoint ordering.
    pub fn matches_entries<'a>(
        &self,
        entries: impl IntoIterator<Item = &'a UtxoEntry>,
    ) -> Result<bool, StorageError> {
        let txn = self.env().begin_ro_txn()?;
        let mut cursor = txn.open_ro_cursor(self.db)?;
        let mut live = entries.into_iter();
        for (stored_key, value) in cursor.iter() {
            let Some(expected) = live.next() else {
                return Ok(false);
            };
            if stored_key != key(expected.txid, expected.output_index)
                || expected.network != self.network
            {
                return Ok(false);
            }
            let replayed: UtxoEntry =
                bincode::deserialize(value).map_err(|_| StorageError::CorruptData)?;
            if replayed != *expected {
                return Ok(false);
            }
        }
        Ok(live.next().is_none())
    }

    /// Apply a block only after full contextual validation has passed. A
    /// failed LMDB transaction leaves the previous replay state untouched.
    pub fn apply_validated_block(&mut self, block: &Block) -> Result<(), StorageError> {
        loop {
            let result = self.apply_once(block);
            match result {
                Err(StorageError::Lmdb(LmdbError::MapFull)) if self.map_size < MAX_MAP_SIZE => {
                    let next = self.map_size.saturating_mul(2).min(MAX_MAP_SIZE);
                    self.env.take();
                    let (env, db) = Self::open(self.directory.path(), next)?;
                    self.env = Some(env);
                    self.db = db;
                    self.map_size = next;
                }
                other => return other,
            }
        }
    }

    fn apply_once(&self, block: &Block) -> Result<(), StorageError> {
        let mut txn = self.env().begin_rw_txn()?;
        for tx in &block.transactions {
            for input in &tx.inputs {
                match txn.del(self.db, &key(input.previous_txid, input.output_index), None) {
                    Ok(()) => {}
                    Err(LmdbError::NotFound) => return Err(StorageError::MissingUtxo),
                    Err(error) => return Err(error.into()),
                }
            }
            let txid = tx.txid();
            for (index, output) in tx.outputs.iter().enumerate() {
                if atho_core::genesis::is_mainnet_genesis_message_output(
                    self.network,
                    block.header.height,
                    tx,
                    index,
                ) {
                    continue;
                }
                let output_index = u32::try_from(index).map_err(|_| StorageError::CorruptData)?;
                let entry = UtxoEntry::new(
                    self.network,
                    txid,
                    output_index,
                    output.value_atoms,
                    output.locking_script.clone(),
                    block.header.height,
                    tx.is_coinbase(),
                );
                let value = bincode::serialize(&entry).map_err(|_| StorageError::CorruptData)?;
                match txn.put(
                    self.db,
                    &key(txid, output_index),
                    &value,
                    WriteFlags::NO_OVERWRITE,
                ) {
                    Ok(()) => {}
                    Err(LmdbError::KeyExist) => return Err(StorageError::DuplicateUtxo),
                    Err(error) => return Err(error.into()),
                }
            }
        }
        txn.commit()?;
        Ok(())
    }
}

impl Drop for ReplayUtxoStore {
    fn drop(&mut self) {
        self.env.take();
    }
}

fn key(txid: [u8; 48], output_index: u32) -> [u8; 52] {
    let mut bytes = [0u8; 52];
    bytes[..48].copy_from_slice(&txid);
    bytes[48..].copy_from_slice(&output_index.to_be_bytes());
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;
    use atho_core::transaction::{Transaction, TxInput, TxOutput};

    #[test]
    fn mainnet_genesis_inscription_is_excluded_from_disk_replay() {
        let block = atho_core::genesis::genesis_block(Network::Mainnet);
        let mut store = ReplayUtxoStore::new_in(Network::Mainnet, &std::env::temp_dir()).unwrap();
        store.apply_validated_block(&block).unwrap();
        let mut memory = UtxoSet::new(Network::Mainnet);
        memory.apply_validated_block(&block).unwrap();
        assert!(store.matches_entries(memory.entries()).unwrap());
        assert_eq!(memory.len(), 1);
        let mut attempt = block.clone();
        attempt.transactions[0].inputs.push(TxInput {
            previous_txid: block.transactions[0].txid(),
            output_index: 1,
            unlocking_script: Vec::new(),
        });
        assert!(store.input_view(&attempt).unwrap().is_empty());
    }

    fn tx(inputs: Vec<TxInput>, marker: u8) -> Transaction {
        Transaction {
            version: 1,
            inputs,
            outputs: vec![TxOutput {
                value_atoms: 42,
                locking_script: vec![marker; 32],
            }],
            lock_time: 0,
            witness: Vec::new(),
        }
    }

    fn block(height: u64, transactions: Vec<Transaction>) -> Block {
        let mut block = Block::default();
        block.header.network_id = Network::Regnet;
        block.header.height = height;
        block.transactions = transactions;
        block
    }

    #[test]
    fn replay_store_uses_only_block_inputs_and_cleans_up() {
        let mut store = ReplayUtxoStore::new_in(Network::Regnet, &std::env::temp_dir()).unwrap();
        let path = store.directory.path().to_path_buf();
        let funding = tx(Vec::new(), 1);
        store
            .apply_validated_block(&block(0, vec![funding.clone()]))
            .unwrap();

        let parent = tx(
            vec![TxInput {
                previous_txid: funding.txid(),
                output_index: 0,
                unlocking_script: Vec::new(),
            }],
            2,
        );
        let child = tx(
            vec![TxInput {
                previous_txid: parent.txid(),
                output_index: 0,
                unlocking_script: Vec::new(),
            }],
            3,
        );
        let next = block(1, vec![parent.clone(), child.clone()]);
        let view = store.input_view(&next).unwrap();
        assert_eq!(view.len(), 1);
        assert!(view.get(funding.txid(), 0).is_some());
        assert!(view.get(parent.txid(), 0).is_none());
        store.apply_validated_block(&next).unwrap();
        let matching = UtxoEntry::new(Network::Regnet, child.txid(), 0, 42, vec![3; 32], 1, false);
        assert!(store.matches_entries([&matching]).unwrap());
        assert!(!store.matches_entries(std::iter::empty()).unwrap());
        let altered = UtxoEntry {
            value_atoms: 43,
            ..matching.clone()
        };
        assert!(!store.matches_entries([&altered]).unwrap());

        let last = block(
            2,
            vec![tx(
                vec![TxInput {
                    previous_txid: child.txid(),
                    output_index: 0,
                    unlocking_script: Vec::new(),
                }],
                4,
            )],
        );
        assert_eq!(store.input_view(&last).unwrap().len(), 1);
        // Reapplying a spent input fails atomically; the child is still present.
        assert!(matches!(
            store.apply_validated_block(&next),
            Err(StorageError::MissingUtxo)
        ));
        assert_eq!(store.input_view(&last).unwrap().len(), 1);
        drop(store);
        assert!(!path.exists());
    }
}
