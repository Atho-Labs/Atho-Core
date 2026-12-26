// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Canonical signature-domain labels and prehash builders.
//!
//! Keeping these rules frozen in one place prevents drift between wallet
//! signing code, block assembly, and future protocol upgrades.

use crate::address::public_key_digest;
use crate::block::Block;
use crate::crypto::hash::sha3_384;
use crate::genesis::genesis_hash;
use crate::network::Network;
use crate::transaction::Transaction;
use sha3::{Digest, Sha3_384};

/// Version tag for Atho's signature-domain prehash rules.
pub const ATHO_SIGNATURE_RULES_VERSION: u32 = 1;

/// Domain separator for transaction signatures.
pub const ATHO_TX_SIGN_V1: &str = "ATHO_TX_SIGN_V1";
pub const ATHO_TX_SIGN_SLH_SHAKE128S_V1: &str = "ATHO_TX_SIGN_SLH_SHAKE128S_V1";
/// Domain separator for user-facing address message signatures.
pub const ATHO_MESSAGE_SIGN_V1: &str = "ATHO_MESSAGE_SIGN_V1";
/// Reserved domain separator for future block-signature use.
pub const ATHO_BLOCK_SIG_V1: &str = "ATHO_BLOCK_SIG_V1";
/// Domain separator for local wallet-only signatures.
pub const ATHO_WALLET_LOCAL_SIG_V1: &str = "ATHO_WALLET_LOCAL_SIG_V1";
/// Domain separator for package or bundle signing.
pub const ATHO_PACKAGE_SIG_V1: &str = "ATHO_PACKAGE_SIG_V1";
/// Domain separator for P2P node-identity authentication.
pub const ATHO_NODE_IDENTITY_SIG_V1: &str = "ATHO_NODE_IDENTITY_SIG_V1";
/// Domain separator for independent settlement-observer reports.
pub const ATHO_SETTLEMENT_OBSERVER_SIG_V1: &str = "ATHO_SETTLEMENT_OBSERVER_SIG_V1";
/// Domain separator for development-only test signatures.
pub const ATHO_TEST_DEV_SIG_V1: &str = "ATHO_TEST_DEV_SIG_V1";

/// Enumerates the supported signature domains Atho recognizes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AthoSignatureDomain {
    Transaction,
    TransactionHash,
    Message,
    Block,
    WalletLocal,
    Package,
    NodeIdentity,
    SettlementObserver,
    TestDev,
}

impl AthoSignatureDomain {
    /// Returns the stable domain-separator label for this signature kind.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Transaction => ATHO_TX_SIGN_V1,
            Self::TransactionHash => ATHO_TX_SIGN_SLH_SHAKE128S_V1,
            Self::Message => ATHO_MESSAGE_SIGN_V1,
            Self::Block => ATHO_BLOCK_SIG_V1,
            Self::WalletLocal => ATHO_WALLET_LOCAL_SIG_V1,
            Self::Package => ATHO_PACKAGE_SIG_V1,
            Self::NodeIdentity => ATHO_NODE_IDENTITY_SIG_V1,
            Self::SettlementObserver => ATHO_SETTLEMENT_OBSERVER_SIG_V1,
            Self::TestDev => ATHO_TEST_DEV_SIG_V1,
        }
    }
}

/// Canonical transaction prehash used for Atho Falcon signatures.
///
/// This is the exact message prehash passed to Falcon-512 RS under the
/// `ATHO_TX_SIGN_V1` domain:
///
/// - canonical source: `Transaction::base_bytes()` plus the covered input set
/// - hash function: `SHA3-384`
/// - output size: 48 bytes
pub fn transaction_signing_digest(network: Network, tx: &Transaction) -> [u8; 48] {
    transaction_signing_digest_from_inner(network, tx.signing_digest())
}

/// Canonical grouped-signer prehash used when one transaction spends multiple
/// wallet address groups.
pub fn transaction_signing_digest_for_input_indexes(
    network: Network,
    tx: &Transaction,
    input_indexes: &[u32],
) -> [u8; 48] {
    transaction_signing_digest_from_inner(
        network,
        tx.signing_digest_for_input_indexes(input_indexes),
    )
}

/// Computes all grouped-signer digests while hashing the transaction body and
/// fixed network domain only once.
pub fn transaction_signing_digests_for_input_index_groups(
    network: Network,
    tx: &Transaction,
    input_index_groups: &[&[u32]],
) -> Vec<[u8; 48]> {
    let inner_digests = tx.signing_digests_for_input_index_groups(input_index_groups);
    let mut domain_hasher = Sha3_384::new();
    domain_hasher.update(ATHO_TX_SIGN_V1.as_bytes());
    domain_hasher.update([network.consensus_id()]);
    domain_hasher.update(genesis_hash(network));
    inner_digests
        .into_iter()
        .map(|inner_digest| {
            let mut hasher = domain_hasher.clone();
            hasher.update(inner_digest);
            hasher.finalize().into()
        })
        .collect()
}

/// Hash counterpart of grouped transaction prehashing. The transaction wire
/// format remains V1, while this label prevents cross-profile signature reuse.
pub fn slh_transaction_signing_digests_for_input_index_groups(
    network: Network,
    tx: &Transaction,
    input_index_groups: &[&[u32]],
) -> Vec<[u8; 48]> {
    let inner_digests = tx.signing_digests_for_input_index_groups(input_index_groups);
    let mut domain_hasher = Sha3_384::new();
    domain_hasher.update(ATHO_TX_SIGN_SLH_SHAKE128S_V1.as_bytes());
    domain_hasher.update([network.consensus_id()]);
    domain_hasher.update(genesis_hash(network));
    inner_digests
        .into_iter()
        .map(|inner_digest| {
            let mut hasher = domain_hasher.clone();
            hasher.update(inner_digest);
            hasher.finalize().into()
        })
        .collect()
}

fn transaction_signing_digest_from_inner(network: Network, inner_digest: [u8; 48]) -> [u8; 48] {
    let mut hasher = Sha3_384::new();
    hasher.update(ATHO_TX_SIGN_V1.as_bytes());
    hasher.update([network.consensus_id()]);
    hasher.update(genesis_hash(network));
    hasher.update(inner_digest);
    hasher.finalize().into()
}

/// Canonical prehash for user-facing "sign message" proofs.
///
/// This digest is intentionally separate from transaction signing. It commits to
/// the active network, genesis hash, visible address, Falcon public key, and
/// exact message bytes. Verifiers must additionally check that the public key
/// derives to the supplied address before accepting the signature.
pub fn message_signing_digest(
    network: Network,
    address: &str,
    public_key: &[u8],
    message: &[u8],
) -> [u8; 48] {
    let mut preimage = Vec::with_capacity(
        ATHO_MESSAGE_SIGN_V1.len()
            + 1
            + 48
            + 8
            + address.len()
            + 8
            + public_key.len()
            + 8
            + message.len(),
    );
    preimage.extend_from_slice(ATHO_MESSAGE_SIGN_V1.as_bytes());
    preimage.push(network.consensus_id());
    preimage.extend_from_slice(&genesis_hash(network));
    append_len_prefixed_bytes(&mut preimage, address.as_bytes());
    append_len_prefixed_bytes(&mut preimage, public_key);
    preimage.extend_from_slice(&(message.len() as u64).to_le_bytes());
    preimage.extend_from_slice(message);
    sha3_384(&preimage)
}

/// Returns the payment digest a verifier should expect for a message public key.
pub fn message_public_key_payment_digest(network: Network, public_key: &[u8]) -> [u8; 32] {
    public_key_digest(network, public_key)
}

/// Canonical block prehash reserved for Atho block-signature use.
///
/// Block signatures are not currently active, but the domain label and
/// prehash rules are frozen here so future use cannot drift silently.
pub fn block_signing_digest(block: &Block) -> [u8; 48] {
    sha3_384(&block.header.canonical_bytes())
}

fn append_len_prefixed_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
    out.extend_from_slice(bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::Network;
    use crate::transaction::{Transaction, TxInput, TxOutput};

    #[test]
    fn signature_domains_are_frozen() {
        assert_eq!(ATHO_SIGNATURE_RULES_VERSION, 1);
        assert_eq!(AthoSignatureDomain::Transaction.label(), ATHO_TX_SIGN_V1);
        assert_eq!(AthoSignatureDomain::Message.label(), ATHO_MESSAGE_SIGN_V1);
        assert_eq!(AthoSignatureDomain::Block.label(), ATHO_BLOCK_SIG_V1);
        assert_eq!(
            AthoSignatureDomain::WalletLocal.label(),
            ATHO_WALLET_LOCAL_SIG_V1
        );
        assert_eq!(AthoSignatureDomain::Package.label(), ATHO_PACKAGE_SIG_V1);
        assert_eq!(
            AthoSignatureDomain::NodeIdentity.label(),
            ATHO_NODE_IDENTITY_SIG_V1
        );
        assert_eq!(AthoSignatureDomain::TestDev.label(), ATHO_TEST_DEV_SIG_V1);
        assert_eq!(ATHO_TX_SIGN_V1, "ATHO_TX_SIGN_V1");
        assert_eq!(ATHO_MESSAGE_SIGN_V1, "ATHO_MESSAGE_SIGN_V1");
        assert_eq!(ATHO_BLOCK_SIG_V1, "ATHO_BLOCK_SIG_V1");
        assert_eq!(ATHO_WALLET_LOCAL_SIG_V1, "ATHO_WALLET_LOCAL_SIG_V1");
        assert_eq!(ATHO_PACKAGE_SIG_V1, "ATHO_PACKAGE_SIG_V1");
        assert_eq!(ATHO_NODE_IDENTITY_SIG_V1, "ATHO_NODE_IDENTITY_SIG_V1");
        assert_eq!(
            AthoSignatureDomain::SettlementObserver.label(),
            ATHO_SETTLEMENT_OBSERVER_SIG_V1
        );
        assert_eq!(
            ATHO_SETTLEMENT_OBSERVER_SIG_V1,
            "ATHO_SETTLEMENT_OBSERVER_SIG_V1"
        );
        assert_eq!(ATHO_TEST_DEV_SIG_V1, "ATHO_TEST_DEV_SIG_V1");
    }

    #[test]
    fn transaction_prehash_is_canonical() {
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [1; 48],
                output_index: 0,
                unlocking_script: vec![1, 2, 3],
            }],
            outputs: vec![TxOutput {
                value_atoms: 500,
                locking_script: vec![4, 5],
            }],
            lock_time: 0,
            witness: vec![],
        };

        assert_ne!(
            transaction_signing_digest(Network::Mainnet, &tx),
            tx.signing_digest()
        );
        assert_eq!(Network::Mainnet.consensus_id(), 1);
    }

    #[test]
    fn transaction_prehash_is_network_scoped() {
        let tx = Transaction {
            version: 1,
            inputs: vec![TxInput {
                previous_txid: [9; 48],
                output_index: 2,
                unlocking_script: vec![7; 32],
            }],
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: vec![8; 32],
            }],
            lock_time: 11,
            witness: vec![],
        };

        assert_ne!(
            transaction_signing_digest(Network::Mainnet, &tx),
            transaction_signing_digest(Network::Testnet, &tx)
        );
        assert_ne!(
            transaction_signing_digest_for_input_indexes(Network::Mainnet, &tx, &[0]),
            transaction_signing_digest_for_input_indexes(Network::Testnet, &tx, &[0])
        );
    }

    #[test]
    fn grouped_digest_batch_matches_individual_consensus_digests() {
        let tx = Transaction {
            version: 1,
            inputs: (0..4)
                .map(|index| TxInput {
                    previous_txid: [index as u8 + 1; 48],
                    output_index: index,
                    unlocking_script: vec![index as u8; 32],
                })
                .collect(),
            outputs: vec![TxOutput {
                value_atoms: 1_000,
                locking_script: vec![8; 32],
            }],
            lock_time: 11,
            witness: vec![],
        };
        let groups = [vec![0, 2], vec![1], vec![3]];
        let refs = groups.iter().map(Vec::as_slice).collect::<Vec<_>>();
        let batched =
            transaction_signing_digests_for_input_index_groups(Network::Mainnet, &tx, &refs);
        let individual = refs
            .iter()
            .map(|indexes| {
                transaction_signing_digest_for_input_indexes(Network::Mainnet, &tx, indexes)
            })
            .collect::<Vec<_>>();
        assert_eq!(batched, individual);

        for (indexes, digest) in refs.iter().zip(batched) {
            let mut legacy_preimage = Vec::new();
            legacy_preimage.extend_from_slice(ATHO_TX_SIGN_V1.as_bytes());
            legacy_preimage.push(Network::Mainnet.consensus_id());
            legacy_preimage.extend_from_slice(&genesis_hash(Network::Mainnet));
            legacy_preimage.extend_from_slice(&tx.signing_digest_for_input_indexes(indexes));
            assert_eq!(digest, sha3_384(&legacy_preimage));
        }
    }

    #[test]
    fn message_prehash_commits_to_context() {
        let public_key = [0x42; 897];
        let address = "Aexample";
        let message = b"hello atho";
        let digest = message_signing_digest(Network::Mainnet, address, &public_key, message);
        assert_ne!(
            digest,
            message_signing_digest(Network::Testnet, address, &public_key, message)
        );
        assert_ne!(
            digest,
            message_signing_digest(Network::Mainnet, "Aother", &public_key, message)
        );
        assert_ne!(
            digest,
            message_signing_digest(Network::Mainnet, address, &[0x43; 897], message)
        );
        assert_ne!(
            digest,
            message_signing_digest(Network::Mainnet, address, &public_key, b"hello atho!")
        );
        assert_ne!(digest, sha3_384(message));
    }
}
