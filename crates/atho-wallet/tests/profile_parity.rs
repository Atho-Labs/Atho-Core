// SPDX-License-Identifier: Apache-2.0
use atho_core::{address::address_typo_check, network::Network};
use atho_wallet::{
    hd::WalletSeed,
    message::{verify_signed_message, MessageProofError, MAX_ARMORED_MESSAGE_BYTES},
    wallet::{Wallet, WalletProfile},
};

#[test]
fn one_mnemonic_restores_both_profiles_regardless_of_starting_selection() {
    use atho_wallet::mnemonic::{MnemonicLength, MnemonicPhrase};
    let phrase = MnemonicPhrase::from_entropy(&[0x67; 16], MnemonicLength::Words12).unwrap();
    let mut first = Wallet::from_mnemonic_with_profile(
        phrase.clone(),
        "seed passphrase",
        Network::Regnet,
        WalletProfile::StandardFalcon512,
    );
    let lattice = first.checkout_receive_address();
    first.select_profile(WalletProfile::HashSlhDsaShake128s);
    let hash = first.checkout_receive_address();
    let mut restored = Wallet::from_mnemonic_with_profile(
        phrase,
        "seed passphrase",
        Network::Regnet,
        WalletProfile::HashSlhDsaShake128s,
    );
    assert_eq!(restored.checkout_receive_address(), hash);
    restored.select_profile(WalletProfile::StandardFalcon512);
    assert_eq!(restored.checkout_receive_address(), lattice);
    assert_eq!(restored.checkout_receive_address().path.index, 1);
    restored.select_profile(WalletProfile::HashSlhDsaShake128s);
    assert_eq!(restored.checkout_receive_address().path.index, 1);
}

#[test]
fn either_branch_proves_address_control_even_when_other_branch_is_selected() {
    let mut wallet = Wallet::from_seed(WalletSeed([0x81; 32]), Network::Regnet);
    let lattice = wallet.checkout_receive_address();
    wallet.select_profile(WalletProfile::HashSlhDsaShake128s);
    let hash = wallet.checkout_receive_address();
    for address in [lattice, hash] {
        let proof = wallet
            .sign_message_for_address(&address, "Atho Launch V1 control proof")
            .unwrap();
        let armored = proof.to_armored();
        let verified = verify_signed_message(&armored).unwrap();
        assert_eq!(verified.address, address.address);
        assert_eq!(address_typo_check(&verified.address).unwrap().len(), 17);
        assert_eq!(
            verified.signature.len(),
            address.profile.authorization_profile().signature_bytes()
        );
        let mut changed = proof.clone();
        changed.message[0] ^= 1;
        assert!(verify_signed_message(&changed.to_armored()).is_err());
        let mut changed = proof.clone();
        changed.signature[0] ^= 1;
        assert!(verify_signed_message(&changed.to_armored()).is_err());
        let mut changed = proof.clone();
        changed.network = Network::Testnet;
        assert!(verify_signed_message(&changed.to_armored()).is_err());
        let injected = armored.replace("PublicKeyHex:", "Algorithm: override\nPublicKeyHex:");
        assert!(matches!(
            verify_signed_message(&injected),
            Err(MessageProofError::InvalidProof("unknown field"))
        ));
    }
}

#[test]
fn hostile_message_armor_is_bounded_before_parsing() {
    assert!(matches!(
        verify_signed_message(&"x".repeat(MAX_ARMORED_MESSAGE_BYTES + 1)),
        Err(MessageProofError::InvalidProof("proof is too large"))
    ));
}
