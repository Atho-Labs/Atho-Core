// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! RPC request types accepted by the Atho node service.
use crate::command::CommandInvocation;
use atho_core::block::Block;
use atho_core::transaction::Transaction;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletHistoryAddress {
    #[serde(with = "serde_big_array::BigArray")]
    pub payment_digest: [u8; 32],
    pub address: String,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[expect(
    clippy::large_enum_variant,
    reason = "RPC requests stay schema-first and derive-friendly; the large block payload variant is intentional"
)]
pub enum RpcRequest {
    Authenticated {
        username: String,
        password: String,
        request: Box<RpcRequest>,
    },
    GetBlockCount,
    GetNetwork,
    GetNodeStatus,
    GetBlockTemplate,
    SubmitBlock(Block),
    SubmitTransaction {
        transaction: Transaction,
        fee_atoms: u64,
    },
    ListUtxos,
    GetWalletActivity {
        addresses: Vec<WalletHistoryAddress>,
    },
    GetWalletScanSnapshot {
        addresses: Vec<WalletHistoryAddress>,
    },
    GetWalletScanSnapshotPage {
        addresses: Vec<WalletHistoryAddress>,
        cursor: usize,
        limit: usize,
        total_address_count: usize,
        /// Offset within this address page's UTXO and activity results.
        ///
        /// Keeping result pagination independent from address pagination prevents a
        /// single heavily-used address from producing an unbounded RPC message.
        #[serde(default)]
        result_cursor: usize,
        /// Maximum UTXO/activity rows returned for this result page.
        #[serde(default = "default_wallet_scan_result_limit")]
        result_limit: usize,
    },
    GetMempoolInfo,
    /// Returns one bounded page of lightweight mempool metadata.
    ///
    /// Transaction bodies and witnesses are deliberately excluded so desktop
    /// clients can inspect a large mempool without copying it over RPC.
    GetMempoolPage {
        cursor: usize,
        limit: usize,
    },
    GetMempoolFeeEstimate {
        tx_vsize: Option<u64>,
    },
    GetMempoolSpentInputs,
    GetTransaction {
        #[serde(with = "serde_big_array::BigArray")]
        txid: [u8; 48],
    },
    ExecuteCommand(CommandInvocation),
}

impl std::fmt::Debug for RpcRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Requests may contain authentication passwords or wallet-sensitive
        // command arguments. Keep diagnostics separate from wire serialization.
        f.debug_struct("RpcRequest")
            .field("kind", &std::mem::discriminant(self))
            .field("payload", &"<redacted>")
            .finish()
    }
}

fn default_wallet_scan_result_limit() -> usize {
    1_024
}

impl RpcRequest {
    pub fn authenticated(
        username: impl Into<String>,
        password: impl Into<String>,
        request: RpcRequest,
    ) -> Self {
        Self::Authenticated {
            username: username.into(),
            password: password.into(),
            request: Box::new(request),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_debug_redacts_credentials_and_nested_command_arguments() {
        let nested = RpcRequest::authenticated(
            "operator",
            "private-cookie-sentinel",
            RpcRequest::ExecuteCommand(CommandInvocation::new(
                "example",
                vec!["private-command-sentinel".into()],
            )),
        );
        let rendered = format!("{nested:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("private-cookie-sentinel"));
        assert!(!rendered.contains("private-command-sentinel"));
        let encoded = serde_json::to_vec(&nested).unwrap();
        assert_eq!(
            serde_json::from_slice::<RpcRequest>(&encoded).unwrap(),
            nested
        );
    }

    #[test]
    fn legacy_faucet_rpc_method_is_not_deserializable() {
        assert!(serde_json::from_str::<RpcRequest>(r#""RequestTestnetFaucet""#).is_err());
        assert!(serde_json::from_str::<RpcRequest>(
            r#"{"RequestTestnetFaucet":{"address":"T6AD","amount_atoms":1000}}"#
        )
        .is_err());
    }

    #[test]
    fn wallet_scan_result_cursor_defaults_for_older_page_requests() {
        let request = serde_json::from_str::<RpcRequest>(
            r#"{"GetWalletScanSnapshotPage":{"addresses":[],"cursor":0,"limit":512,"total_address_count":0}}"#,
        )
        .expect("older wallet page request remains decodable");
        assert!(matches!(
            request,
            RpcRequest::GetWalletScanSnapshotPage {
                result_cursor: 0,
                result_limit: 1_024,
                ..
            }
        ));
    }
}
