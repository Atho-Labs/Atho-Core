// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! BIP 321-style `atho:` payment request parsing and formatting.

use atho_core::address::{
    address_typo_check, address_typo_check_machine, decode_payment_address_auto,
    is_address_typo_check_machine,
};
use atho_core::constants::ATOMS_PER_ATHO;
use atho_core::network::Network;
use std::fmt;
use thiserror::Error;
use url::Url;

pub const MAX_PAYMENT_URI_BYTES: usize = 4_096;
const MAX_TEXT_BYTES: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentUri {
    pub address: String,
    pub network: Network,
    /// Derived human-readable check (`XX-XXXX-XXXX-XXXX`).
    pub typo_check: String,
    /// Strict compact `chk` supplied by the parsed URI, when present.
    pub provided_typo_check: Option<String>,
    pub amount_atoms: Option<u64>,
    pub label: Option<String>,
    pub message: Option<String>,
    pub payment_method: Option<String>,
}

#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PaymentUriError {
    #[error("payment URI is too large")]
    TooLarge,
    #[error("invalid Atho payment URI")]
    InvalidUri,
    #[error("payment URI does not use the atho scheme")]
    WrongScheme,
    #[error("payment URI contains an invalid Atho address")]
    InvalidAddress,
    #[error("payment URI amount is invalid or exceeds eight decimal places")]
    InvalidAmount,
    #[error("payment URI contains an unsupported required parameter: {0}")]
    UnsupportedRequiredParameter(String),
    #[error("payment URI text field is too large")]
    TextTooLarge,
    #[error("payment URI contains an invalid address typo check")]
    InvalidTypoCheck,
}

impl PaymentUri {
    pub fn new(address: impl Into<String>) -> Result<Self, PaymentUriError> {
        let address = address.into();
        let network = decode_payment_address_auto(&address)
            .map_err(|_| PaymentUriError::InvalidAddress)?
            .network;
        let typo_check =
            address_typo_check(&address).map_err(|_| PaymentUriError::InvalidAddress)?;
        let provided_typo_check = address_typo_check_machine(&typo_check);
        Ok(Self {
            address,
            network,
            typo_check,
            provided_typo_check,
            amount_atoms: None,
            label: None,
            message: None,
            payment_method: None,
        })
    }

    pub fn parse(input: &str) -> Result<Self, PaymentUriError> {
        let input = input.trim();
        if input.len() > MAX_PAYMENT_URI_BYTES {
            return Err(PaymentUriError::TooLarge);
        }
        let url = Url::parse(input).map_err(|_| PaymentUriError::InvalidUri)?;
        if url.scheme() != "atho" {
            return Err(PaymentUriError::WrongScheme);
        }
        if url.host().is_some() || url.fragment().is_some() || !url.username().is_empty() {
            return Err(PaymentUriError::InvalidUri);
        }
        let address = url.path().trim_start_matches('/').to_owned();
        let mut request = Self::new(address)?;
        request.provided_typo_check = None;
        let mut saw_typo_check = false;
        for (key, value) in url.query_pairs() {
            if key.starts_with("req-") {
                return Err(PaymentUriError::UnsupportedRequiredParameter(
                    key.into_owned(),
                ));
            }
            match key.as_ref() {
                "amount" => request.amount_atoms = Some(parse_atho_amount(&value)?),
                "label" => request.label = Some(bounded_text(&value)?),
                "message" => request.message = Some(bounded_text(&value)?),
                "pj" => request.payment_method = Some(bounded_text(&value)?),
                "chk" => {
                    if saw_typo_check || !is_address_typo_check_machine(&value) {
                        return Err(PaymentUriError::InvalidTypoCheck);
                    }
                    saw_typo_check = true;
                    request.provided_typo_check = Some(value.into_owned());
                }
                _ => {}
            }
        }
        Ok(request)
    }

    /// Returns `None` when no check was supplied, otherwise whether it matches.
    pub fn supplied_typo_check_matches(&self) -> Option<bool> {
        self.provided_typo_check.as_deref().map(|provided| {
            address_typo_check_machine(&self.typo_check).as_deref() == Some(provided)
        })
    }
}

impl fmt::Display for PaymentUri {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut url = Url::parse(&format!("atho:{}", self.address)).map_err(|_| fmt::Error)?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(machine) = address_typo_check_machine(&self.typo_check) {
                query.append_pair("chk", &machine);
            }
            if let Some(amount_atoms) = self.amount_atoms {
                query.append_pair("amount", &format_atho_amount(amount_atoms));
            }
            if let Some(label) = self.label.as_deref().filter(|value| !value.is_empty()) {
                query.append_pair("label", label);
            }
            if let Some(message) = self.message.as_deref().filter(|value| !value.is_empty()) {
                query.append_pair("message", message);
            }
            if let Some(method) = self
                .payment_method
                .as_deref()
                .filter(|value| !value.is_empty())
            {
                query.append_pair("pj", method);
            }
        }
        formatter.write_str(url.as_str())
    }
}

fn bounded_text(value: &str) -> Result<String, PaymentUriError> {
    if value.len() > MAX_TEXT_BYTES || value.chars().any(char::is_control) {
        return Err(PaymentUriError::TextTooLarge);
    }
    Ok(value.to_owned())
}

fn parse_atho_amount(value: &str) -> Result<u64, PaymentUriError> {
    if value.is_empty() || value.starts_with('-') || value.starts_with('+') {
        return Err(PaymentUriError::InvalidAmount);
    }
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty()
        || !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !fraction.bytes().all(|byte| byte.is_ascii_digit())
        || fraction.len() > 8
    {
        return Err(PaymentUriError::InvalidAmount);
    }
    let whole = whole
        .parse::<u64>()
        .map_err(|_| PaymentUriError::InvalidAmount)?;
    let fractional = if fraction.is_empty() {
        0
    } else {
        let value = fraction
            .parse::<u64>()
            .map_err(|_| PaymentUriError::InvalidAmount)?;
        value
            .checked_mul(10u64.pow(8 - fraction.len() as u32))
            .ok_or(PaymentUriError::InvalidAmount)?
    };
    whole
        .checked_mul(ATOMS_PER_ATHO)
        .and_then(|atoms| atoms.checked_add(fractional))
        .filter(|atoms| *atoms > 0)
        .ok_or(PaymentUriError::InvalidAmount)
}

pub fn format_atho_amount(atoms: u64) -> String {
    let whole = atoms / ATOMS_PER_ATHO;
    let fraction = atoms % ATOMS_PER_ATHO;
    if fraction == 0 {
        return whole.to_string();
    }
    format!("{whole}.{fraction:08}")
        .trim_end_matches('0')
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hd::WalletSeed;
    use crate::wallet::Wallet;

    #[test]
    fn payment_uri_round_trips_amount_and_encoded_text() {
        let address = Wallet::from_seed(WalletSeed([0x51; 32]), Network::Regnet)
            .receive_addresses(1)
            .remove(0)
            .address;
        let mut request = PaymentUri::new(address).expect("valid address");
        request.amount_atoms = Some(123_456_789);
        request.label = Some(String::from("Coffee and tea"));
        request.message = Some(String::from("Order #42"));

        let encoded = request.to_string();
        let decoded = PaymentUri::parse(&encoded).expect("valid URI");
        assert_eq!(decoded, request);
        assert!(encoded.starts_with("atho:"));
        assert!(encoded.contains("chk="));
        assert!(encoded.contains("amount=1.23456789"));
    }

    #[test]
    fn payment_uri_rejects_unknown_required_parameters_and_excess_precision() {
        let address = Wallet::from_seed(WalletSeed([0x52; 32]), Network::Regnet)
            .receive_addresses(1)
            .remove(0)
            .address;
        assert!(matches!(
            PaymentUri::parse(&format!("atho:{address}?req-feature=1")),
            Err(PaymentUriError::UnsupportedRequiredParameter(_))
        ));
        assert!(matches!(
            PaymentUri::parse(&format!("atho:{address}?amount=0.000000001")),
            Err(PaymentUriError::InvalidAmount)
        ));
    }

    #[test]
    fn payment_uri_reports_typo_check_match_without_rejecting_mismatch() {
        let address = Wallet::from_seed(WalletSeed([0x53; 32]), Network::Regnet)
            .receive_addresses(1)
            .remove(0)
            .address;
        let generated = PaymentUri::new(address.clone()).expect("valid address");
        assert_eq!(generated.supplied_typo_check_matches(), Some(true));

        let parsed = PaymentUri::parse(&generated.to_string()).expect("valid generated URI");
        assert_eq!(parsed.supplied_typo_check_matches(), Some(true));

        let mismatch = PaymentUri::parse(&format!("atho:{address}?chk=AA000000000000"))
            .expect("mismatch is a warning, not a parse failure");
        assert_eq!(mismatch.supplied_typo_check_matches(), Some(false));

        let absent = PaymentUri::parse(&format!("atho:{address}"))
            .expect("legacy URI without typo check remains valid");
        assert_eq!(absent.supplied_typo_check_matches(), None);
    }

    #[test]
    fn payment_uri_rejects_noncanonical_typo_checks() {
        let address = Wallet::from_seed(WalletSeed([0x54; 32]), Network::Regnet)
            .receive_addresses(1)
            .remove(0)
            .address;
        for invalid in [
            "aa123456789012",
            "AA-1234-5678-9012",
            "AA12345678901",
            "AA1234567890123",
            "AA12345678901X",
        ] {
            assert!(matches!(
                PaymentUri::parse(&format!("atho:{address}?chk={invalid}")),
                Err(PaymentUriError::InvalidTypoCheck)
            ));
        }
        assert!(matches!(
            PaymentUri::parse(&format!(
                "atho:{address}?chk=AA123456789012&chk=BB123456789012"
            )),
            Err(PaymentUriError::InvalidTypoCheck)
        ));
    }
}
