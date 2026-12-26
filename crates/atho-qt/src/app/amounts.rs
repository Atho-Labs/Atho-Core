// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Amount-formatting and input-unit helpers for the desktop client.

use atho_core::constants::{
    ATOMS_PER_ATHO, DECIMALS, DEFAULT_WALLET_MIN_CONFIRMATIONS, NORMAL_TX_VALID_AFTER_CONFIRMATIONS,
};
use serde::{Deserialize, Serialize};

pub(crate) const ATOMS_PER_MILLIATHO: u64 = ATOMS_PER_ATHO / 1_000;
pub(crate) const ATOMS_PER_MICROATHO: u64 = ATOMS_PER_ATHO / 1_000_000;

/// Display unit preferences used when showing balances and history.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub(crate) enum DisplayUnit {
    #[default]
    Auto,
    Atho,
    MilliAtho,
    MicroAtho,
    NanoAtho,
    Atom,
}

impl DisplayUnit {
    /// Returns the short label shown in combo boxes and value rows.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Auto => "ATHO · smart",
            Self::Atho => "ATHO · 8 decimals",
            Self::MilliAtho => "mATHO",
            Self::MicroAtho => "μATHO",
            Self::NanoAtho => "atoms",
            Self::Atom => "atoms",
        }
    }

    /// Returns the full set of supported display units.
    pub(crate) fn variants() -> [DisplayUnit; 5] {
        [
            Self::Auto,
            Self::Atho,
            Self::MilliAtho,
            Self::MicroAtho,
            Self::Atom,
        ]
    }
}

/// Input unit preferences used when parsing typed send amounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub(crate) enum InputUnit {
    #[default]
    Atho,
    MilliAtho,
    MicroAtho,
    NanoAtho,
    Atom,
}

impl InputUnit {
    /// Returns the short label shown beside input widgets.
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Atho => "ATHO",
            Self::MilliAtho => "mATHO",
            Self::MicroAtho => "μATHO",
            Self::NanoAtho => "atoms",
            Self::Atom => "atoms",
        }
    }

    /// Returns the full set of supported amount-entry units.
    pub(crate) fn variants() -> [InputUnit; 4] {
        [Self::Atho, Self::MilliAtho, Self::MicroAtho, Self::Atom]
    }

    /// Returns the atoms-per-unit factor used for parsing.
    pub(crate) fn factor(self) -> u64 {
        match self {
            Self::Atho => ATOMS_PER_ATHO,
            Self::MilliAtho => ATOMS_PER_MILLIATHO,
            Self::MicroAtho => ATOMS_PER_MICROATHO,
            Self::NanoAtho => 1,
            Self::Atom => 1,
        }
    }

    /// Returns the maximum decimal precision allowed for this unit.
    pub(crate) fn max_decimals(self) -> usize {
        match self {
            Self::Atho => DECIMALS,
            Self::MilliAtho => DECIMALS.saturating_sub(3),
            Self::MicroAtho => DECIMALS.saturating_sub(6),
            Self::NanoAtho => 0,
            Self::Atom => 0,
        }
    }
}

/// Persisted client-side wallet, display, and local-node preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub(crate) enum MiningRotationProfile {
    #[default]
    Current,
    Lattice,
    Hash,
    Mixed,
}

impl MiningRotationProfile {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Current => "Current payout profile",
            Self::Lattice => "Lattice only",
            Self::Hash => "Hash only",
            Self::Mixed => "Both profiles (alternate fresh rewards)",
        }
    }
    pub(crate) fn next(
        self,
        current: atho_wallet::wallet::WalletProfile,
    ) -> atho_wallet::wallet::WalletProfile {
        use atho_wallet::wallet::WalletProfile::{
            HashSlhDsaShake128s as Hash, StandardFalcon512 as Lattice,
        };
        match self {
            Self::Current => current,
            Self::Lattice => Lattice,
            Self::Hash => Hash,
            Self::Mixed => {
                if current == Lattice {
                    Hash
                } else {
                    Lattice
                }
            }
        }
    }
    pub(crate) fn permits(
        self,
        candidate: atho_wallet::wallet::WalletProfile,
        current: Option<atho_wallet::wallet::WalletProfile>,
    ) -> bool {
        match self {
            Self::Current => Some(candidate) == current,
            Self::Mixed => true,
            _ => self.next(candidate) == candidate,
        }
    }
}

/// Persisted client-side wallet, display, and local-node preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct ClientDisplayPreferences {
    pub(crate) display_unit: DisplayUnit,
    pub(crate) send_input_unit: InputUnit,
    pub(crate) rotate_coinbase_address: bool,
    pub(crate) mining_rotation_profile: MiningRotationProfile,
    pub(crate) allow_external_mining_rewards: bool,
    pub(crate) keep_local_node_running: bool,
    pub(crate) min_confirmations: u64,
    pub(crate) advanced_send_intro_dismissed: bool,
    pub(crate) guided_tour_completed: bool,
    pub(crate) dark_mode: bool,
    pub(crate) high_contrast: bool,
    pub(crate) reduce_motion: bool,
    pub(crate) text_scale_percent: u16,
}

impl Default for ClientDisplayPreferences {
    fn default() -> Self {
        Self {
            display_unit: DisplayUnit::default(),
            send_input_unit: InputUnit::default(),
            rotate_coinbase_address: false,
            mining_rotation_profile: MiningRotationProfile::Current,
            allow_external_mining_rewards: false,
            keep_local_node_running: false,
            min_confirmations: DEFAULT_WALLET_MIN_CONFIRMATIONS,
            advanced_send_intro_dismissed: false,
            guided_tour_completed: false,
            dark_mode: true,
            high_contrast: false,
            reduce_motion: false,
            text_scale_percent: 100,
        }
    }
}

impl ClientDisplayPreferences {
    pub(crate) fn with_dark_mode(mut self, enabled: bool) -> Self {
        self.dark_mode = enabled;
        self
    }

    pub(crate) fn with_high_contrast(mut self, enabled: bool) -> Self {
        self.high_contrast = enabled;
        self
    }

    pub(crate) fn with_reduce_motion(mut self, enabled: bool) -> Self {
        self.reduce_motion = enabled;
        self
    }

    pub(crate) fn with_text_scale_percent(mut self, percent: u16) -> Self {
        self.text_scale_percent = percent.clamp(100, 140);
        self
    }

    pub(crate) fn with_display_unit(mut self, unit: DisplayUnit) -> Self {
        self.display_unit = unit;
        self
    }

    pub(crate) fn with_send_input_unit(mut self, unit: InputUnit) -> Self {
        self.send_input_unit = unit;
        self
    }

    pub(crate) fn with_rotate_coinbase_address(mut self, enabled: bool) -> Self {
        self.rotate_coinbase_address = enabled;
        self
    }

    pub(crate) fn with_keep_local_node_running(mut self, enabled: bool) -> Self {
        self.keep_local_node_running = enabled;
        self
    }

    pub(crate) fn with_min_confirmations(mut self, confirmations: u64) -> Self {
        self.min_confirmations = confirmations.max(NORMAL_TX_VALID_AFTER_CONFIRMATIONS);
        self
    }

    pub(crate) fn with_advanced_send_intro_dismissed(mut self, dismissed: bool) -> Self {
        self.advanced_send_intro_dismissed = dismissed;
        self
    }

    pub(crate) fn with_guided_tour_completed(mut self, completed: bool) -> Self {
        self.guided_tour_completed = completed;
        self
    }
}

pub(crate) fn format_amount_atoms(amount_atoms: u64, display_unit: DisplayUnit) -> String {
    if matches!(display_unit, DisplayUnit::Auto) {
        return format!(
            "{} ATHO",
            format_amount_components(amount_atoms, ATOMS_PER_ATHO, DECIMALS, 2)
        );
    }
    format_amount_in_fixed_unit(amount_atoms, display_unit)
}

pub(crate) fn format_amount_atoms_without_unit(amount_atoms: u64, input_unit: InputUnit) -> String {
    format_amount_components(
        amount_atoms,
        input_unit.factor(),
        input_unit.max_decimals(),
        0,
    )
}

pub(crate) fn format_fee_atoms(amount_atoms: u64, display_unit: DisplayUnit) -> String {
    if matches!(display_unit, DisplayUnit::NanoAtho | DisplayUnit::Atom) {
        format_atom_label(amount_atoms)
    } else {
        format!(
            "{} · {}",
            format_amount_atoms(amount_atoms, DisplayUnit::Atom),
            format_amount_atoms(amount_atoms, display_unit)
        )
    }
}

fn strip_thousands_separators(text: &str) -> Result<String, String> {
    if !text.contains(',') {
        return Ok(text.to_string());
    }
    let body = text.strip_prefix(['+', '-']).unwrap_or(text);
    let (whole, fraction) = match body.split_once('.') {
        Some((whole, fraction)) => (whole, Some(fraction)),
        None => (body, None),
    };
    let decimal_comma_error = || {
        String::from(
            "Use '.' for decimals; commas are only allowed as thousands separators (1,000.5)",
        )
    };
    if fraction.is_some_and(|fraction| fraction.contains(',')) {
        return Err(decimal_comma_error());
    }
    let groups: Vec<&str> = whole.split(',').collect();
    let first_ok = (1..=3).contains(&groups[0].len()) && !groups[0].starts_with('0');
    let rest_ok = groups[1..].iter().all(|group| group.len() == 3);
    if !first_ok || !rest_ok {
        return Err(decimal_comma_error());
    }
    Ok(text.replace(',', ""))
}

pub(crate) fn parse_amount_to_atoms(input: &str, input_unit: InputUnit) -> Result<u64, String> {
    let compact: String = input
        .trim()
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect();
    // Commas are accepted only as strict thousands separators in the whole part
    // ("1,000.5"). Stripping them blindly turned a decimal comma such as "1,5"
    // into 15 (FABLE-039).
    let normalized = strip_thousands_separators(&compact)?;
    if normalized.is_empty() {
        return Err(String::from("Enter an amount"));
    }
    if normalized.starts_with('-') {
        return Err(String::from("Amount must be greater than zero"));
    }
    let normalized = normalized.strip_prefix('+').unwrap_or(&normalized);
    let mut parts = normalized.split('.');
    let whole_text = parts.next().unwrap_or_default();
    let fractional_text = parts.next();
    if parts.next().is_some() {
        return Err(String::from("Amount may contain only one decimal point"));
    }
    if !whole_text.is_empty() && !whole_text.chars().all(|ch| ch.is_ascii_digit()) {
        return Err(String::from(
            "Amount must contain only digits, commas, and one decimal point",
        ));
    }

    let whole_units = if whole_text.is_empty() {
        0
    } else {
        whole_text
            .parse::<u64>()
            .map_err(|_| String::from("Amount is too large"))?
    };

    let max_decimals = input_unit.max_decimals();
    let fractional_units = match fractional_text {
        None | Some("") => 0,
        Some(text) => {
            if max_decimals == 0 {
                return Err(String::from("atoms cannot be fractional"));
            }
            if text.len() > max_decimals {
                return Err(format!(
                    "Amount supports up to {max_decimals} decimal places"
                ));
            }
            if !text.chars().all(|ch| ch.is_ascii_digit()) {
                return Err(String::from(
                    "Amount must contain only digits, commas, and one decimal point",
                ));
            }
            let mut padded = text.to_string();
            while padded.len() < max_decimals {
                padded.push('0');
            }
            padded
                .parse::<u64>()
                .map_err(|_| String::from("Amount is too large"))?
        }
    };

    let atoms = whole_units
        .checked_mul(input_unit.factor())
        .and_then(|value| value.checked_add(fractional_units))
        .ok_or_else(|| String::from("Amount is too large"))?;
    if atoms == 0 {
        return Err(String::from("Amount must be greater than zero"));
    }
    Ok(atoms)
}

fn format_amount_in_fixed_unit(amount_atoms: u64, unit: DisplayUnit) -> String {
    match unit {
        DisplayUnit::Atho => format!(
            "{} ATHO",
            format_amount_components(amount_atoms, ATOMS_PER_ATHO, DECIMALS, DECIMALS)
        ),
        DisplayUnit::MilliAtho => format!(
            "{} mATHO",
            format_amount_components(
                amount_atoms,
                ATOMS_PER_MILLIATHO,
                DECIMALS - 3,
                DECIMALS - 3,
            )
        ),
        DisplayUnit::MicroAtho => format!(
            "{} μATHO",
            format_amount_components(
                amount_atoms,
                ATOMS_PER_MICROATHO,
                DECIMALS - 6,
                DECIMALS - 6,
            )
        ),
        DisplayUnit::NanoAtho => format_atom_label(amount_atoms),
        DisplayUnit::Atom => format_atom_label(amount_atoms),
        DisplayUnit::Auto => unreachable!("smart amounts are formatted before fixed units"),
    }
}

fn format_amount_components(
    amount_atoms: u64,
    unit_factor: u64,
    decimals: usize,
    minimum_fractional_digits: usize,
) -> String {
    if decimals == 0 {
        return format_grouped_u64(amount_atoms);
    }
    let whole = amount_atoms / unit_factor;
    let fractional = amount_atoms % unit_factor;
    if fractional == 0 {
        let whole = format_grouped_u64(whole);
        if minimum_fractional_digits == 0 {
            return whole;
        }
        return format!("{whole}.{}", "0".repeat(minimum_fractional_digits));
    }
    let mut fractional_text = format!("{fractional:0decimals$}");
    while fractional_text.len() > minimum_fractional_digits && fractional_text.ends_with('0') {
        fractional_text.pop();
    }
    format!("{}.{}", format_grouped_u64(whole), fractional_text)
}

fn format_atom_label(amount_atoms: u64) -> String {
    if amount_atoms == 1 {
        String::from("1 atom")
    } else {
        format!("{} atoms", format_grouped_u64(amount_atoms))
    }
}

fn format_grouped_u64(value: u64) -> String {
    let digits = value.to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    let remainder = digits.len() % 3;
    for (index, ch) in digits.chars().enumerate() {
        if index != 0
            && (index == remainder || (index > remainder && (index - remainder).is_multiple_of(3)))
        {
            grouped.push(',');
        }
        grouped.push(ch);
    }
    grouped
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn older_client_preferences_default_background_node_to_off() {
        let preferences: ClientDisplayPreferences = serde_json::from_str(
            r#"{"display_unit":"Auto","send_input_unit":"Atho","rotate_coinbase_address":false,"min_confirmations":6,"advanced_send_intro_dismissed":false}"#,
        )
        .expect("deserialize older preferences");

        assert!(!preferences.keep_local_node_running);
        assert!(preferences.dark_mode);
        assert!(!preferences.guided_tour_completed);
        assert!(!preferences.high_contrast);
        assert!(!preferences.reduce_motion);
        assert_eq!(preferences.text_scale_percent, 100);
        assert_eq!(
            preferences.mining_rotation_profile,
            MiningRotationProfile::Current
        );
        assert!(!preferences.allow_external_mining_rewards);
        assert!(
            preferences
                .with_keep_local_node_running(true)
                .keep_local_node_running
        );
    }

    #[test]
    fn mining_rotation_policy_limits_profiles_and_alternates_fresh_rewards() {
        use atho_wallet::wallet::WalletProfile::{
            HashSlhDsaShake128s as Hash, StandardFalcon512 as Lattice,
        };
        assert_eq!(MiningRotationProfile::Mixed.next(Lattice), Hash);
        assert_eq!(MiningRotationProfile::Mixed.next(Hash), Lattice);
        assert_eq!(MiningRotationProfile::Current.next(Hash), Hash);
        for candidate in [Lattice, Hash] {
            assert_eq!(
                MiningRotationProfile::Lattice.permits(candidate, None),
                candidate == Lattice
            );
            assert_eq!(
                MiningRotationProfile::Hash.permits(candidate, None),
                candidate == Hash
            );
            assert_eq!(
                MiningRotationProfile::Current.permits(candidate, Some(Hash)),
                candidate == Hash
            );
            assert!(MiningRotationProfile::Mixed.permits(candidate, None));
        }
        assert!(!MiningRotationProfile::Current.permits(Hash, None));
    }

    #[test]
    fn new_client_preferences_start_dark_and_offer_the_tour_once() {
        let preferences = ClientDisplayPreferences::default();
        assert!(preferences.dark_mode);
        assert!(!preferences.guided_tour_completed);
        assert!(
            preferences
                .with_guided_tour_completed(true)
                .guided_tour_completed
        );
    }

    #[test]
    fn accessibility_text_scale_is_bounded() {
        let preferences = ClientDisplayPreferences::default().with_text_scale_percent(500);
        assert_eq!(preferences.text_scale_percent, 140);
        let preferences = preferences.with_text_scale_percent(10);
        assert_eq!(preferences.text_scale_percent, 100);
    }

    #[test]
    fn formats_known_unit_boundaries() {
        assert_eq!(
            format_amount_atoms(ATOMS_PER_ATHO, DisplayUnit::Atho),
            "1.00000000 ATHO"
        );
        assert_eq!(
            format_amount_atoms(ATOMS_PER_MILLIATHO, DisplayUnit::MilliAtho),
            "1.00000 mATHO"
        );
        assert_eq!(
            format_amount_atoms(ATOMS_PER_MICROATHO, DisplayUnit::MicroAtho),
            "1.00 μATHO"
        );
        assert_eq!(format_amount_atoms(1, DisplayUnit::Atom), "1 atom");
        assert_eq!(format_amount_atoms(650, DisplayUnit::Atom), "650 atoms");
        assert_eq!(format_amount_atoms(650, DisplayUnit::NanoAtho), "650 atoms");
        assert_eq!(
            format_amount_atoms(123_456_789, DisplayUnit::MicroAtho),
            "1,234,567.89 μATHO"
        );
        assert_eq!(
            format_amount_atoms(123_456_789, DisplayUnit::Atom),
            "123,456,789 atoms"
        );
    }

    #[test]
    fn smart_display_keeps_a_stable_atho_unit() {
        assert_eq!(
            format_amount_atoms(15 * ATOMS_PER_ATHO, DisplayUnit::Auto),
            "15.00 ATHO"
        );
        assert_eq!(
            format_amount_atoms(500 * ATOMS_PER_MILLIATHO, DisplayUnit::Auto),
            "0.50 ATHO"
        );
        assert_eq!(
            format_amount_atoms(250_000, DisplayUnit::Auto),
            "0.0025 ATHO"
        );
        assert_eq!(
            format_amount_atoms(50 * ATOMS_PER_MICROATHO, DisplayUnit::Auto),
            "0.00005 ATHO"
        );
        assert_eq!(format_amount_atoms(1, DisplayUnit::Auto), "0.00000001 ATHO");
    }

    #[test]
    fn fees_keep_exact_atoms_visible() {
        assert_eq!(
            format_fee_atoms(600, DisplayUnit::Auto),
            "600 atoms · 0.000006 ATHO"
        );
        assert_eq!(format_fee_atoms(1, DisplayUnit::Atom), "1 atom");
        assert_eq!(format_fee_atoms(600, DisplayUnit::NanoAtho), "600 atoms");
    }

    #[test]
    fn parses_exact_amounts_without_float_rounding() {
        assert_eq!(
            parse_amount_to_atoms("1", InputUnit::Atho).unwrap(),
            ATOMS_PER_ATHO
        );
        assert_eq!(
            parse_amount_to_atoms("0.1", InputUnit::Atho).unwrap(),
            10_000_000
        );
        assert_eq!(
            parse_amount_to_atoms("0.01", InputUnit::Atho).unwrap(),
            1_000_000
        );
        assert_eq!(
            parse_amount_to_atoms("0.001", InputUnit::Atho).unwrap(),
            ATOMS_PER_MILLIATHO
        );
        assert_eq!(
            parse_amount_to_atoms("0.000001", InputUnit::Atho).unwrap(),
            ATOMS_PER_MICROATHO
        );
        assert_eq!(
            parse_amount_to_atoms("0.00000001", InputUnit::Atho).unwrap(),
            1
        );
        assert!(parse_amount_to_atoms("0.000000001", InputUnit::Atho).is_err());
        // FABLE-039: decimal commas must be rejected, not silently stripped.
        assert!(parse_amount_to_atoms("1,5", InputUnit::Atho).is_err());
        assert!(parse_amount_to_atoms("0,001", InputUnit::Atho).is_err());
        assert!(parse_amount_to_atoms("1,00", InputUnit::Atho).is_err());
        assert!(parse_amount_to_atoms("1.000,5", InputUnit::Atho).is_err());
        assert_eq!(
            parse_amount_to_atoms("1,000", InputUnit::Atho).unwrap(),
            parse_amount_to_atoms("1000", InputUnit::Atho).unwrap()
        );
        assert_eq!(
            parse_amount_to_atoms("12,345,678.5", InputUnit::Atho).unwrap(),
            parse_amount_to_atoms("12345678.5", InputUnit::Atho).unwrap()
        );
        assert!(parse_amount_to_atoms("0.000001", InputUnit::MilliAtho).is_err());
        assert!(parse_amount_to_atoms("0.0001", InputUnit::MicroAtho).is_err());
        assert_eq!(
            parse_amount_to_atoms("1", InputUnit::MicroAtho).unwrap(),
            ATOMS_PER_MICROATHO
        );
        assert_eq!(
            parse_amount_to_atoms("0.01", InputUnit::MicroAtho).unwrap(),
            1
        );
        assert_eq!(parse_amount_to_atoms("1", InputUnit::NanoAtho).unwrap(), 1);
        assert!(parse_amount_to_atoms("0.001", InputUnit::NanoAtho).is_err());
        assert_eq!(parse_amount_to_atoms("650", InputUnit::Atom).unwrap(), 650);
        assert!(parse_amount_to_atoms("0.1", InputUnit::Atom).is_err());
    }
}
