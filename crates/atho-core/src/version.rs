// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Single source of truth for Atho software version strings.
//!
//! The workspace version lives in the root `Cargo.toml` under
//! `[workspace.package]`. All Atho crates inherit that package version, and
//! runtime user-agent/API code should read through this module instead of
//! hardcoding release strings.

pub const CLIENT_NAME: &str = "Atho";
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const VERSION_MAJOR: &str = env!("CARGO_PKG_VERSION_MAJOR");
pub const VERSION_MINOR: &str = env!("CARGO_PKG_VERSION_MINOR");
pub const VERSION_PATCH: &str = env!("CARGO_PKG_VERSION_PATCH");
pub const BUILD_PROFILE: &str = if cfg!(debug_assertions) {
    "debug"
} else {
    "release"
};
pub const PRODUCTION_BUILD: bool = !cfg!(debug_assertions);

/// Refuses accidental mainnet operation from an unoptimized developer build.
/// Testnet and regtest remain available to normal `cargo test`/`cargo run`
/// workflows.
pub fn require_production_mainnet_build(
    network: crate::network::Network,
) -> Result<(), &'static str> {
    if network == crate::network::Network::Mainnet && !PRODUCTION_BUILD {
        return Err(
            "refusing to run mainnet from a debug build; build with `cargo build --release` and run target/release/athod",
        );
    }
    Ok(())
}

pub fn user_agent(component: &str) -> String {
    format!("/{component}:{VERSION}/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_constants_are_workspace_driven() {
        assert_eq!(CLIENT_NAME, "Atho");
        assert_eq!(VERSION, env!("CARGO_PKG_VERSION"));
        assert_eq!(VERSION_MAJOR, env!("CARGO_PKG_VERSION_MAJOR"));
        assert_eq!(VERSION_MINOR, env!("CARGO_PKG_VERSION_MINOR"));
        assert_eq!(VERSION_PATCH, env!("CARGO_PKG_VERSION_PATCH"));
        assert_eq!(
            BUILD_PROFILE,
            if cfg!(debug_assertions) {
                "debug"
            } else {
                "release"
            }
        );
        assert_eq!(PRODUCTION_BUILD, !cfg!(debug_assertions));
        assert_eq!(user_agent("Atho"), format!("/Atho:{VERSION}/"));
    }

    #[test]
    fn debug_builds_refuse_mainnet_but_allow_test_networks() {
        assert_eq!(
            require_production_mainnet_build(crate::network::Network::Mainnet).is_ok(),
            !cfg!(debug_assertions)
        );
        assert!(require_production_mainnet_build(crate::network::Network::Testnet).is_ok());
    }
}
