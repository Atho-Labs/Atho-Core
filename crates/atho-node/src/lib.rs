// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Atho full-node runtime, orchestration, and operator-facing services.
//!
//! This crate owns the production node lifecycle: startup, mempool handling,
//! block template construction, RPC command execution, local diagnostics, and
//! the boundary to the P2P runtime.
//!
//! SECURITY: The node crate sits on multiple trust boundaries. RPC requests,
//! peer traffic, wallet activity views, and mining results must all be
//! validated before they mutate chainstate.
#![forbid(unsafe_code)]
#![recursion_limit = "512"]

pub mod api;
pub mod chainstate;
pub mod config;
pub mod dev;
pub mod error;
pub mod explorer;
pub mod logging;
pub mod mempool;
pub mod miner;
pub mod mining;
pub mod mining_backend;
pub mod node;
pub mod node_identity;
pub mod notifications;
pub mod orchestrator;
pub mod pool;
pub mod runtime;
pub mod service;
pub mod settlement;
pub mod sync;
pub mod system;
pub mod tcp_p2p;
pub mod validation;
pub mod wallet_history;

#[cfg(test)]
pub(crate) mod test_support {
    use std::cell::RefCell;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    thread_local! {
        static TEST_LOCK_STATE: RefCell<TestLockState> = const { RefCell::new(TestLockState {
            depth: 0,
            guard: None,
        }) };
    }

    #[derive(Debug)]
    struct TestLockState {
        depth: usize,
        guard: Option<MutexGuard<'static, ()>>,
    }

    #[derive(Debug)]
    pub(crate) struct TestLockGuard;

    pub(crate) fn acquire_global_test_lock() -> TestLockGuard {
        TEST_LOCK_STATE.with(|state| {
            let mut state = state.borrow_mut();
            if state.depth == 0 {
                static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
                let guard = LOCK
                    .get_or_init(|| Mutex::new(()))
                    .lock()
                    .unwrap_or_else(|err| err.into_inner());
                // Dependencies do not inherit this crate's cfg(test). Their
                // default paths can therefore point at a real desktop wallet.
                // Establish both roots before any test can invoke node/dev
                // helpers; ATHO_DATA_DIR alone does not isolate wallet storage.
                static ROOTS: OnceLock<()> = OnceLock::new();
                ROOTS.get_or_init(|| {
                    let root = std::env::temp_dir().join(format!(
                        "atho-node-unit-{}-{}",
                        std::process::id(),
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .expect("test clock")
                            .as_nanos(),
                    ));
                    std::fs::create_dir_all(&root).expect("isolated test root");
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700))
                            .expect("private test root");
                    }
                    std::env::set_var(atho_storage::path::ATHO_DATA_DIR_ENV, root.join("node"));
                    std::env::set_var(atho_storage::path::ATHO_WALLET_DIR_ENV, root.join("wallet"));
                });
                state.guard = Some(guard);
            }
            state.depth = state.depth.saturating_add(1);
        });
        TestLockGuard
    }

    impl Drop for TestLockGuard {
        fn drop(&mut self) {
            TEST_LOCK_STATE.with(|state| {
                let mut state = state.borrow_mut();
                state.depth = state.depth.saturating_sub(1);
                if state.depth == 0 {
                    let _ = state.guard.take();
                }
            });
        }
    }

    #[allow(dead_code)]
    fn _lock_depth() -> usize {
        TEST_LOCK_STATE.with(|state| state.borrow().depth)
    }

    #[test]
    fn unit_tests_isolate_node_and_wallet_roots() {
        let _guard = acquire_global_test_lock();
        let node = atho_storage::path::sandbox_root();
        let wallet = atho_storage::path::wallet_root();
        let root = node.parent().expect("test root");
        assert!(root.starts_with(std::env::temp_dir()));
        assert!(root
            .file_name()
            .expect("root name")
            .to_string_lossy()
            .starts_with("atho-node-unit-"));
        assert_eq!(wallet, root.join("wallet"));
        assert_eq!(node, root.join("node"));
    }
}
