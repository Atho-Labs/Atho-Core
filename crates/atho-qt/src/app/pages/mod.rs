// SPDX-License-Identifier: Apache-2.0
// Copyright (c) Atho contributors

//! Main application pages and routing between them.

pub(crate) mod console;
mod overview;
mod receive;
mod send;
mod settings;
mod transactions;

use super::{widgets, DesktopApp, NavTab};
use eframe::egui;

/// Dispatches rendering to the page that matches the active navigation tab.
pub(crate) fn render_active_page(app: &mut DesktopApp, ui: &mut egui::Ui) {
    let (title, description) = match app.active_tab {
        NavTab::Overview => (
            "Overview",
            "Wallet balance, sync state, and recent activity",
        ),
        NavTab::Send => ("Send", "Build, review, and submit Atho transactions"),
        NavTab::Receive => (
            "Receive",
            "Create payment requests and manage receiving addresses",
        ),
        NavTab::Transactions => ("Transactions", "Search and inspect wallet activity"),
        NavTab::DebugConsole => ("Node Window", "Node controls and diagnostics"),
        NavTab::Settings => ("Settings", "Wallet, security, node, and client preferences"),
    };
    widgets::page_header(ui, title, description);
    match app.active_tab {
        NavTab::Overview => overview::render(app, ui),
        NavTab::Send => send::render(app, ui),
        NavTab::Receive => receive::render(app, ui),
        NavTab::Transactions => transactions::render(app, ui),
        NavTab::DebugConsole => console::render(app, ui),
        NavTab::Settings => settings::render(app, ui),
    }
}
