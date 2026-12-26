//! Bounded, background-only recent-block metadata. Never transfers block bodies.
use super::{widgets, DesktopApp};
use atho_rpc::{command::CommandInvocation, request::RpcRequest, response::RpcResponse};
use chrono::{DateTime, Local};
use eframe::egui;
use serde_json::Value;
use std::sync::mpsc;

#[derive(Default)]
pub(super) struct RecentBlocks {
    pub open: bool,
    receiver: Option<mpsc::Receiver<Result<Vec<Value>, String>>>,
    rows: Vec<Value>,
    error: Option<String>,
}

impl DesktopApp {
    pub(super) fn open_recent_blocks(&mut self) {
        self.recent_blocks.open = true;
        if self.recent_blocks.receiver.is_some() {
            return;
        }
        let (sender, receiver) = mpsc::channel();
        self.recent_blocks.receiver = Some(receiver);
        self.recent_blocks.error = None;
        let connection = self.connection.clone();
        let height = self.view_model.block_count;
        std::thread::spawn(move || {
            let request = |name: &str, arg: String| -> Result<Value, String> {
                match connection.request(RpcRequest::ExecuteCommand(CommandInvocation::new(
                    name,
                    vec![arg],
                ))) {
                    RpcResponse::Command(response) => Ok(response.data),
                    RpcResponse::Error(error) => Err(format!("{error:?}")),
                    _ => Err("Unexpected block-metadata response".into()),
                }
            };
            let result = fetch_summaries(height, request);
            let _ = sender.send(result);
        });
    }
}

fn fetch_summaries(
    height: u64,
    mut request: impl FnMut(&str, String) -> Result<Value, String>,
) -> Result<Vec<Value>, String> {
    let mut rows = Vec::with_capacity(10);
    let mut reference = height.to_string();
    let mut expected_height = height;
    for _ in 0..10 {
        let header = request("getblockheader", reference)?;
        let hash = header["hash"]
            .as_str()
            .ok_or("Missing block hash")?
            .to_owned();
        let mut stats = request("getblockstats", hash.clone())?;
        if stats["hash"].as_str() != Some(hash.as_str())
            || header["height"].as_u64() != Some(expected_height)
            || stats["height"].as_u64() != Some(expected_height)
        {
            return Err("Inconsistent block metadata; refresh the snapshot".into());
        }
        reference = header["previous_block_hash"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        if expected_height > 0 && reference.is_empty() {
            return Err("Missing previous hash".into());
        }
        stats["header"] = header;
        rows.push(stats);
        if expected_height == 0 {
            break;
        }
        expected_height -= 1;
    }
    Ok(rows)
}

pub(super) fn local_timestamp(timestamp: u64) -> String {
    i64::try_from(timestamp)
        .ok()
        .and_then(|value| DateTime::from_timestamp(value, 0))
        .map(|value| {
            value
                .with_timezone(&Local)
                .format("%Y-%m-%d %H:%M:%S %:z")
                .to_string()
        })
        .unwrap_or_else(|| "Invalid timestamp".into())
}

pub(super) fn render(app: &mut DesktopApp, ctx: &egui::Context) {
    if let Some(receiver) = &app.recent_blocks.receiver {
        match receiver.try_recv() {
            Ok(result) => {
                app.recent_blocks.receiver = None;
                match result {
                    Ok(rows) => app.recent_blocks.rows = rows,
                    Err(error) => app.recent_blocks.error = Some(error),
                }
            }
            Err(mpsc::TryRecvError::Disconnected) => {
                app.recent_blocks.receiver = None;
                app.recent_blocks.error = Some("Block summary worker disconnected".into());
            }
            Err(mpsc::TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(100));
            }
        }
    }
    if !app.recent_blocks.open {
        return;
    }
    let mut open = true;
    let mut refresh = false;
    let mut selected = None;
    egui::Window::new("Recent 10 blocks").open(&mut open).default_width(780.0).resizable(true).show(ctx, |ui| {
        ui.label("Local computer time and timezone. Click a block to inspect its header in Console.");
        widgets::muted_label(ui, "Amounts are total output volume, including coinbase and change—not net payments. Snapshot follows one linked chain; refresh after a reorganization.");
        if ui.add_enabled(app.recent_blocks.receiver.is_none(), egui::Button::new("Refresh")).clicked() { refresh = true; }
        if app.recent_blocks.receiver.is_some() { widgets::loading_row(ui, "Fetching lightweight block summaries…"); }
        if let Some(error) = &app.recent_blocks.error { ui.colored_label(widgets::error(), error); }
        egui::ScrollArea::vertical().max_height(500.0).show(ui, |ui| {
            for row in &app.recent_blocks.rows {
                let hash = row["hash"].as_str().unwrap_or("Unavailable");
                let heading = format!("#{}   {}   {} transaction(s)", row["height"], widgets::elide_text(hash, 24), row["txs"]);
                if ui.selectable_label(false, heading).on_hover_text(hash).clicked() { selected = Some(row["header"].clone()); }
                ui.label(local_timestamp(row["time"].as_u64().unwrap_or(0)));
                ui.label(format!("Output volume {} · Fees {} · {} vbytes", app.format_amount(row["total_output_atoms"].as_u64().unwrap_or(0)), app.format_amount(row["fees_atoms"].as_u64().unwrap_or(0)), row["vsize_bytes"]));
                ui.separator();
            }
        });
    });
    app.recent_blocks.open = open;
    if refresh {
        app.open_recent_blocks();
    }
    if let Some(header) = selected {
        // Reuse the worker's bounded snapshot. Do not repeat a possibly slow RPC
        // on the UI thread just because the user opened a summary.
        let hash = header["hash"].as_str().unwrap_or_default();
        let line = format!("getblockheader {hash}");
        let definition =
            super::command_definition("getblockheader").expect("registered header command");
        app.open_debug_window(super::DebugWindowTab::Console);
        app.debug_console_input = line.clone();
        app.push_debug_console_entry(
            line.clone(),
            false,
            super::DebugConsoleEntry {
                timestamp_unix: super::current_unix_seconds(),
                command_line: format!("{line} (cached snapshot)"),
                command_name: definition.name.into(),
                group: definition.group,
                permission: definition.permission,
                dangerous: false,
                success: true,
                network_label: app.view_model.network_label.clone(),
                output: serde_json::to_string_pretty(&header).unwrap_or_default(),
                error_code: None,
            },
        );
        app.debug_console_status =
            "Recent-block snapshot; refresh the preview for newer chain state".into();
        app.recent_blocks.open = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn recent_blocks_follow_previous_hashes_and_never_fetch_bodies() {
        for tip in [0, 3, 100] {
            let mut height = tip;
            let mut calls = 0;
            let rows = fetch_summaries(tip, |name, reference| {
                calls += 1;
                match name {
                    "getblockheader" => {
                        assert_eq!(reference, if height == tip { tip.to_string() } else { format!("hash-{height}") });
                        Ok(json!({"height": height, "hash": format!("hash-{height}"), "previous_block_hash": format!("hash-{}", height.saturating_sub(1))}))
                    }
                    "getblockstats" => {
                        assert_eq!(reference, format!("hash-{height}"));
                        let result = json!({"height":height, "hash":reference});
                        height = height.saturating_sub(1);
                        Ok(result)
                    }
                    _ => panic!("Block bodies must not be requested"),
                }
            }).unwrap();
            assert_eq!(rows.len(), ((tip + 1).min(10)) as usize);
            assert_eq!(calls, rows.len() * 2);
        }
    }

    #[test]
    fn recent_blocks_fail_closed_on_mismatches_and_rpc_errors() {
        assert!(
            fetch_summaries(1, |name, _| Ok(if name == "getblockheader" {
                json!({"height":1,"hash":"a"})
            } else {
                json!({"height":1,"hash":"b"})
            }))
            .is_err()
        );
        assert_eq!(
            fetch_summaries(1, |_, _| Err("pruned".into())).unwrap_err(),
            "pruned"
        );
    }

    #[test]
    fn rejects_unrepresentable_timestamp() {
        assert_eq!(super::local_timestamp(u64::MAX), "Invalid timestamp");
    }
}
