// SPDX-License-Identifier: Apache-2.0

//! Trackers tab: add, remove, enable and disable the trackers this server
//! advertises to. A disabled tracker keeps its saved key; the server disables
//! one by itself when a public tracker refuses to list it.
//!
//! Adding works like SSH's first connection to a host: the server fetches the
//! tracker's key, the admin checks it in the same confirmation the client uses
//! for its own trackers, and only then is it saved. From then on the server
//! only advertises to the tracker while its signed server list verifies with
//! that key.

use crate::conn::ConclaveConnection;
use crate::trackerui::{confirm_tracker_key, tracker_key_changed_label};
use conclave_common::admin::server::AdminTracker;
use conclave_common::{DEFAULT_TRACKER, TRACKER_DEFAULT_PORT, is_default_tracker};

use eframe::egui;

/// What the admin clicked on a tracker's row.
enum RowAction {
    /// Enable (`true`) or disable (`false`) the tracker.
    SetEnabled(bool),
    /// Remove the tracker.
    Remove,
}

/// Render one configured tracker: its address, its state, and its buttons.
fn tracker_row(ui: &mut egui::Ui, entry: &AdminTracker) -> Option<RowAction> {
    let tracker = &entry.tracker;
    let mut action = None;
    ui.horizontal(|ui| {
        let name = egui::RichText::new(tracker.as_string()).monospace();
        let name = if entry.enabled { name } else { name.weak() };
        ui.label(name).on_hover_text(format!(
            "Key fingerprint (SHA256): {}",
            tracker.fingerprint()
        ));
        if !entry.enabled {
            ui.label(egui::RichText::new("Disabled").weak().italics())
                .on_hover_text(
                    "The server doesn't advertise to this tracker. It may have been \
                     disabled by an admin, or by the server when a public tracker \
                     refused to list a server at a private address.",
                );
        }
        if entry.key_changed {
            tracker_key_changed_label(ui);
        }
        let toggle = if entry.enabled { "Disable" } else { "Enable" };
        if ui.small_button(toggle).clicked() {
            action = Some(RowAction::SetEnabled(!entry.enabled));
        }
        if ui.small_button("Remove").clicked() {
            action = Some(RowAction::Remove);
        }
    });
    action
}

/// Render the trackers tab.
pub fn ui(ui: &mut egui::Ui, conn: &ConclaveConnection, key: &str) {
    let trackers = conn.admin_trackers();
    let pending = conn.admin_pending_tracker();

    let host_id = egui::Id::unique(format!("admin_th:{key}"));
    let port_id = egui::Id::unique(format!("admin_tp:{key}"));
    let mut host: String = ui.data(|d| d.get_temp(host_id).unwrap_or_default());
    let mut port: String = ui.data(|d| {
        d.get_temp(port_id)
            .unwrap_or_else(|| TRACKER_DEFAULT_PORT.to_string())
    });

    // Host and port whose key to fetch, from the form or the default button.
    let mut fetch_key: Option<(String, u16)> = None;
    let mut remove_tracker: Option<(String, u16)> = None;
    let mut set_enabled: Option<(String, u16, bool)> = None;

    ui.horizontal(|ui| {
        ui.label("Add:");
        ui.text_edit_singleline(&mut host);
        ui.add(
            egui::TextEdit::singleline(&mut port)
                .desired_width(60.0)
                .hint_text("port"),
        );
        let can = pending.is_none() && !host.is_empty() && port.parse::<u16>().is_ok();
        if ui.add_enabled(can, egui::Button::new("Add")).clicked()
            && let Ok(parsed) = port.parse::<u16>()
        {
            fetch_key = Some((std::mem::take(&mut host), parsed));
        }
    });
    ui.separator();
    if trackers.is_empty() {
        ui.label(egui::RichText::new("No trackers configured.").weak());
    }
    for entry in &trackers {
        match tracker_row(ui, entry) {
            Some(RowAction::SetEnabled(enabled)) => {
                set_enabled = Some((entry.tracker.host.clone(), entry.tracker.port, enabled));
            }
            Some(RowAction::Remove) => {
                remove_tracker = Some((entry.tracker.host.clone(), entry.tracker.port));
            }
            None => {}
        }
    }
    if !trackers.iter().any(|t| is_default_tracker(&t.tracker.host)) {
        ui.add_space(4.0);
        if ui
            .add_enabled(pending.is_none(), egui::Button::new("Add default tracker"))
            .on_hover_text(format!("{DEFAULT_TRACKER}:{TRACKER_DEFAULT_PORT}"))
            .clicked()
        {
            fetch_key = Some((DEFAULT_TRACKER.to_string(), TRACKER_DEFAULT_PORT));
        }
    }

    // The key the server fetched, for the admin to check before it's added.
    if let Some(tracker) = pending {
        let prompt = format!(
            "Add tracker {} to this server? The server fetched this key.",
            tracker.as_string()
        );
        match confirm_tracker_key(ui.ctx(), &tracker, &prompt) {
            Some(true) => {
                conn.clear_admin_pending_tracker();
                let conn = conn.clone();
                tokio::spawn(async move {
                    let _ = conn.admin_add_tracker(tracker).await;
                    let _ = conn.admin_list_trackers().await;
                });
            }
            Some(false) => conn.clear_admin_pending_tracker(),
            None => {}
        }
    }

    // ── Perform queued actions ────────────────────────────────────────────
    if let Some((host_value, port_value)) = fetch_key {
        let conn = conn.clone();
        tokio::spawn(async move {
            let _ = conn.admin_fetch_tracker_key(host_value, port_value).await;
        });
    }
    if let Some((host_value, port_value)) = remove_tracker {
        let conn = conn.clone();
        tokio::spawn(async move {
            let _ = conn.admin_remove_tracker(host_value, port_value).await;
            let _ = conn.admin_list_trackers().await;
        });
    }

    if let Some((host_value, port_value, enabled)) = set_enabled {
        let conn = conn.clone();
        tokio::spawn(async move {
            let _ = conn
                .admin_set_tracker_enabled(host_value, port_value, enabled)
                .await;
            let _ = conn.admin_list_trackers().await;
        });
    }

    ui.data_mut(|d| {
        d.insert_temp(host_id, host);
        d.insert_temp(port_id, port);
    });
}
