// SPDX-License-Identifier: Apache-2.0

//! Trackers tab: add and remove the trackers this server advertises to.
//!
//! Adding works like SSH's first connection to a host: the server fetches the
//! tracker's key, the admin checks it in the same confirmation the client uses
//! for its own trackers, and only then is it saved. From then on the server
//! only advertises to the tracker while its signed server list verifies with
//! that key.

use crate::conn::ConclaveConnection;
use crate::trackerui::{confirm_tracker_key, tracker_key_changed_label};
use conclave_common::{DEFAULT_TRACKER, TRACKER_DEFAULT_PORT, is_default_tracker};

use eframe::egui;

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
        let tracker = &entry.tracker;
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(tracker.as_string()).monospace())
                .on_hover_text(format!(
                    "Key fingerprint (SHA256): {}",
                    tracker.fingerprint()
                ));
            if entry.key_changed {
                tracker_key_changed_label(ui);
            }
            if ui.small_button("Remove").clicked() {
                remove_tracker = Some((tracker.host.clone(), tracker.port));
            }
        });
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

    ui.data_mut(|d| {
        d.insert_temp(host_id, host);
        d.insert_temp(port_id, port);
    });
}
