// SPDX-License-Identifier: Apache-2.0

//! Tracker key confirmation and warnings, shared by the client's own tracker
//! list and a server's admin Trackers tab, so both look and behave the same.

use conclave_common::tracker::TrackerWithKey;

use eframe::egui;

/// Ask a person to confirm a tracker's key before it's trusted, as SSH does for
/// a new host key. Shown as a window over `ctx`; returns `Some(true)` once they
/// accept, `Some(false)` if they cancel, and `None` while they decide.
#[must_use]
pub fn confirm_tracker_key(
    ctx: &egui::Context,
    tracker: &TrackerWithKey,
    prompt: &str,
) -> Option<bool> {
    let mut decision = None;
    egui::Window::new("Confirm Tracker")
        .collapsible(false)
        .resizable(true)
        .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
        .show(ctx, |ui| {
            ui.label(prompt);
            ui.label(
                egui::RichText::new(
                    "Check the key with the tracker's operator. Once added, the tracker \
                     must sign everything with this key, or it won't be used.",
                )
                .weak(),
            );
            ui.separator();
            ui.label(egui::RichText::new("Public Key (SHA256):").strong());
            ui.label(egui::RichText::new(tracker.fingerprint()).monospace());
            ui.label(egui::RichText::new("Public Key (base64):").strong());
            egui::ScrollArea::vertical()
                .id_salt("tracker_key_scroll")
                .max_height(120.0)
                .show(ui, |ui| {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(tracker.key_as_str())
                                .monospace()
                                .size(10.0),
                        )
                        .wrap(),
                    );
                });
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Add").clicked() {
                    decision = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    decision = Some(false);
                }
            });
        });
    decision
}

/// The warning shown beside a tracker whose server list didn't verify with its saved key.
pub fn tracker_key_changed_label(ui: &mut egui::Ui) {
    ui.colored_label(egui::Color32::RED, "⚠ Key changed")
        .on_hover_text(
            "This tracker's server list wasn't signed with the key saved for it, so it isn't being \
             used. It may be an impostor. If the change is expected, remove the tracker \
             and add it again to check the new key.",
        );
}
