// SPDX-License-Identifier: Apache-2.0

use conclave_client::config::{BookmarkEntry, KnownHost, UserAuth};
use conclave_client::conn::{ChatLine, ConclaveConnection, DmBody, FileTransfer, TransferState};
use conclave_client::trackerui::{confirm_tracker_key, tracker_key_changed_label};
use conclave_client::{Client, DiscoveredServer, discover_servers};
use conclave_common::admin::server::MAX_BROADCAST_LEN;
use conclave_common::forum::ForumPost;
use conclave_common::group::{GroupTag, audience};
use conclave_common::group_dm::MAX_GROUP_NAME_BYTES;
use conclave_common::poll::{
    MAX_POLL_OPTION, MAX_POLL_OPTIONS, MAX_POLL_QUESTION, MIN_POLL_OPTIONS, NewPoll, Poll,
    PollDuration,
};
use conclave_common::reaction::{REACTION_PALETTE, ReactionTally, SKIN_TONES, first_emoji};
use conclave_common::server::{
    ChatroomInfo, ConnectedUser, IDLE_TIMEOUT_MINUTES, ServerKey, UserAuthentication,
};
use conclave_common::tracker::{Advertise, Tracker, TrackerWithKey};
use conclave_common::url::{ServerUrl, parse_server_url, without_credentials};
use conclave_common::{
    DEFAULT_TRACKER, SERVER_DEFAULT_PORT, TRACKER_DEFAULT_PORT, is_default_tracker,
};

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use eframe::{Frame, egui};
use jiff::tz::TimeZone;
use jiff::{SignedDuration, Timestamp, ZonedDateTime};
use tracing::{error, info};

mod windows;
use windows::Windows;

/// A per-frame snapshot of one active connection: (window key, display
/// label, still-connected flag, connection handle).
type ConnSnapshot = (String, String, bool, ConclaveConnection);

/// Logical (point) size of the main launcher window, and its intended aspect
/// ratio. The window is fixed and non-resizable; on the first frame
/// [`ConclaveGUI::fit_main_window`] scales this down to fit the monitor while
/// preserving the aspect ratio, so it stays proportional on small displays or
/// where the scale factor is mis-reported (e.g. KDE under X11, where the fixed
/// logical size could otherwise render as a huge window).
pub const MAIN_WINDOW_SIZE: [f32; 2] = [460.0, 200.0];

/// Edge length an avatar is drawn at, and the width anything lining up beneath
/// one is indented by.
#[allow(clippy::cast_precision_loss)]
const AVATAR_EDGE: f32 = conclave_client::avatar::DISPLAY_SIZE as f32;

/// The main window is never allowed to occupy more than this fraction of the
/// monitor in either dimension.
const MAIN_WINDOW_MAX_SCREEN_FRACTION: f32 = 0.9;

/// Look up `host`'s SRV record in the background, storing the resolved host and
/// port in `result` on success. A failed lookup is ignored: the user can still
/// enter a port by hand. Non-async wrapper for an async function.
#[inline]
fn spawn_srv_lookup(
    host: String,
    result: Arc<RwLock<Option<(String, u16)>>>,
    pending: Arc<AtomicBool>,
) {
    pending.store(true, Ordering::SeqCst);
    tokio::spawn(async move {
        if let Ok(found) = conclave_client::lookup_srv_record(&host).await
            && let Ok(mut slot) = result.write()
        {
            *slot = Some(found);
        }
        pending.store(false, Ordering::SeqCst);
    });
}

fn do_start_discovery(
    servers_arc: Arc<RwLock<HashSet<DiscoveredServer>>>,
    running_arc: Arc<AtomicBool>,
    error_arc: Arc<RwLock<Option<String>>>,
) {
    if running_arc.load(Ordering::SeqCst) {
        return;
    }

    running_arc.store(true, Ordering::SeqCst);
    if let Ok(mut servers) = servers_arc.write() {
        servers.clear();
    }
    if let Ok(mut err) = error_arc.write() {
        *err = None;
    }

    std::thread::spawn(move || {
        match discover_servers() {
            Ok(found) => {
                if let Ok(mut servers) = servers_arc.write() {
                    servers.extend(found);
                } else {
                    error!("Failed to write mDNS discovered servers");
                }
            }
            Err(e) => {
                if let Ok(mut err) = error_arc.write() {
                    err.replace(e.to_string());
                } else {
                    error!("Failed to write mDNS error state");
                }
            }
        }
        running_arc.store(false, Ordering::SeqCst);
    });
}

/// A UTC timestamp from the server, in the user's local time zone for display.
/// Timestamps stay UTC everywhere else (wire and database); only the GUI
/// converts, at the last moment.
fn local_time(ts: Timestamp) -> ZonedDateTime {
    ts.to_zoned_datetime(TimeZone::system())
}

/// A timestamp's Swatch Internet Time, shown beside the local clock time so
/// people in different time zones share one reference. Hovering explains it.
fn beat_label(ui: &mut egui::Ui, ts: Timestamp) -> egui::Response {
    ui.label(
        egui::RichText::new(conclave_beat::Beat::from(ts).to_string())
            .weak()
            .monospace(),
    )
    .on_hover_text("Swatch Internet Time")
}

fn format_uptime(d: SignedDuration) -> String {
    let secs = d.as_secs().max(0);
    let hours = secs / 3600;
    let mins = (secs / 60) % 60;
    let secs = secs % 60;
    if hours > 0 {
        format!("{hours}h {mins}m")
    } else if mins > 0 {
        format!("{mins}m {secs}s")
    } else {
        format!("{secs}s")
    }
}

/// A discovered server's name, prefixed with a padlock when the server doesn't allow
/// anonymous guests, so the account requirement is visible before connecting.
#[inline]
fn server_list_name(name: &str, anonymous_allowed: bool) -> String {
    if anonymous_allowed {
        name.to_string()
    } else {
        format!("{LOCKED_SERVER_PREFIX}{name}")
    }
}

/// The connected-user count for a server listing: `connected / max` when the
/// server caps concurrent connections, and the bare count when it does not
/// (`u16::MAX` is the advertisement's "no limit" sentinel).
#[inline]
fn server_list_users(connected: u16, max_users: u16) -> String {
    if max_users == u16::MAX {
        connected.to_string()
    } else {
        format!("{connected} / {max_users}")
    }
}

/// Hover text explaining the padlock shown by [`server_list_name`].
const LOCKED_SERVER_HINT: &str = "This server does not allow anonymous users — a username and \
     password are required.";

/// The glyphs the interface draws in place of words, in one place because the
/// fonts the client ships with cover far fewer of them than they appear to: an
/// emoji egui cannot draw becomes an empty box, silently. Every one of these is
/// held to what the bundled fonts can actually render by `ui_glyphs_render`.
mod glyph {
    /// Something an account, a group or a key gates.
    pub const KEYED: &str = "🗝";
    /// A signature that checks out.
    pub const SIGNED: &str = "🖊";
    /// A signature that does not, and anything else cancelled or refused.
    pub const CROSS: &str = "❌";
    /// Adding one more of something.
    pub const PLUS: &str = "➕";
    /// Throwing something away.
    pub const BIN: &str = "🗑";
    /// A poll.
    pub const POLL: &str = "▣";
    /// A button that opens a menu.
    pub const MENU: &str = "▾";
    /// Someone talking in voice.
    pub const SPEAKING: &str = "🔊";
    /// Someone in voice, not talking.
    pub const IN_VOICE: &str = "🎙";
    /// A muted microphone.
    pub const MUTED: &str = "🔇";
}

/// The voice section of a chatroom window: who is in the room's voice (lit while
/// talking), and buttons to join, mute and leave.
fn voice_panel(ui: &mut egui::Ui, conn: &ConclaveConnection, room: u16) {
    let speaking_color = egui::Color32::from_rgb(0x3c, 0xb3, 0x71);
    let in_voice = conn.voice_room() == Some(room);

    ui.heading("Voice");
    ui.separator();
    let participants = conn.voice_participants(room);
    if in_voice {
        let (muted, speaking) = conn
            .with_voice(|voice| (voice.muted(), voice.self_speaking()))
            .unwrap_or_default();
        let (icon, color) = if muted {
            (glyph::MUTED, None)
        } else if speaking {
            (glyph::SPEAKING, Some(speaking_color))
        } else {
            (glyph::IN_VOICE, None)
        };
        let mut text = egui::RichText::new(format!("{icon} You"));
        if let Some(color) = color {
            text = text.color(color);
        }
        ui.label(text);
    }
    for participant in &participants {
        let speaking = conn
            .with_voice(|voice| voice.speaking(participant.id))
            .unwrap_or(false);
        let text = if speaking {
            egui::RichText::new(format!("{} {}", glyph::SPEAKING, participant.display_name))
                .color(speaking_color)
        } else {
            egui::RichText::new(format!("{} {}", glyph::IN_VOICE, participant.display_name))
        };
        ui.label(text);
    }
    if !in_voice && participants.is_empty() {
        ui.label(egui::RichText::new("Nobody is talking").weak());
    }

    ui.add_space(4.0);
    ui.horizontal_wrapped(|ui| {
        if in_voice {
            let muted = conn.voice_muted();
            let label = if muted { "Unmute" } else { "Mute" };
            if ui.button(label).clicked() {
                conn.set_voice_muted(!muted);
            }
            if ui.button("Leave voice").clicked() {
                let conn = conn.clone();
                tokio::spawn(async move {
                    let _ = conn.voice_leave().await;
                });
            }
        } else {
            let elsewhere = conn.voice_room().is_some();
            let button = ui.button("Join voice");
            let button = if elsewhere {
                button.on_hover_text("Leaves the voice of the other room you're in")
            } else {
                button
            };
            if button.clicked() {
                let conn = conn.clone();
                tokio::spawn(async move {
                    let _ = conn.voice_join(room).await;
                });
            }
        }
    });

    if let Some(notice) = conn.voice_notice() {
        ui.horizontal_wrapped(|ui| {
            ui.label(
                egui::RichText::new(notice)
                    .small()
                    .color(ui.visuals().warn_fg_color),
            );
            if ui
                .small_button(glyph::CROSS)
                .on_hover_text("Dismiss")
                .clicked()
            {
                conn.clear_voice_notice();
            }
        });
    }

    // Keep the speaking indicators current.
    if in_voice || !participants.is_empty() {
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(100));
    }
}

/// Name the colour emoji font is installed under.
const COLOUR_EMOJI_FONT_NAME: &str = "Noto-COLRv1";

/// Noto Color Emoji in its vector (`COLRv1`) form, under the SIL Open Font
/// License (see `fonts/Noto-COLRv1-OFL.txt`). Vector rather than the bitmap
/// form because it is half the size and stays sharp at any scale.
const COLOUR_EMOJI_FONT: &[u8] = include_bytes!("../fonts/Noto-COLRv1.ttf");

/// Font family for text that is an emoji and nothing else: a reaction, a
/// button in the picker. The colour emoji font comes first in it.
///
/// Elsewhere it cannot: a font is chosen by the first character of a
/// sequence, so a keycap (1️⃣) goes to whichever font has the digit, and in
/// running text that has to be the text font. Where nothing but an emoji is
/// drawn there is no text to protect, and the keycap gets its picture.
const EMOJI_FAMILY: &str = "emoji";

/// [`EMOJI_FAMILY`], as a family to draw with.
fn emoji_family() -> egui::FontFamily {
    egui::FontFamily::Name(EMOJI_FAMILY.into())
}

/// An emoji as a label, drawn from [`EMOJI_FAMILY`].
fn emoji_text(emoji: &str) -> egui::RichText {
    egui::RichText::new(emoji).family(emoji_family())
}

/// Install the fonts the client draws with: egui's own, with the colour emoji
/// font slotted in straight after the fonts that carry the text, plus
/// [`EMOJI_FAMILY`].
///
/// After the text fonts, because the emoji font also covers the digits, `#`
/// and `*` (for keycaps) and those have to stay text.
///
/// egui's monochrome emoji fonts are not installed: the colour font draws
/// every emoji they did. What they also caught was a scatter of arrows and
/// shapes that are not emoji (▾, ▼), and the monospace font has most of
/// those, so it is the last thing the proportional family falls back on.
fn install_fonts(ctx: &egui::Context) {
    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        COLOUR_EMOJI_FONT_NAME.to_owned(),
        Arc::new(egui::FontData::from_static(COLOUR_EMOJI_FONT)),
    );
    for family in fonts.families.values_mut() {
        let after_text = family
            .iter()
            .position(|name| name == "egui-icons")
            .unwrap_or(family.len());
        family.insert(after_text, COLOUR_EMOJI_FONT_NAME.to_owned());
    }
    if let Some(proportional) = fonts.families.get_mut(&egui::FontFamily::Proportional) {
        proportional.push("Hack".to_owned());
    }
    let emoji_first = std::iter::once(COLOUR_EMOJI_FONT_NAME.to_owned())
        .chain(
            fonts
                .families
                .get(&egui::FontFamily::Proportional)
                .into_iter()
                .flatten()
                .filter(|name| *name != COLOUR_EMOJI_FONT_NAME)
                .cloned(),
        )
        .collect();
    fonts.families.insert(emoji_family(), emoji_first);
    ctx.set_fonts(fonts);
}

/// Mark shown before the name of a server that requires an account.
const LOCKED_SERVER_PREFIX: &str = "🗝 ";

/// Mark shown before the name of a chatroom or forum topic a group gates,
/// the same mark [`server_list_name`] puts on a server that admits no guests.
const RESTRICTED_PREFIX: &str = "🗝 ";

/// A room or topic name as a list shows it: padlocked when a group restricts
/// it, plain when everyone on the server can read it. An unmarked name is the
/// signal that there is nothing to restrict.
fn restricted_name(name: &str, restricted_to: &[GroupTag]) -> String {
    if restricted_to.is_empty() {
        name.to_string()
    } else {
        format!("{RESTRICTED_PREFIX}{name}")
    }
}

/// The colour a group is drawn in: its own, or the theme's weak text when it
/// has none.
fn group_color(ui: &egui::Ui, group: &GroupTag) -> egui::Color32 {
    group.color.map_or_else(
        || ui.visuals().weak_text_color(),
        |[r, g, b]| egui::Color32::from_rgb(r, g, b),
    )
}

/// Chips naming the groups a room or topic is restricted to, each tinted with
/// its group's own colour — the colour that already tints its members' names,
/// so one colour means one group wherever it is seen. The names are spelled out
/// beside the colour, which a legend-less tint alone could not say, and which a
/// reader who cannot tell the colours apart still gets.
///
/// Draws nothing when nothing is restricted.
fn group_chips(ui: &mut egui::Ui, restricted_to: &[GroupTag]) {
    for group in restricted_to {
        let color = group_color(ui, group);
        egui::Frame::new()
            .fill(color.gamma_multiply(0.20))
            .stroke(egui::Stroke::new(1.0, color))
            .corner_radius(6)
            .inner_margin(egui::Margin::symmetric(5, 1))
            .show(ui, |ui| {
                ui.label(egui::RichText::new(&group.name).small().color(color));
            });
    }
}

/// A line saying who can read what is written here, for wherever something is
/// about to be posted. The open case is spelled out rather than left to the
/// absence of a padlock: a room being more public than it looks is the mistake
/// worth preventing.
fn audience_line(ui: &mut egui::Ui, restricted_to: &[GroupTag]) {
    ui.horizontal_wrapped(|ui| {
        if restricted_to.is_empty() {
            ui.label(
                egui::RichText::new("🌐 Visible to everyone on this server")
                    .small()
                    .weak(),
            );
        } else {
            ui.label(
                egui::RichText::new(format!("{} Visible only to", glyph::KEYED))
                    .small()
                    .weak(),
            );
            group_chips(ui, restricted_to);
        }
    });
}

/// The groups gating `topic`, or nothing when the topic is unknown — which
/// reads as open, the same as a topic nobody restricted.
fn gating_for(topics: &[conclave_common::forum::ForumTopic], topic: u32) -> &[GroupTag] {
    topics
        .iter()
        .find(|t| t.id == topic)
        .map_or(&[], |t| t.restricted_to.as_slice())
}

/// Whether a user counts as idle (inactive for longer than the timeout), in
/// which case their name is shown dulled.
#[inline]
fn is_idle(idle: SignedDuration) -> bool {
    idle >= IDLE_TIMEOUT_MINUTES
}

/// Save a downloaded file under a `conclave-downloads` folder in the current
/// directory, returning the path written.
fn save_download(name: &str, data: &[u8]) -> std::io::Result<std::path::PathBuf> {
    let dir = std::env::current_dir()
        .unwrap_or_default()
        .join("conclave-downloads");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(name);
    std::fs::write(&path, data)?;
    Ok(path)
}

/// Toggleable List/Download checkboxes for one principal in the ACL grid.
/// Returns whether anything changed.
fn acl_row(
    ui: &mut egui::Ui,
    label: &str,
    perms: &mut Vec<conclave_common::files::FilePermission>,
) {
    ui.label(label);
    for perm in conclave_common::files::FilePermission::ALL {
        let mut has = perms.contains(&perm);
        if ui.checkbox(&mut has, "").changed() {
            if has {
                perms.push(perm);
            } else {
                perms.retain(|held| *held != perm);
            }
        }
    }
}

/// Collapsible upload panel. Reads a local file and uploads it to a destination
/// folder on the server (which enforces the Write permission).
fn file_upload_panel(ui: &mut egui::Ui, conn: &ConclaveConnection, key: &str, path: &str) {
    let local_id = egui::Id::unique(format!("file_upload_local:{key}"));
    let dest_id = egui::Id::unique(format!("file_upload_dest:{key}"));
    let dest_seed_id = egui::Id::unique(format!("file_upload_dest_seed:{key}"));

    // Default the destination to the folder currently open; reseed on navigation.
    let seeded: String = ui.data(|d| d.get_temp(dest_seed_id).unwrap_or_default());
    if seeded != path {
        ui.data_mut(|d| {
            d.insert_temp(dest_id, path.to_string());
            d.insert_temp(dest_seed_id, path.to_string());
        });
    }
    let mut local: String = ui.data(|d| d.get_temp(local_id).unwrap_or_default());
    let mut dest: String = ui.data(|d| d.get_temp(dest_id).unwrap_or_default());

    ui.collapsing("Upload", |ui| {
        egui::Grid::new(format!("upload_grid:{key}"))
            .num_columns(2)
            .show(ui, |ui| {
                ui.label("Local file:");
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(&mut local);
                    if ui.button("Browse…").clicked()
                        && let Some(picked) = rfd::FileDialog::new().pick_file()
                    {
                        local = picked.display().to_string();
                    }
                });
                ui.end_row();
                ui.label("Destination folder:");
                ui.text_edit_singleline(&mut dest);
                ui.end_row();
            });

        if ui
            .add_enabled(!local.trim().is_empty(), egui::Button::new("⬆ Upload"))
            .on_hover_text("Upload the selected file")
            .clicked()
        {
            match std::fs::read(local.trim()) {
                Ok(data) => {
                    let name = std::path::Path::new(local.trim()).file_name().map_or_else(
                        || "upload".to_string(),
                        |n| n.to_string_lossy().into_owned(),
                    );
                    let target = if dest.trim().is_empty() {
                        name
                    } else {
                        format!("{}/{name}", dest.trim().trim_matches('/'))
                    };
                    let c = conn.clone();
                    tokio::spawn(async move {
                        let _ = c.upload_file(target, data).await;
                    });
                }
                Err(e) => {
                    conn.set_file_notice(format!("Cannot read {}: {e}", local.trim()));
                }
            }
        }

        if let Some(notice) = conn.file_notice() {
            ui.label(egui::RichText::new(notice).weak());
        }
    });

    ui.data_mut(|d| {
        d.insert_temp(local_id, local);
        d.insert_temp(dest_id, dest);
    });
}

/// Admin sub-panel to view and edit the ACL of the current shared directory.
fn file_acl_editor(ui: &mut egui::Ui, conn: &ConclaveConnection, key: &str, path: &str) {
    use conclave_common::files::DirAcl;

    let edit_id = egui::Id::unique(format!("file_acl_edit:{key}"));
    let seeded_id = egui::Id::unique(format!("file_acl_seeded:{key}"));

    ui.collapsing("Permissions (admin)", |ui| {
        if ui.button("Load / refresh").clicked() {
            let c = conn.clone();
            let p = path.to_string();
            tokio::spawn(async move {
                let _ = c.admin_list_groups().await;
                let _ = c.admin_get_file_acl(p).await;
            });
            // A sentinel that no real path equals, forcing the reply to reseed.
            ui.data_mut(|d| d.insert_temp(seeded_id, "\u{0}".to_string()));
        }

        // Seed the editor when the ACL for this path arrives.
        let seeded: String = ui.data(|d| d.get_temp(seeded_id).unwrap_or_default());
        if seeded != path
            && let Some((loaded_path, acl)) = conn.file_acl()
            && loaded_path == path
        {
            ui.data_mut(|d| {
                d.insert_temp(edit_id, acl);
                d.insert_temp(seeded_id, path.to_string());
            });
        }

        let current_seed: String = ui.data(|d| d.get_temp(seeded_id).unwrap_or_default());
        let Some(mut acl): Option<DirAcl> = ui.data(|d| d.get_temp(edit_id)) else {
            ui.label(egui::RichText::new("Load to view or edit permissions.").weak());
            return;
        };
        if current_seed != path {
            ui.label(egui::RichText::new("Load to view or edit permissions.").weak());
            return;
        }

        egui::Grid::new(format!("acl_grid:{key}"))
            .num_columns(1 + conclave_common::files::FilePermission::ALL.len())
            .spacing([10.0, 4.0])
            .show(ui, |ui| {
                ui.label(egui::RichText::new("Principal").strong());
                for perm in conclave_common::files::FilePermission::ALL {
                    ui.label(egui::RichText::new(perm.label()).strong());
                }
                ui.end_row();

                acl_row(ui, "guests (anyone)", &mut acl.guests);
                ui.end_row();

                for group in conn.admin_groups() {
                    let perms = acl.groups.entry(group.name.clone()).or_default();
                    acl_row(ui, &group.name, perms);
                    ui.end_row();
                }
            });
        // Keep the stored ACL tidy: drop groups with no permissions.
        acl.groups.retain(|_, perms| !perms.is_empty());

        if ui.button("Save").clicked() {
            let c = conn.clone();
            let p = path.to_string();
            let to_save = acl.clone();
            tokio::spawn(async move {
                let _ = c.admin_set_file_acl(p, to_save).await;
            });
        }

        ui.data_mut(|d| d.insert_temp(edit_id, acl));
    });
}

/// A human-readable byte size.
fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "KiB", "MiB", "GiB", "TiB", "XiB"];

    #[allow(clippy::cast_precision_loss)]
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{size:.1} {}", UNITS[unit])
    }
}

/// Render one file transfer within a direct-message conversation: what the file
/// is, how far it has got, and whatever it is waiting for the user to decide.
fn dm_file_entry(ui: &mut egui::Ui, conn: &ConclaveConnection, who: &str, transfer: &FileTransfer) {
    ui.label(egui::RichText::new(format!("{who}:")).strong());
    ui.label(format!(
        "📎 {} ({})",
        transfer.name,
        human_size(transfer.size)
    ));

    let key = transfer.key;
    match &transfer.state {
        TransferState::Offered if transfer.outgoing => {
            ui.label(egui::RichText::new("offered — awaiting a reply").weak());
            if ui.small_button("Cancel").clicked() {
                let c = conn.clone();
                tokio::spawn(async move {
                    let _ = c.cancel_file(key).await;
                });
            }
        }
        TransferState::Offered => {
            // Choosing the destination up front means the file is written as
            // soon as it arrives, with no second prompt.
            if ui.small_button("Accept").clicked()
                && let Some(destination) = rfd::FileDialog::new()
                    .set_file_name(&transfer.name)
                    .save_file()
            {
                let c = conn.clone();
                tokio::spawn(async move {
                    let _ = c.accept_file(key, destination).await;
                });
            }
            if ui.small_button("Decline").clicked() {
                let c = conn.clone();
                tokio::spawn(async move {
                    let _ = c.decline_file(key).await;
                });
            }
        }
        TransferState::Transferring => {
            ui.add(
                egui::ProgressBar::new(transfer.fraction())
                    .desired_width(120.0)
                    .show_percentage(),
            );
            if ui.small_button("Cancel").clicked() {
                let c = conn.clone();
                tokio::spawn(async move {
                    let _ = c.cancel_file(key).await;
                });
            }
        }
        TransferState::Complete => {
            let done = if transfer.outgoing {
                "sent".to_string()
            } else {
                transfer.path.as_ref().map_or_else(
                    || "received".to_string(),
                    |path| format!("saved to {}", path.display()),
                )
            };
            ui.label(egui::RichText::new(done).color(egui::Color32::from_rgb(0x33, 0xaa, 0x33)));
        }
        TransferState::Declined => {
            let text = if transfer.outgoing {
                "declined".to_string()
            } else {
                "you declined this file".to_string()
            };
            ui.label(egui::RichText::new(text).color(egui::Color32::from_rgb(0xcc, 0x88, 0x00)));
        }
        TransferState::Failed(reason) => {
            ui.label(
                egui::RichText::new(format!("failed — {reason}"))
                    .color(egui::Color32::from_rgb(0xcc, 0x44, 0x44)),
            );
        }
    }
}

/// The base name colour for a user: the mix of their groups' colours, falling
/// back to red for administrators with no colour of their own.
fn base_name_color(user: &ConnectedUser) -> Option<egui::Color32> {
    user.color
        .map(|[r, g, b]| egui::Color32::from_rgb(r, g, b))
        .or_else(|| user.admin.then_some(egui::Color32::RED))
}

/// A muted version of a colour: shifted toward its own grey so an idle user's
/// name dims without becoming a flat grey.
fn dull(color: egui::Color32) -> egui::Color32 {
    let (r, g, b) = (
        u16::from(color.r()),
        u16::from(color.g()),
        u16::from(color.b()),
    );
    let lum = (r * 3 + g * 6 + b) / 10; // approximate luminance
    // 40% of the original colour, 60% of its luminance grey.
    let mix = |c: u16| u8::try_from((c * 2 + lum * 3) / 5).unwrap_or(u8::MAX);
    egui::Color32::from_rgb(mix(r), mix(g), mix(b))
}

/// Style a name with its colour and idle state: idle colours are dulled, and an
/// idle user with no colour is greyed.
fn styled_name(text: &str, color: Option<egui::Color32>, idle: bool) -> egui::RichText {
    let text = egui::RichText::new(text);
    match (color, idle) {
        (Some(c), true) => text.color(dull(c)),
        (Some(c), false) => text.color(c),
        (None, true) => text.color(egui::Color32::GRAY),
        (None, false) => text,
    }
}

/// Decode an avatar PNG into an egui texture, caching it in the context's data
/// store keyed by content hash so each distinct avatar is decoded and uploaded
/// only once. Returns `None` if the bytes cannot be decoded.
fn avatar_texture(ctx: &egui::Context, png: &[u8]) -> Option<egui::TextureHandle> {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    png.hash(&mut hasher);
    let hash = hasher.finish();
    let id = egui::Id::unique(("avatar_tex", hash));

    if let Some(texture) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return Some(texture);
    }

    let (rgba, edge) = conclave_client::avatar::decode_rgba(png).ok()?;
    let image = egui::ColorImage::from_rgba_unmultiplied([edge, edge], &rgba);
    let texture = ctx.load_texture(
        format!("avatar_{hash:x}"),
        image,
        egui::TextureOptions::LINEAR,
    );
    ctx.data_mut(|d| d.insert_temp(id, texture.clone()));
    Some(texture)
}

/// Decode a banner PNG into an egui texture, caching it by content hash (like
/// [`avatar_texture`] but for non-square images).
fn banner_texture(ctx: &egui::Context, png: &[u8]) -> Option<egui::TextureHandle> {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    png.hash(&mut hasher);
    let hash = hasher.finish();
    let id = egui::Id::unique(("banner_tex", hash));

    if let Some(texture) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(id)) {
        return Some(texture);
    }

    let (rgba, width, height) = conclave_client::avatar::decode_rgba_dims(png).ok()?;
    let image = egui::ColorImage::from_rgba_unmultiplied([width, height], &rgba);
    let texture = ctx.load_texture(
        format!("banner_{hash:x}"),
        image,
        egui::TextureOptions::LINEAR,
    );
    ctx.data_mut(|d| d.insert_temp(id, texture.clone()));
    Some(texture)
}

/// Draw the active server's banner across the top of the main window. Banners
/// are a fixed 512×128 (4:1) image, shown filling the window width at that ratio
/// — so it is never distorted and is consistent across servers. With no banner,
/// a plain "Conclave" placeholder is shown instead.
fn render_banner(ui: &mut egui::Ui, banner: Option<&[u8]>) {
    if let Some(bytes) = banner
        && let Some(texture) = banner_texture(ui.ctx(), bytes)
    {
        // Height follows the banner's fixed aspect ratio, so filling the width
        // scales it proportionally (no distortion).
        let aspect =
            f32::from(u16::try_from(conclave_client::avatar::BANNER_HEIGHT).unwrap_or(128))
                / f32::from(u16::try_from(conclave_client::avatar::BANNER_WIDTH).unwrap_or(512));
        let width = ui.available_width();
        ui.vertical_centered(|ui| {
            ui.add(egui::Image::new(&texture).fit_to_exact_size(egui::vec2(width, width * aspect)));
        });
    } else {
        ui.vertical_centered(|ui| {
            ui.add_space(12.0);
            ui.label(egui::RichText::new("Conclave").size(48.0).weak());
            ui.add_space(12.0);
        });
    }
}

/// Record `key` as the active server when its viewport currently has focus, so
/// the root window can show that server's banner.
fn note_active_server(active: &RwLock<Option<String>>, ctx: &egui::Context, key: &str) {
    if ctx.input(|i| i.viewport().focused) != Some(true) {
        return;
    }
    let already = active.read().is_ok_and(|a| a.as_deref() == Some(key));
    if !already && let Ok(mut a) = active.write() {
        *a = Some(key.to_string());
    }
}

/// Draw a user's avatar at the standard display size. Users without an avatar
/// (or whose avatar fails to decode) get nothing, so their row keeps its natural
/// text height rather than being padded to the avatar size. Idle users' avatars
/// are dimmed to match their dulled name.
fn show_avatar(ui: &mut egui::Ui, avatar: Option<&[u8]>, idle: bool) {
    let edge = AVATAR_EDGE;
    if let Some(bytes) = avatar
        && let Some(texture) = avatar_texture(ui.ctx(), bytes)
    {
        // A grey tint multiplies the image toward darkness, dimming it the way
        // `dull` dims a name.
        let tint = if idle {
            egui::Color32::from_gray(128)
        } else {
            egui::Color32::WHITE
        };
        ui.add(
            egui::Image::new(&texture)
                .fit_to_exact_size(egui::vec2(edge, edge))
                .tint(tint),
        );
    }
}

/// Grab the current clipboard image and normalise it to a canonical avatar PNG.
fn load_clipboard_avatar() -> anyhow::Result<Vec<u8>> {
    let mut clipboard = arboard::Clipboard::new()?;
    let image = clipboard.get_image()?;
    let width = u32::try_from(image.width)?;
    let height = u32::try_from(image.height)?;
    conclave_client::avatar::normalize_rgba(image.bytes.as_ref(), width, height)
}

/// Prompt for an image file and normalise it to a canonical avatar PNG. Returns
/// `Ok(None)` when the user cancels the dialog.
fn load_file_avatar() -> anyhow::Result<Option<Vec<u8>>> {
    let Some(path) = rfd::FileDialog::new()
        .add_filter("Images", &["png", "jpg", "jpeg"])
        .pick_file()
    else {
        return Ok(None);
    };
    let data = std::fs::read(path)?;
    Ok(Some(conclave_client::avatar::normalize_encoded(&data)?))
}

/// Persist the avatar to the config off the UI thread, recording any error.
fn spawn_set_avatar(
    client: &Arc<Client>,
    pending: &Arc<AtomicBool>,
    error: &Arc<RwLock<Option<String>>>,
    avatar: Option<Vec<u8>>,
) {
    let client = client.clone();
    let pending = pending.clone();
    let error = error.clone();
    pending.store(true, Ordering::SeqCst);
    tokio::spawn(async move {
        if let Err(e) = client.set_avatar(avatar).await
            && let Ok(mut err) = error.write()
        {
            *err = Some(e.to_string());
        }
        pending.store(false, Ordering::SeqCst);
    });
}

/// Describe another user's timezone relative to the viewing user's, in whole
/// hours. Both are the hours-east-of-GMT the two users shared with the server
/// (the viewer's `ours`, the other user's `theirs`); the server's own timezone
/// is never involved. `None` for either means it was not shared.
#[inline]
fn timezone_offset_text(theirs: Option<i16>, ours: Option<i16>) -> String {
    let Some(theirs) = theirs else {
        return "Timezone: not shared".to_string();
    };

    let Some(ours) = ours else {
        // We don't know our own timezone, so show the other user's absolute
        // offset from GMT instead of a difference.
        return match theirs.cmp(&0) {
            std::cmp::Ordering::Greater => format!("Timezone: GMT+{theirs}"),
            std::cmp::Ordering::Less => format!("Timezone: GMT{theirs}"),
            std::cmp::Ordering::Equal => "Timezone: GMT".to_string(),
        };
    };

    let diff = theirs - ours;
    match diff.cmp(&0) {
        std::cmp::Ordering::Greater => format!("Timezone: {diff}h ahead of you"),
        std::cmp::Ordering::Less => format!("Timezone: {}h behind you", diff.abs()),
        std::cmp::Ordering::Equal => "Timezone: same as yours".to_string(),
    }
}

/// Flatten a description → URL map into an ordered list of pairs for editing.
/// Editing keys in place is impossible with a map, so the GUI works on a `Vec`
/// and converts back on save with [`pairs_to_map`].
fn map_to_pairs(map: &BTreeMap<String, String>) -> Vec<(String, String)> {
    map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
}

/// Collapse edited pairs back into a map, dropping entries whose description is
/// blank (a partially-filled or just-added row).
fn pairs_to_map(pairs: &[(String, String)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .filter(|(desc, _)| !desc.trim().is_empty())
        .map(|(desc, url)| (desc.trim().to_string(), url.trim().to_string()))
        .collect()
}

/// Render an editor for a list of description/URL pairs. Rows can be edited,
/// removed, or appended; the caller persists the result. Returns `true` if any
/// row changed this frame (edit, add, or delete).
fn urls_editor(ui: &mut egui::Ui, id_salt: &str, pairs: &mut Vec<(String, String)>) -> bool {
    let mut changed = false;
    let mut remove: Option<usize> = None;
    for (i, (desc, url)) in pairs.iter_mut().enumerate() {
        ui.horizontal(|ui| {
            changed |= ui
                .add(
                    egui::TextEdit::singleline(desc)
                        .id_salt(format!("{id_salt}_desc_{i}"))
                        .hint_text("Description")
                        .desired_width(120.0),
                )
                .changed();
            changed |= ui
                .add(
                    egui::TextEdit::singleline(url)
                        .id_salt(format!("{id_salt}_url_{i}"))
                        .hint_text("https://…")
                        .desired_width(220.0),
                )
                .changed();
            if ui
                .small_button(glyph::BIN)
                .on_hover_text("Remove link")
                .clicked()
            {
                remove = Some(i);
            }
        });
    }
    if let Some(i) = remove {
        pairs.remove(i);
        changed = true;
    }
    if ui.button(format!("{} Add link", glyph::PLUS)).clicked() {
        pairs.push((String::new(), String::new()));
        changed = true;
    }
    changed
}

/// Render a read-only view of another user's profile text and links, used in the
/// user-details panel. Links are shown as clickable hyperlinks.
fn profile_view(ui: &mut egui::Ui, profile: &str, urls: &BTreeMap<String, String>) {
    if !profile.trim().is_empty() {
        ui.add_space(4.0);
        ui.label(egui::RichText::new("Profile").strong());
        ui.label(profile);
    }
    if !urls.is_empty() {
        ui.add_space(4.0);
        ui.label(egui::RichText::new("Links").strong());
        for (desc, url) in urls {
            ui.horizontal(|ui| {
                ui.label(format!("{desc}:"));
                ui.hyperlink(url);
            });
        }
    }
}

/// Connect to a server in the background. On success the connection is registered
/// in `active_connections`; roster and server-info updates then arrive as pushes
/// from the server rather than by polling. When `clear_on_success` is provided,
/// that pending-server slot is cleared once the connection succeeds (used to
/// dismiss the login window).
#[allow(clippy::too_many_arguments)]
fn spawn_connect(
    client: Arc<Client>,
    active_connections: Arc<RwLock<Vec<ConclaveConnection>>>,
    connect_pending: Arc<AtomicBool>,
    connect_error: Arc<RwLock<Option<String>>>,
    clear_on_success: Option<Arc<RwLock<Option<PendingServer>>>>,
    host: String,
    port: u16,
    share_time: bool,
    display_name: String,
    auth: Option<UserAuthentication>,
    key: Option<ServerKey>,
    avatar: Option<Vec<u8>>,
    profile: String,
    urls: BTreeMap<String, String>,
) {
    connect_pending.store(true, Ordering::SeqCst);
    if let Ok(mut e) = connect_error.write() {
        *e = None;
    }

    tokio::spawn(async move {
        match client
            .connect(
                &host,
                port,
                share_time,
                display_name,
                auth,
                key,
                avatar,
                profile,
                urls,
            )
            .await
        {
            Ok(conn) => {
                // The server pushes roster and server-info updates as they happen
                // (on connect/disconnect and on admin edits), so the client does
                // not poll for them.
                if let Ok(mut conns) = active_connections.write() {
                    conns.push(conn);
                }
                if let Some(p) = clear_on_success
                    && let Ok(mut g) = p.write()
                {
                    *g = None;
                }
            }
            Err(e) => {
                if let Ok(mut err) = connect_error.write() {
                    *err = Some(e.to_string());
                }
            }
        }
        connect_pending.store(false, Ordering::SeqCst);
    });
}

/// An action requested while rendering the forum post tree, applied after the
/// tree is drawn (so the borrow of the post list has ended).
enum ForumAction {
    /// Reply to the given post id.
    Reply(u32),
    /// Delete the given post id (administrators only).
    Delete(u32),
    /// Put an emoji on the given post, or take it back.
    React(u32, ReactionClick),
}

/// What a click on a reaction row asked for: an emoji, and which way it goes.
#[derive(Clone, Debug)]
struct ReactionClick {
    /// The emoji clicked.
    emoji: String,
    /// Whether to add the reaction or take it back.
    add: bool,
}

/// Draw the reactions on a forum post, with the picker at the end.
fn reaction_row(ui: &mut egui::Ui, tallies: &[ReactionTally]) -> Option<ReactionClick> {
    reaction_row_sized(ui, tallies, false)
}

/// Draw the reactions under a chat message: the same row, in the small style,
/// so a line that has been reacted to does not tower over one that has not.
fn compact_reaction_row(ui: &mut egui::Ui, tallies: &[ReactionTally]) -> Option<ReactionClick> {
    reaction_row_sized(ui, tallies, true)
}

/// Draw the reactions on one message or post, with the picker at the end.
///
/// Returns what was clicked, for the caller to send once whatever was being
/// rendered is no longer borrowed. A reaction the reader already made is drawn
/// pressed, and clicking it takes it back. The palette itself is full size
/// either way: the emoji in it have to be picked out at a glance.
fn reaction_row_sized(
    ui: &mut egui::Ui,
    tallies: &[ReactionTally],
    small: bool,
) -> Option<ReactionClick> {
    let mut clicked: Option<ReactionClick> = None;

    for tally in tallies {
        let (emoji, count) = (
            emoji_text(&tally.emoji),
            egui::RichText::new(tally.count().to_string()),
        );
        let label = if small {
            (emoji.small(), count.small())
        } else {
            (emoji, count)
        };
        if ui
            .selectable_label(tally.mine, label)
            .on_hover_text(tally.who_line())
            .clicked()
        {
            clicked = Some(ReactionClick {
                emoji: tally.emoji.clone(),
                // Your own reaction comes off; anybody else's, you join.
                add: !tally.mine,
            });
        }
    }

    let mine_already = |emoji: &str| tallies.iter().any(|t| t.emoji == emoji && t.mine);
    let picker = |ui: &mut egui::Ui, clicked: &mut Option<ReactionClick>| {
        ui.set_max_width(300.0);

        let tone = skin_tone_picker(ui);
        ui.separator();

        ui.horizontal_wrapped(|ui| {
            for entry in REACTION_PALETTE {
                let emoji = entry.in_tone(tone);
                let mine = mine_already(&emoji);
                if ui
                    .selectable_label(mine, emoji_text(&emoji).size(20.0))
                    .on_hover_text(entry.meaning)
                    .clicked()
                {
                    *clicked = Some(ReactionClick { emoji, add: !mine });
                }
            }
        });

        // The palette is a shortcut, not the limit: anything the protocol
        // accepts can be typed or pasted here (on a Mac, ⌃⌘Space) — flags,
        // keycaps and joined sequences such as 👩🏽‍💻 included.
        ui.separator();
        let typed_id = egui::Id::unique("reaction_entry");
        let mut typed: String = ui.data(|d| d.get_temp(typed_id).unwrap_or_default());
        let candidate = first_emoji(&typed);
        ui.horizontal(|ui| {
            let entry = ui.add(
                egui::TextEdit::singleline(&mut typed)
                    .hint_text("or an emoji")
                    .char_limit(16)
                    .desired_width(110.0),
            );
            let entered = entry.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if let Some(emoji) = &candidate
                && (ui.button("Add").clicked() || entered)
            {
                *clicked = Some(ReactionClick {
                    emoji: emoji.clone(),
                    add: !mine_already(emoji),
                });
                typed.clear();
            }
        });
        // Say which way it failed, because "nothing happened" is the one
        // outcome that teaches nobody anything.
        match &candidate {
            None if !typed.is_empty() => {
                ui.label(
                    egui::RichText::new("Not an emoji")
                        .small()
                        .color(egui::Color32::from_rgb(0xd0, 0x45, 0x37)),
                );
            }
            Some(emoji) if !can_draw(ui.ctx(), emoji) => {
                ui.label(
                    egui::RichText::new(
                        "This client has no glyph for that one — it will show as a box \
                         here, though another client may draw it.",
                    )
                    .small()
                    .weak(),
                );
            }
            _ => {}
        }
        ui.data_mut(|d| d.insert_temp(typed_id, typed));
    };

    let button = if small {
        egui::Button::new(egui::RichText::new(glyph::PLUS).small()).small()
    } else {
        egui::Button::new(glyph::PLUS)
    };
    egui::containers::menu::MenuButton::from_button(button)
        .ui(ui, |ui| picker(ui, &mut clicked))
        .0
        .on_hover_text("React with an emoji");

    clicked
}

/// The row of hands the picker chooses a skin tone with, and the tone chosen:
/// `None` for the plain yellow.
///
/// The choice is kept for the rest of the session, so it is made once rather
/// than per reaction.
fn skin_tone_picker(ui: &mut egui::Ui) -> Option<char> {
    let tone_id = egui::Id::unique("reaction_skin_tone");
    let mut tone: Option<char> = ui.data(|d| d.get_temp(tone_id)).flatten();
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 2.0;
        let swatch = |tone: Option<char>| {
            emoji_text(&tone.map_or_else(|| "✋".to_string(), |t| format!("✋{t}"))).size(16.0)
        };
        if ui
            .selectable_label(tone.is_none(), swatch(None))
            .on_hover_text("No skin tone")
            .clicked()
        {
            tone = None;
        }
        for (t, name) in SKIN_TONES {
            if ui
                .selectable_label(tone == Some(*t), swatch(Some(*t)))
                .on_hover_text(*name)
                .clicked()
            {
                tone = Some(*t);
            }
        }
    });
    ui.data_mut(|d| d.insert_temp(tone_id, tone));
    tone
}

/// Whether the installed fonts have a glyph for every part of `emoji`.
///
/// The emoji-style selector is left out of the question: it asks for a colour
/// glyph rather than being one, and no font maps it to anything.
fn can_draw(ctx: &egui::Context, emoji: &str) -> bool {
    let font = egui::FontId::new(14.0, emoji_family());
    ctx.fonts_mut(|f| {
        emoji
            .chars()
            .filter(|c| *c != '\u{FE0F}')
            .all(|c| f.has_glyph(&font, c))
    })
}

/// One inline span of minimal markdown.
enum MdSpan {
    /// Styled text run.
    Styled {
        /// The text.
        text: String,
        /// Rendered bold.
        bold: bool,
        /// Rendered italic.
        italic: bool,
        /// Rendered as inline code (monospace).
        code: bool,
    },
    /// A `[label](url)` hyperlink.
    Link {
        /// Visible label.
        label: String,
        /// Target URL.
        url: String,
    },
}

/// Index of the next `needle` in `chars` at or after `from`, if any.
fn find_char(chars: &[char], from: usize, needle: char) -> Option<usize> {
    (from..chars.len()).find(|&i| chars[i] == needle)
}

/// Index of the first of two consecutive `needle`s at or after `from`, if any.
fn find_double(chars: &[char], from: usize, needle: char) -> Option<usize> {
    (from..chars.len().saturating_sub(1)).find(|&i| chars[i] == needle && chars[i + 1] == needle)
}

/// Parse a single line of text into minimal-markdown inline spans: `**bold**`,
/// `*italic*`/`_italic_`, `` `code` ``, and `[label](url)` links. Anything not
/// recognised is left as plain text.
fn parse_inline(text: &str) -> Vec<MdSpan> {
    let chars: Vec<char> = text.chars().collect();
    let mut spans = Vec::new();
    let mut buf = String::new();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];

        // `code`
        if c == '`'
            && let Some(end) = find_char(&chars, i + 1, '`')
        {
            push_plain(&mut spans, &mut buf);
            spans.push(MdSpan::Styled {
                text: chars[i + 1..end].iter().collect(),
                bold: false,
                italic: false,
                code: true,
            });
            i = end + 1;
            continue;
        }

        // **bold**
        if c == '*'
            && i + 1 < chars.len()
            && chars[i + 1] == '*'
            && let Some(end) = find_double(&chars, i + 2, '*')
        {
            push_plain(&mut spans, &mut buf);
            spans.push(MdSpan::Styled {
                text: chars[i + 2..end].iter().collect(),
                bold: true,
                italic: false,
                code: false,
            });
            i = end + 2;
            continue;
        }

        // *italic* or _italic_
        if (c == '*' || c == '_')
            && let Some(end) = find_char(&chars, i + 1, c)
            && end > i + 1
        {
            push_plain(&mut spans, &mut buf);
            spans.push(MdSpan::Styled {
                text: chars[i + 1..end].iter().collect(),
                bold: false,
                italic: true,
                code: false,
            });
            i = end + 1;
            continue;
        }

        // [label](url)
        if c == '['
            && let Some(close) = find_char(&chars, i + 1, ']')
            && close + 1 < chars.len()
            && chars[close + 1] == '('
            && let Some(paren) = find_char(&chars, close + 2, ')')
        {
            push_plain(&mut spans, &mut buf);
            spans.push(MdSpan::Link {
                label: chars[i + 1..close].iter().collect(),
                url: chars[close + 2..paren].iter().collect(),
            });
            i = paren + 1;
            continue;
        }

        buf.push(c);
        i += 1;
    }

    push_plain(&mut spans, &mut buf);
    spans
}

/// Flush any buffered plain text into a span.
fn push_plain(spans: &mut Vec<MdSpan>, buf: &mut String) {
    if !buf.is_empty() {
        spans.push(MdSpan::Styled {
            text: std::mem::take(buf),
            bold: false,
            italic: false,
            code: false,
        });
    }
}

/// Render one line's inline spans within a wrapping horizontal layout.
fn render_inline_line(ui: &mut egui::Ui, line: &str) {
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for span in parse_inline(line) {
            match span {
                MdSpan::Styled {
                    text,
                    bold,
                    italic,
                    code,
                } => {
                    let mut rich = egui::RichText::new(text);
                    if bold {
                        rich = rich.strong();
                    }
                    if italic {
                        rich = rich.italics();
                    }
                    if code {
                        rich = rich
                            .monospace()
                            .background_color(ui.visuals().extreme_bg_color);
                    }
                    ui.label(rich);
                }
                MdSpan::Link { label, url } => {
                    ui.hyperlink_to(label, url);
                }
            }
        }
    });
}

/// Render text with the minimal markdown subset: `#`/`##`/`###` headings,
/// `-`/`*` bullets, blank-line spacing, and inline styling. Embedded content
/// (images, HTML) is intentionally not supported.
fn render_markdown(ui: &mut egui::Ui, text: &str) {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("### ") {
            ui.label(egui::RichText::new(rest).strong().size(14.0));
        } else if let Some(rest) = line.strip_prefix("## ") {
            ui.label(egui::RichText::new(rest).strong().size(16.0));
        } else if let Some(rest) = line.strip_prefix("# ") {
            ui.label(egui::RichText::new(rest).strong().size(18.0));
        } else if let Some(rest) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")) {
            ui.horizontal_wrapped(|ui| {
                ui.label("  •  ");
                render_inline_line(ui, rest);
            });
        } else if line.trim().is_empty() {
            ui.add_space(4.0);
        } else {
            render_inline_line(ui, line);
        }
    }
}

/// Render a post's body, as markdown when the author chose it, otherwise plain.
fn render_post_body(ui: &mut egui::Ui, post: &ForumPost) {
    if post.markdown {
        render_markdown(ui, &post.body);
    } else {
        ui.label(&post.body);
    }
}

/// Recursively render the replies to `parent` within a thread, indenting each
/// level. Requested actions are collected into `actions` and applied by the
/// caller.
fn render_forum_posts(
    ui: &mut egui::Ui,
    key: &str,
    posts: &[ForumPost],
    parent: Option<u32>,
    depth: usize,
    is_admin: bool,
    actions: &mut Vec<ForumAction>,
) {
    for post in posts.iter().filter(|p| p.reply_to == parent) {
        ui.group(|ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new(&post.author_name).strong());
                ui.label(
                    egui::RichText::new(
                        local_time(post.created_at)
                            .strftime("%Y-%m-%d %H:%M")
                            .to_string(),
                    )
                    .weak()
                    .monospace(),
                );
                if let Some(signature) = &post.signature {
                    let valid = signature.verify(&post.body);
                    let (glyph, color) = if valid {
                        (
                            format!("{} signed", glyph::SIGNED),
                            egui::Color32::from_rgb(0x2e, 0xa0, 0x43),
                        )
                    } else {
                        (
                            format!("{} bad signature", glyph::CROSS),
                            egui::Color32::from_rgb(0xd0, 0x45, 0x37),
                        )
                    };
                    let sig_id = egui::Id::unique(("forum_sig", key, post.id));
                    let mut shown = ui.data(|d| d.get_temp::<bool>(sig_id)).unwrap_or(false);
                    if ui
                        .selectable_label(shown, egui::RichText::new(glyph).color(color).small())
                        .clicked()
                    {
                        shown = !shown;
                        ui.data_mut(|d| d.insert_temp(sig_id, shown));
                    }
                }
            });

            // Expanded signature details.
            if let Some(signature) = &post.signature {
                let sig_id = egui::Id::unique(("forum_sig", key, post.id));
                if ui.data(|d| d.get_temp::<bool>(sig_id)).unwrap_or(false) {
                    ui.label(
                        egui::RichText::new(format!(
                            "key fingerprint: {}",
                            signature.public_key.fingerprint()
                        ))
                        .monospace()
                        .size(10.0),
                    );
                    ui.label(
                        egui::RichText::new(format!(
                            "signature: {}",
                            hex::encode(&signature.signature)
                        ))
                        .monospace()
                        .size(10.0),
                    );
                }
            }

            render_post_body(ui, post);

            ui.horizontal_wrapped(|ui| {
                if let Some(click) = reaction_row(ui, &post.reactions) {
                    actions.push(ForumAction::React(post.id, click));
                }
            });

            ui.horizontal(|ui| {
                if ui.small_button("Reply").clicked() {
                    actions.push(ForumAction::Reply(post.id));
                }
                if is_admin && ui.small_button(format!("{} Delete", glyph::BIN)).clicked() {
                    actions.push(ForumAction::Delete(post.id));
                }
            });
        });

        // Replies to this post, indented one level (bounded to keep very deep
        // threads readable).
        if depth < 16 {
            ui.indent(("forum_indent", key, post.id), |ui| {
                render_forum_posts(ui, key, posts, Some(post.id), depth + 1, is_admin, actions);
            });
        } else {
            render_forum_posts(ui, key, posts, Some(post.id), depth + 1, is_admin, actions);
        }
    }
}

/// The poll being composed alongside a new thread, kept in the window's
/// temporary state so it survives a repaint but not the window closing.
#[derive(Clone, Debug)]
struct PollDraft {
    /// Whether the author asked for a poll at all
    enabled: bool,
    /// The question
    question: String,
    /// The options, including the blank ones still waiting to be filled in
    options: Vec<String>,
    /// Whether voters may pick more than one option
    multiple_choices: bool,
    /// How many days the poll runs for
    days: u16,
    /// Whether everyone sees the tally before the poll closes
    public_results: bool,
}

impl Default for PollDraft {
    fn default() -> Self {
        Self {
            enabled: false,
            question: String::new(),
            options: vec![String::new(), String::new()],
            multiple_choices: false,
            days: 7,
            public_results: true,
        }
    }
}

impl PollDraft {
    /// The poll to attach to the thread, or `None` when none was asked for or
    /// what was typed is not yet a poll.
    fn to_poll(&self) -> Option<NewPoll> {
        if !self.enabled {
            return None;
        }
        let poll = NewPoll {
            question: self.question.clone(),
            options: self.options.clone(),
            multiple_choices: self.multiple_choices,
            duration: PollDuration::days(self.days).ok()?,
            public_results: self.public_results,
        };
        poll.validate().ok().map(|()| poll)
    }

    /// Why the poll is not ready to send, for the line under the form. `None`
    /// once it is (or when no poll was asked for).
    fn problem(&self) -> Option<String> {
        if !self.enabled {
            return None;
        }
        let duration = match PollDuration::days(self.days) {
            Ok(duration) => duration,
            Err(e) => return Some(e.to_string()),
        };
        NewPoll {
            question: self.question.clone(),
            options: self.options.clone(),
            multiple_choices: self.multiple_choices,
            duration,
            public_results: self.public_results,
        }
        .validate()
        .err()
        .map(|e| e.to_string())
    }
}

/// Draw the optional poll section of the new-thread form, editing `draft` in
/// place.
fn poll_composer(ui: &mut egui::Ui, draft: &mut PollDraft) {
    ui.checkbox(&mut draft.enabled, "Attach a poll");
    if !draft.enabled {
        return;
    }

    ui.group(|ui| {
        ui.add(
            egui::TextEdit::singleline(&mut draft.question)
                .hint_text("Question")
                .char_limit(MAX_POLL_QUESTION)
                .desired_width(f32::INFINITY),
        );

        let mut remove: Option<usize> = None;
        for (i, option) in draft.options.iter_mut().enumerate() {
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(option)
                        .hint_text(format!("Option {}", i + 1))
                        .char_limit(MAX_POLL_OPTION)
                        .desired_width(ui.available_width() - 30.0),
                );
                // Below the minimum there is nothing to take away: a poll needs
                // at least two options to be a poll.
                if ui
                    .add_enabled(
                        i >= MIN_POLL_OPTIONS,
                        egui::Button::new(glyph::CROSS).small(),
                    )
                    .on_hover_text("Remove this option")
                    .clicked()
                {
                    remove = Some(i);
                }
            });
        }
        if let Some(i) = remove {
            draft.options.remove(i);
        }
        if draft.options.len() < MAX_POLL_OPTIONS
            && ui
                .small_button(format!("{} Add option", glyph::PLUS))
                .clicked()
        {
            draft.options.push(String::new());
        }

        ui.horizontal(|ui| {
            ui.checkbox(&mut draft.multiple_choices, "Allow multiple choices");
            ui.separator();
            ui.label("Closes in");
            ui.add(
                egui::DragValue::new(&mut draft.days)
                    .speed(1.0)
                    .range(1..=365),
            );
            ui.label(if draft.days == 1 { "day" } else { "days" });
        });

        ui.checkbox(
            &mut draft.public_results,
            "Show results to everyone before it closes",
        )
        .on_hover_text(
            "Off: only you see the tally until the poll closes, then everyone does.\n\
             Either way, nobody ever sees who voted for which option.",
        );

        if let Some(problem) = draft.problem() {
            ui.label(
                egui::RichText::new(problem)
                    .small()
                    .color(egui::Color32::from_rgb(0xd0, 0x45, 0x37)),
            );
        }
    });
}

/// Draw the ballot: one option each, and the button that casts it. `picked` is
/// the ballot being assembled; `vote` is set when the user asks to cast it, so
/// the caller can send it once the borrow ends.
fn poll_ballot(ui: &mut egui::Ui, poll: &Poll, picked: &mut Vec<u32>, vote: &mut bool) {
    for option in &poll.options {
        let chosen = picked.contains(&option.id);
        if poll.multiple_choice {
            let mut checked = chosen;
            if ui.checkbox(&mut checked, &option.text).changed() {
                if checked {
                    picked.push(option.id);
                } else {
                    picked.retain(|id| *id != option.id);
                }
            }
        } else if ui.radio(chosen, &option.text).clicked() {
            picked.clear();
            picked.push(option.id);
        }
    }
    ui.horizontal(|ui| {
        if ui
            .add_enabled(!picked.is_empty(), egui::Button::new("Vote"))
            .on_hover_text("A vote cannot be changed afterwards")
            .clicked()
        {
            *vote = true;
        }
        ui.label(
            egui::RichText::new(if poll.multiple_choice {
                "Pick as many as you like"
            } else {
                "Pick one"
            })
            .weak()
            .small(),
        );
    });
}

/// Draw the tally, one bar per option. Percentages are of the people who voted,
/// so a multiple-choice poll's bars can add up to more than a whole.
fn poll_tally(ui: &mut egui::Ui, poll: &Poll) {
    let ballots = poll.total_voters.unwrap_or(0);
    for option in &poll.options {
        let count = option.votes.unwrap_or(0);
        #[allow(clippy::cast_precision_loss)]
        let fraction = if ballots == 0 {
            0.0
        } else {
            count as f32 / ballots as f32
        };
        ui.add(
            egui::ProgressBar::new(fraction.clamp(0.0, 1.0))
                .desired_height(16.0)
                .text(format!(
                    "{} — {count} ({:.0}%)",
                    option.text,
                    fraction * 100.0
                )),
        );
    }
    ui.label(
        egui::RichText::new(format!(
            "{ballots} voter{}",
            if ballots == 1 { "" } else { "s" }
        ))
        .weak()
        .small(),
    );
}

/// Draw a thread's poll: the ballot while this user may still vote, the tally
/// once they may see it, and otherwise a note saying when they will.
fn render_poll(ui: &mut egui::Ui, poll: &Poll, picked: &mut Vec<u32>, vote: &mut bool) {
    let now = Timestamp::now();

    ui.group(|ui| {
        ui.horizontal(|ui| {
            ui.label(egui::RichText::new(glyph::POLL).size(16.0));
            ui.label(egui::RichText::new(&poll.question).strong());
        });

        if poll.can_vote(now) {
            poll_ballot(ui, poll, picked, vote);
        } else if poll.results_visible() {
            poll_tally(ui, poll);
        } else {
            // The author kept the tally to themselves until the close date, so
            // the counts were never sent: there is nothing here to hide.
            for option in &poll.options {
                ui.label(format!("• {}", option.text));
            }
            ui.label(
                egui::RichText::new(
                    "Results are hidden until the poll closes, by its author's choice.",
                )
                .weak()
                .small(),
            );
        }

        ui.horizontal(|ui| {
            let closes = local_time(poll.closes_at).strftime("%Y-%m-%d %H:%M %Z");
            ui.label(
                egui::RichText::new(if poll.is_open(now) {
                    format!("Closes {closes}")
                } else {
                    format!("Closed {closes}")
                })
                .weak()
                .small(),
            );
            if poll.voted {
                ui.label(egui::RichText::new("· you voted").weak().small());
            }
        });
        ui.label(
            egui::RichText::new("Votes are anonymous: nobody can see who chose what.")
                .weak()
                .small(),
        );
    });
}

/// A server chosen by the user, awaiting login credentials.
#[derive(Clone, Debug)]
struct PendingServer {
    host: String,
    port: u16,
    /// Known key from discovery/tracker; `None` means the client will fetch it during connect.
    key: Option<ServerKey>,
    name: String,
    anonymous_allowed: bool,
}

/// The login window's viewport.
#[inline]
fn login_viewport() -> egui::ViewportId {
    egui::ViewportId::from_hash_of("login_window")
}

/// Where the login window keeps the username being typed.
#[inline]
fn login_username_id() -> egui::Id {
    egui::Id::unique("login_username")
}

/// Where the login window keeps the password being typed.
#[inline]
fn login_password_id() -> egui::Id {
    egui::Id::unique("login_password")
}

/// The login window's subject for a server a link named. Nothing is known about
/// it but its address: its key is fetched and checked while connecting, as
/// for Direct Connect, and whether it takes guests is the server's to say.
#[inline]
fn pending_from_link(host: String, port: u16) -> PendingServer {
    PendingServer {
        name: format!("{host}:{port}"),
        host,
        port,
        key: None,
        anonymous_allowed: true,
    }
}

/// A per-server entry for the Servers menu, snapshotted each frame.
#[allow(clippy::struct_excessive_bools)]
struct MenuServer {
    /// Composite window key (`{server_key}:{local_id}`), matching the windows.
    key: String,
    /// Display label: the server name, plus the display name when the server
    /// has more than one connection.
    label: String,
    /// Whether the server shares a file directory.
    sharing: bool,
    /// Whether this connection holds admin rights.
    is_admin: bool,
    /// Whether chat is enabled on the server.
    chat_enabled: bool,
    /// Whether forums are enabled on the server.
    forums_enabled: bool,
    /// Chatrooms this user may access on the server.
    rooms: Vec<ChatroomInfo>,
}

/// GUI client state
#[derive(Debug)]
pub struct ConclaveGUI {
    /// Conclave client
    client: Arc<Client>,

    /// Open/closed state of every window besides the root one
    windows: Windows,

    /// Discovered local Conclave servers
    discovered_servers: Arc<RwLock<HashSet<DiscoveredServer>>>,

    /// Whether we're searching for local Conclave servers via mDNS
    discovery_running: Arc<AtomicBool>,

    /// Any errors encountered during discovery
    discovery_error: Arc<RwLock<Option<String>>>,

    /// Any errors encountered trying to add a tracker
    tracker_error: Arc<RwLock<Option<String>>>,

    /// Tracker addition pending
    tracker_op_pending: Arc<AtomicBool>,

    /// Tracker fetched from network, awaiting user confirmation before adding
    pending_tracker_info: Arc<RwLock<Option<TrackerWithKey>>>,

    /// Servers discovered via trackers
    tracker_servers: Arc<RwLock<Vec<Advertise>>>,

    /// Stop handle for the live tracker-server subscription; `Some` while the
    /// tracker-servers window is open. Dropping it stops the subscription.
    tracker_servers_watch: Option<tokio::sync::watch::Sender<bool>>,

    /// Server chosen by the user, pending authentication
    pending_server: Arc<RwLock<Option<PendingServer>>>,

    /// Async connect operation is in-flight
    connect_pending: Arc<AtomicBool>,

    /// A successful SRV lookup `(host, port)` to apply to the Direct Connect form
    srv_result: Arc<RwLock<Option<(String, u16)>>>,

    /// An SRV lookup for the Direct Connect form is in-flight
    srv_pending: Arc<AtomicBool>,

    /// Error from the most recent connect attempt
    connect_error: Arc<RwLock<Option<String>>>,

    /// Currently active server connections
    active_connections: Arc<RwLock<Vec<ConclaveConnection>>>,

    /// Default display name from config, seeds the login form
    default_display_name: String,

    /// Whether the config enables sharing the local timezone by default; seeds
    /// the login form's "Share local time" checkbox.
    default_share_timezone: bool,

    /// Additionally show the chat time as Swatch Beats
    show_swatch_time: Arc<AtomicBool>,

    /// A settings operation (saving the avatar) is in flight
    settings_pending: Arc<AtomicBool>,

    /// Any error from the most recent settings operation
    settings_error: Arc<RwLock<Option<String>>>,

    /// Working copy of the user's avatar (a 512×512 PNG), edited in the Settings
    /// window and persisted to the config on change.
    settings_avatar: Arc<RwLock<Option<Vec<u8>>>>,

    /// Servers already auto-opened once, so a manual close is not undone
    seen_servers: HashSet<String>,

    /// Server key of the most recently focused per-server window, whose banner
    /// the root window displays. `None` shows the default placeholder.
    active_server: Arc<RwLock<Option<String>>>,

    /// Any error from a bookmark add/edit operation
    bookmarks_error: Arc<RwLock<Option<String>>>,

    /// A bookmark add/edit is in progress (fetching the server key)
    bookmarks_op_pending: Arc<AtomicBool>,

    /// Whether the main window has been fitted to the monitor yet. The fit runs
    /// once, on the first frame the monitor size is known.
    window_fitted: bool,
}

impl ConclaveGUI {
    pub fn new(client: Client, cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts(&cc.egui_ctx);
        crate::url_handler::attach(&cc.egui_ctx);
        let default_display_name = client.default_display_name();
        let default_share_timezone = client.default_share_timezone();
        let show_swatch_time = client.show_swatch_time();
        let avatar = client.avatar();
        Self {
            client: Arc::new(client),
            windows: Windows::default(),
            discovered_servers: Arc::new(RwLock::new(HashSet::new())),
            discovery_running: Arc::new(AtomicBool::new(false)),
            discovery_error: Arc::new(RwLock::new(None)),
            tracker_error: Arc::new(RwLock::new(None)),
            tracker_op_pending: Arc::new(AtomicBool::new(false)),
            pending_tracker_info: Arc::new(RwLock::new(None)),
            tracker_servers: Arc::new(RwLock::new(Vec::new())),
            tracker_servers_watch: None,
            pending_server: Arc::new(RwLock::new(None)),
            connect_pending: Arc::new(AtomicBool::new(false)),
            srv_result: Arc::new(RwLock::new(None)),
            srv_pending: Arc::new(AtomicBool::new(false)),
            connect_error: Arc::new(RwLock::new(None)),
            active_connections: Arc::new(RwLock::new(Vec::new())),
            default_display_name,
            default_share_timezone,
            show_swatch_time: Arc::new(AtomicBool::new(show_swatch_time)),
            settings_pending: Arc::new(AtomicBool::new(false)),
            settings_error: Arc::new(RwLock::new(None)),
            settings_avatar: Arc::new(RwLock::new(avatar)),
            active_server: Arc::new(RwLock::new(None)),
            seen_servers: HashSet::new(),
            bookmarks_error: Arc::new(RwLock::new(None)),
            bookmarks_op_pending: Arc::new(AtomicBool::new(false)),
            window_fitted: false,
        }
    }
}

impl eframe::App for ConclaveGUI {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut Frame) {
        self.fit_main_window(ui.ctx());
        self.begin_frame(ui);
        self.open_links(ui.ctx());
        self.top_bar_menu(ui);
        self.about_window(ui);
        self.settings_window(ui);
        self.server_discovery_window(ui);
        self.tracker_list_window(ui);
        self.bookmarks_window(ui);
        self.tracker_servers_window(ui);
        self.direct_connect_window(ui);
        self.login_window(ui);
        self.prune_dead_connections();
        let conn_snapshots = self.snapshot_connections();
        self.connected_servers_window(ui, &conn_snapshots);
        self.user_windows(ui, &conn_snapshots);
        self.chatroom_windows(ui, &conn_snapshots);
        self.dm_windows(ui, &conn_snapshots);
        self.group_windows(ui, &conn_snapshots);
        self.file_windows(ui, &conn_snapshots);
        self.forum_windows(ui, &conn_snapshots);
        self.admin_windows(ui, &conn_snapshots);
        self.broadcast_compose_windows(ui, &conn_snapshots);
        Self::broadcast_windows(ui, &conn_snapshots);
        self.root_window(ui, &conn_snapshots);
    }
}

impl ConclaveGUI {
    /// Fix the main window to a size that fits the monitor while keeping its
    /// aspect ratio, then lock it so it stays fixed. Runs once, on the first
    /// frame the monitor size is reported.
    ///
    /// [`MAIN_WINDOW_SIZE`] is an absolute logical size that looks right on a
    /// well-behaved display, but the reported scale factor is unreliable on some
    /// platforms (notably KDE under X11), which can turn that logical size into a
    /// window far larger than the screen. Scaling both dimensions by a single
    /// factor keeps the window proportional and always on-screen.
    fn fit_main_window(&mut self, ctx: &egui::Context) {
        if self.window_fitted {
            return;
        }
        // The monitor size is not always known on the very first frame; keep
        // repainting until it is, then apply the fit exactly once.
        let Some(monitor) = ctx.input(|i| i.viewport().monitor_size) else {
            ctx.request_repaint();
            return;
        };
        if monitor.x < 1.0 || monitor.y < 1.0 {
            ctx.request_repaint();
            return;
        }

        let base = egui::Vec2::from(MAIN_WINDOW_SIZE);
        let max = monitor * MAIN_WINDOW_MAX_SCREEN_FRACTION;
        // A single scale factor for both axes preserves the aspect ratio; never
        // scale up past the intended size.
        let scale = (max.x / base.x).min(max.y / base.y).min(1.0);
        let size = base * scale;

        ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(size));
        ctx.send_viewport_cmd(egui::ViewportCommand::MinInnerSize(size));
        ctx.send_viewport_cmd(egui::ViewportCommand::MaxInnerSize(size));
        self.window_fitted = true;
    }

    /// Per-frame housekeeping: drain viewport close flags, keep the
    /// tracker-server subscription in sync, and repaint while async work runs.
    #[inline]
    fn begin_frame(&mut self, ui: &mut egui::Ui) {
        // ── Handle viewport close events ──────────────────────────────────
        let w = &mut self.windows;
        for window in [
            &mut w.about,
            &mut w.settings,
            &mut w.discovery,
            &mut w.trackers,
            &mut w.tracker_servers,
            &mut w.bookmarks,
            &mut w.direct_connect,
            &mut w.servers,
        ] {
            window.sync();
        }
        w.users.drain_closed();
        w.admin.drain_closed();
        w.broadcast.drain_closed();

        // Keep the live tracker-server subscription running exactly while the
        // window is open: start it on open, stop it (drop the handle) on close.
        if self.windows.tracker_servers.open {
            if self.tracker_servers_watch.is_none() {
                if let Ok(mut servers) = self.tracker_servers.write() {
                    servers.clear();
                }
                self.tracker_servers_watch = Some(
                    self.client
                        .watch_servers_from_trackers(&self.tracker_servers),
                );
            }
        } else if self.tracker_servers_watch.take().is_some()
            && let Ok(mut servers) = self.tracker_servers.write()
        {
            servers.clear();
        }
        if self.windows.login_closed.take() {
            if let Ok(mut p) = self.pending_server.write() {
                *p = None;
            }
            if let Ok(mut e) = self.connect_error.write() {
                *e = None;
            }
        }

        // ── Request repaint while async operations run ────────────────────
        if self.discovery_running.load(Ordering::SeqCst)
            || self.connect_pending.load(Ordering::SeqCst)
            || self.tracker_op_pending.load(Ordering::SeqCst)
            || self.bookmarks_op_pending.load(Ordering::SeqCst)
            || self.srv_pending.load(Ordering::SeqCst)
        {
            ui.ctx().request_repaint();
        }
    }

    /// Render the top menu bar.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn top_bar_menu(&mut self, ui: &mut egui::Ui) {
        // Snapshot of connections for the Servers menu, keyed the same way as
        // the per-server windows so a menu item opens the correct window. If a
        // server has more than one connection, its display name disambiguates.
        let menu_servers: Vec<MenuServer> = {
            let conns = self
                .active_connections
                .read()
                .map(|c| c.clone())
                .unwrap_or_default();
            let mut counts: HashMap<String, usize> = HashMap::new();
            for conn in &conns {
                *counts
                    .entry(conn.server_info().key.fingerprint())
                    .or_default() += 1;
            }
            conns
                .iter()
                .map(|conn| {
                    let info = conn.server_info();
                    let server_key = info.key.fingerprint();
                    let key = format!("{server_key}:{}", conn.local_id());
                    let label = if counts.get(&server_key).is_some_and(|&n| n > 1) {
                        format!("{} ({})", info.name, conn.display_name())
                    } else {
                        info.name.clone()
                    };
                    MenuServer {
                        key,
                        label,
                        sharing: info.sharing_enabled,
                        is_admin: conn.is_admin(),
                        chat_enabled: info.chat_enabled,
                        forums_enabled: info.forums_enabled,
                        rooms: conn.chatrooms_available(),
                    }
                })
                .collect()
        };

        // ── Top-bar menu ──────────────────────────────────────────────────
        egui::Panel::top("top_panel").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button("File", |ui| {
                    if ui.button("Settings").clicked() {
                        self.windows.settings.open = true;
                    }
                    if ui.button("About").clicked() {
                        self.windows.about.open = true;
                    }
                    ui.separator();
                    if ui.button("Quit").clicked() {
                        ui.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });
                ui.menu_button("Connect", |ui| {
                    if ui.button("Discover Local Servers").clicked() {
                        self.windows.discovery.open = true;
                        do_start_discovery(
                            self.discovered_servers.clone(),
                            self.discovery_running.clone(),
                            self.discovery_error.clone(),
                        );
                    }
                    if ui.button("Find via Trackers").clicked() {
                        self.windows.tracker_servers.open = true;
                    }
                    if ui.button("Direct Connect").clicked() {
                        self.windows.direct_connect.open = true;
                    }
                    ui.separator();
                    // Bookmarks as a submenu: clicking one connects to it.
                    ui.menu_button("Bookmarks", |ui| {
                        let bookmarks = self.client.bookmarks();
                        if bookmarks.is_empty() {
                            ui.add_enabled(false, egui::Button::new("No bookmarks"));
                        }
                        for bookmark in bookmarks {
                            if ui.button(&bookmark.name).clicked() {
                                let auth = bookmark.auth.as_ref().map(|a| UserAuthentication {
                                    username: a.username.clone(),
                                    password: a.password.clone(),
                                });
                                spawn_connect(
                                    self.client.clone(),
                                    self.active_connections.clone(),
                                    self.connect_pending.clone(),
                                    self.connect_error.clone(),
                                    None,
                                    bookmark.server.host.clone(),
                                    bookmark.server.port,
                                    bookmark.share_time,
                                    bookmark.display_name.clone(),
                                    auth,
                                    Some(bookmark.server.key.clone()),
                                    bookmark.avatar.clone(),
                                    bookmark.profile.clone(),
                                    bookmark.urls.clone(),
                                );
                            }
                        }
                    });
                });
                ui.menu_button("Servers", |ui| {
                    if menu_servers.is_empty() {
                        ui.add_enabled(false, egui::Button::new("Not connected to any server"));
                    }
                    for server in &menu_servers {
                        ui.menu_button(&server.label, |ui| {
                            if ui.button("Users").clicked() {
                                self.windows.users.open(server.key.clone());
                            }
                            // Chat: a submenu of the server's rooms when enabled,
                            // greyed out otherwise.
                            if server.chat_enabled {
                                ui.menu_button("Chat", |ui| {
                                    if server.rooms.is_empty() {
                                        ui.add_enabled(
                                            false,
                                            egui::Button::new("No chatrooms available"),
                                        );
                                    }
                                    for room in &server.rooms {
                                        if ui
                                            .button(restricted_name(
                                                &room.name,
                                                &room.restricted_to,
                                            ))
                                            .on_hover_text(audience(&room.restricted_to))
                                            .clicked()
                                        {
                                            self.windows.chats.open((server.key.clone(), room.id));
                                        }
                                    }
                                });
                            } else {
                                ui.add_enabled(false, egui::Button::new("Chat"));
                            }
                            // Forums: greyed out when disabled on the server.
                            if server.forums_enabled {
                                if ui.button("Forums").clicked() {
                                    self.windows.forums.open(server.key.clone());
                                }
                            } else {
                                ui.add_enabled(false, egui::Button::new("Forums"));
                            }
                            if server.sharing && ui.button("Files").clicked() {
                                self.windows.files.open(server.key.clone());
                            }
                            if server.is_admin && ui.button("Admin").clicked() {
                                self.windows.admin.open(server.key.clone());
                            }
                            ui.separator();
                            if ui.button("Disconnect").clicked() {
                                // Reconstruct each connection's composite key to
                                // find and remove the exact one to disconnect.
                                let removed =
                                    self.active_connections.write().ok().and_then(|mut c| {
                                        let idx = c.iter().position(|conn| {
                                            format!(
                                                "{}:{}",
                                                conn.server_info().key.fingerprint(),
                                                conn.local_id()
                                            ) == server.key
                                        });
                                        idx.map(|i| c.remove(i))
                                    });
                                if let Some(conn) = removed {
                                    self.windows.users.remove(&server.key);
                                    tokio::spawn(async move {
                                        let _ = conn.disconnect().await;
                                    });
                                }
                            }
                        });
                    }
                });
                ui.menu_button("View", |ui| {
                    let w = &mut self.windows;
                    ui.checkbox(&mut w.discovery.open, "Local Server Discovery");
                    ui.checkbox(&mut w.trackers.open, "Trackers");
                    ui.checkbox(&mut w.tracker_servers.open, "Servers Listing");
                    ui.checkbox(&mut w.servers.open, "Connected Servers");
                    ui.checkbox(&mut w.bookmarks.open, "Bookmarks");
                });
                ui.add_space(16.0);
                egui::widgets::global_theme_preference_buttons(ui);
            });
        });
    }

    /// Render the About window when open.
    #[inline]
    fn about_window(&mut self, ui: &mut egui::Ui) {
        // ── About window ──────────────────────────────────────────────────
        if self.windows.about.open {
            let closer = self.windows.about.closer();
            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of("about_window"),
                egui::ViewportBuilder::default()
                    .with_title("About Conclave")
                    .with_inner_size([300.0, 150.0])
                    .with_resizable(false),
                move |ctx, _class| {
                    closer.handle(ctx);
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.vertical_centered(|ui| {
                            ui.add_space(16.0);
                            ui.heading("Conclave");
                            ui.add_space(8.0);
                            ui.label(format!("Version {}", conclave_common::VERSION_STRING));
                            ui.label(format!("Built {}", conclave_common::BUILD_DATE));
                        });
                    });
                },
            );
        }
    }

    /// Render the Settings window when open.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn settings_window(&mut self, ui: &mut egui::Ui) {
        // ── Settings viewport ─────────────────────────────────────────────
        if self.windows.settings.open {
            let closer = self.windows.settings.closer();
            let error_arc = self.settings_error.clone();
            let pending_arc = self.settings_pending.clone();
            let avatar_arc = self.settings_avatar.clone();
            let client_arc = self.client.clone();
            let swatch_arc = self.show_swatch_time.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of("settings_window"),
                egui::ViewportBuilder::default()
                    .with_title("Settings")
                    .with_inner_size([420.0, 560.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    closer.handle(ctx);
                    if pending_arc.load(Ordering::SeqCst) {
                        ctx.request_repaint();
                    }

                    let current = avatar_arc.read().ok().and_then(|a| a.clone());
                    let is_pending = pending_arc.load(Ordering::SeqCst);
                    let mut paste_request = false;
                    let mut choose_request = false;
                    let mut remove_request = false;

                    // Profile text and links live in egui temp data, seeded from
                    // the saved config the first time the window is drawn.
                    let profile_id = egui::Id::unique("settings_profile_text");
                    let urls_id = egui::Id::unique("settings_url_pairs");
                    let mut profile_text: String = ctx
                        .data(|d| d.get_temp::<String>(profile_id))
                        .unwrap_or_else(|| client_arc.profile());
                    let mut url_pairs: Vec<(String, String)> = ctx
                        .data(|d| d.get_temp::<Vec<(String, String)>>(urls_id))
                        .unwrap_or_else(|| map_to_pairs(&client_arc.urls()));
                    let mut save_profile_request = false;
                    let mut show_swatch = swatch_arc.load(Ordering::Relaxed);
                    let mut swatch_changed = false;

                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.heading("Avatar");
                        ui.label(
                            egui::RichText::new(
                                "Shown next to your name to other users. Changes take \
                                 effect the next time you connect.",
                            )
                            .weak(),
                        );
                        ui.add_space(8.0);

                        ui.horizontal(|ui| {
                            // A larger preview of the current avatar.
                            if let Some(bytes) = &current
                                && let Some(texture) = avatar_texture(ui.ctx(), bytes)
                            {
                                ui.add(
                                    egui::Image::new(&texture)
                                        .fit_to_exact_size(egui::vec2(128.0, 128.0)),
                                );
                            } else {
                                ui.add_sized(
                                    egui::vec2(128.0, 128.0),
                                    egui::Label::new(egui::RichText::new("No avatar").weak()),
                                );
                            }

                            ui.vertical(|ui| {
                                if ui
                                    .add_enabled(
                                        !is_pending,
                                        egui::Button::new("Paste from clipboard"),
                                    )
                                    .clicked()
                                {
                                    paste_request = true;
                                }
                                if ui
                                    .add_enabled(!is_pending, egui::Button::new("Choose file…"))
                                    .clicked()
                                {
                                    choose_request = true;
                                }
                                if ui
                                    .add_enabled(
                                        !is_pending && current.is_some(),
                                        egui::Button::new("Remove"),
                                    )
                                    .clicked()
                                {
                                    remove_request = true;
                                }
                                if is_pending {
                                    ui.add(egui::Spinner::new());
                                }
                            });
                        });

                        ui.add_space(12.0);
                        ui.separator();
                        ui.heading("Profile");
                        ui.label(
                            egui::RichText::new(
                                "A short description and links shown to other users when they \
                                 view your details. Used as the default for new bookmarks; \
                                 changes take effect the next time you connect.",
                            )
                            .weak(),
                        );
                        ui.add_space(6.0);
                        ui.add(
                            egui::TextEdit::multiline(&mut profile_text)
                                .hint_text("About me…")
                                .desired_rows(3)
                                .desired_width(f32::INFINITY),
                        );

                        ui.add_space(8.0);
                        ui.label(egui::RichText::new("Links (description → URL)").strong());
                        urls_editor(ui, "settings_urls", &mut url_pairs);

                        ui.add_space(8.0);
                        if ui
                            .add_enabled(!is_pending, egui::Button::new("Save profile"))
                            .clicked()
                        {
                            save_profile_request = true;
                        }

                        ui.add_space(12.0);
                        ui.separator();
                        ui.heading("Display");
                        swatch_changed = ui
                            .checkbox(&mut show_swatch, "Show Swatch Internet Time")
                            .on_hover_text(
                                "Show each message's time as Swatch Internet Time (.beats) \
                                 beside the local time in chatrooms and direct messages.",
                            )
                            .changed();

                        if let Ok(err) = error_arc.read()
                            && let Some(msg) = err.as_ref()
                        {
                            ui.add_space(6.0);
                            ui.colored_label(egui::Color32::RED, msg);
                        }
                    });

                    // Apply button actions outside the panel closure.
                    if remove_request {
                        if let Ok(mut a) = avatar_arc.write() {
                            *a = None;
                        }
                        if let Ok(mut e) = error_arc.write() {
                            *e = None;
                        }
                        spawn_set_avatar(&client_arc, &pending_arc, &error_arc, None);
                    }

                    if paste_request {
                        match load_clipboard_avatar() {
                            Ok(png) => {
                                if let Ok(mut a) = avatar_arc.write() {
                                    *a = Some(png.clone());
                                }
                                if let Ok(mut e) = error_arc.write() {
                                    *e = None;
                                }
                                spawn_set_avatar(&client_arc, &pending_arc, &error_arc, Some(png));
                            }
                            Err(e) => {
                                if let Ok(mut err) = error_arc.write() {
                                    *err = Some(format!("Paste failed: {e}"));
                                }
                            }
                        }
                    }

                    if choose_request {
                        match load_file_avatar() {
                            Ok(Some(png)) => {
                                if let Ok(mut a) = avatar_arc.write() {
                                    *a = Some(png.clone());
                                }
                                if let Ok(mut e) = error_arc.write() {
                                    *e = None;
                                }
                                spawn_set_avatar(&client_arc, &pending_arc, &error_arc, Some(png));
                            }
                            Ok(None) => {}
                            Err(e) => {
                                if let Ok(mut err) = error_arc.write() {
                                    *err = Some(format!("Could not load image: {e}"));
                                }
                            }
                        }
                    }

                    if save_profile_request {
                        let client = client_arc.clone();
                        let err_arc = error_arc.clone();
                        let profile = profile_text.clone();
                        let urls = pairs_to_map(&url_pairs);
                        tokio::spawn(async move {
                            let result = client.set_profile(profile, urls).await;
                            if let Ok(mut err) = err_arc.write() {
                                *err = result.err().map(|e| e.to_string());
                            }
                        });
                    }

                    if swatch_changed {
                        // Takes effect at once in every open window; the
                        // config file is saved in the background.
                        swatch_arc.store(show_swatch, Ordering::Relaxed);
                        let client = client_arc.clone();
                        let err_arc = error_arc.clone();
                        tokio::spawn(async move {
                            let result = client.set_show_swatch_time(show_swatch).await;
                            if let Ok(mut err) = err_arc.write() {
                                *err = result.err().map(|e| e.to_string());
                            }
                        });
                    }

                    // Persist the working profile/link state across frames.
                    ctx.data_mut(|d| {
                        d.insert_temp(profile_id, profile_text);
                        d.insert_temp(urls_id, url_pairs);
                    });
                },
            );
        }
    }

    /// Render the local server-discovery window when open.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn server_discovery_window(&mut self, ui: &mut egui::Ui) {
        // ── Server Discovery viewport ─────────────────────────────────────
        if self.windows.discovery.open {
            let closer = self.windows.discovery.closer();
            let running_arc = self.discovery_running.clone();
            let servers_arc = self.discovered_servers.clone();
            let error_arc = self.discovery_error.clone();
            let pending_server_arc = self.pending_server.clone();
            let connect_error_arc = self.connect_error.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of("local_server_discovery"),
                egui::ViewportBuilder::default()
                    .with_title("Local Server Discovery")
                    .with_inner_size([480.0, 340.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    closer.handle(ctx);
                    if running_arc.load(Ordering::SeqCst) {
                        ctx.request_repaint();
                    }

                    let is_running = running_arc.load(Ordering::SeqCst);
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            ui.heading("Local Servers");
                            ui.add_space(8.0);
                            if is_running {
                                ui.add(egui::Spinner::new());
                            } else if ui.button("Refresh").clicked() {
                                do_start_discovery(
                                    servers_arc.clone(),
                                    running_arc.clone(),
                                    error_arc.clone(),
                                );
                            }
                        });
                        ui.separator();
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            let Ok(servers) = servers_arc.read() else {
                                error!("Failed to read mDNS discovered servers");
                                return;
                            };
                            let Ok(error) = error_arc.read() else {
                                error!("Failed to read mDNS error state");
                                return;
                            };
                            if is_running {
                                ui.label("Searching for local Conclave servers...");
                            } else if let Some(err) = error.as_ref() {
                                ui.colored_label(
                                    egui::Color32::RED,
                                    format!("Discovery failed: {err}"),
                                );
                            } else if servers.is_empty() {
                                ui.label("No local Conclave servers found.");
                            } else {
                                for server in servers.iter() {
                                    ui.group(|ui| {
                                        ui.horizontal(|ui| {
                                            let name = ui.label(
                                                egui::RichText::new(server_list_name(
                                                    &server.name,
                                                    server.anonymous_allowed,
                                                ))
                                                .strong(),
                                            );
                                            if !server.anonymous_allowed {
                                                name.on_hover_text(LOCKED_SERVER_HINT);
                                            }
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if ui.button("Connect").clicked() {
                                                        if let Ok(mut p) =
                                                            pending_server_arc.write()
                                                        {
                                                            *p = Some(PendingServer {
                                                                host: server.host.clone(),
                                                                port: server.port,
                                                                key: Some(server.key.clone()),
                                                                name: server.name.clone(),
                                                                anonymous_allowed: server
                                                                    .anonymous_allowed,
                                                            });
                                                        }
                                                        if let Ok(mut e) = connect_error_arc.write()
                                                        {
                                                            *e = None;
                                                        }
                                                    }
                                                    ui.label(
                                                        egui::RichText::new(format!(
                                                            "v{}",
                                                            server.version
                                                        ))
                                                        .weak(),
                                                    );
                                                },
                                            );
                                        });
                                        if !server.description.is_empty() {
                                            ui.label(&server.description);
                                        }
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{}:{}",
                                                server.host, server.port
                                            ))
                                            .monospace(),
                                        );
                                    });
                                }
                            }
                        });
                    });
                },
            );
        }
    }

    /// Render the tracker-list window when open.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn tracker_list_window(&mut self, ui: &mut egui::Ui) {
        // ── Tracker List viewport ─────────────────────────────────────────
        if self.windows.trackers.open {
            let closer = self.windows.trackers.closer();
            let error_arc = self.tracker_error.clone();
            let op_pending_arc = self.tracker_op_pending.clone();
            let client_arc = self.client.clone();
            let pending_info_arc = self.pending_tracker_info.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of("tracker_list"),
                egui::ViewportBuilder::default()
                    .with_title("Trackers")
                    .with_inner_size([450.0, 320.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    closer.handle(ctx);
                    if op_pending_arc.load(Ordering::SeqCst) {
                        ctx.request_repaint();
                    }

                    let is_pending = op_pending_arc.load(Ordering::SeqCst);
                    let trackers = client_arc.list_trackers();

                    let form_host_id = egui::Id::unique("tracker_form_host");
                    let form_port_id = egui::Id::unique("tracker_form_port");
                    let mut form_host =
                        ctx.data(|d| d.get_temp::<String>(form_host_id).unwrap_or_default());
                    let mut form_port = ctx.data(|d| {
                        d.get_temp::<String>(form_port_id)
                            .unwrap_or_else(|| TRACKER_DEFAULT_PORT.to_string())
                    });

                    let mut remove_request: Option<(String, u16)> = None;
                    let mut add_request = false;

                    egui::CentralPanel::default().show(ctx, |ui| {
                        if is_pending {
                            ui.horizontal(|ui| {
                                ui.add(egui::Spinner::new());
                                ui.label("Operation in progress...");
                            });
                        } else {
                            let Ok(error_msg) = error_arc.read() else {
                                error!("Failed to read tracker list error state");
                                return;
                            };
                            if let Some(err) = error_msg.clone() {
                                ui.colored_label(egui::Color32::RED, err);
                            }
                        }

                        ui.separator();

                        egui::ScrollArea::vertical()
                            .max_height(160.0)
                            .show(ui, |ui| {
                                if trackers.is_empty() {
                                    ui.label("No trackers configured.");
                                } else {
                                    for tracker in &trackers {
                                        ui.group(|ui| {
                                            ui.horizontal(|ui| {
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "{}:{}",
                                                        tracker.host, tracker.port
                                                    ))
                                                    .monospace(),
                                                );
                                                if client_arc.tracker_key_changed(tracker) {
                                                    tracker_key_changed_label(ui);
                                                }
                                                ui.with_layout(
                                                    egui::Layout::right_to_left(
                                                        egui::Align::Center,
                                                    ),
                                                    |ui| {
                                                        if !is_pending
                                                            && ui.button("Remove").clicked()
                                                        {
                                                            remove_request = Some((
                                                                tracker.host.clone(),
                                                                tracker.port,
                                                            ));
                                                        }
                                                    },
                                                );
                                            });
                                        });
                                    }
                                }
                            });

                        ui.separator();
                        ui.label(egui::RichText::new("Add Tracker").strong());
                        ui.horizontal(|ui| {
                            ui.label("Host:");
                            ui.text_edit_singleline(&mut form_host);
                            ui.label("Port:");
                            ui.add(egui::TextEdit::singleline(&mut form_port).desired_width(60.0));
                        });
                        let has_pending_info = pending_info_arc.read().is_ok_and(|g| g.is_some());
                        let can_add = !is_pending
                            && !has_pending_info
                            && !form_host.is_empty()
                            && form_port.parse::<u16>().is_ok();
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            if ui.add_enabled(can_add, egui::Button::new("Add")).clicked() {
                                add_request = true;
                            }
                            // Goes through the same key confirmation as any other
                            // tracker, by filling in the form and adding it.
                            if !trackers.iter().any(|t| is_default_tracker(&t.host))
                                && ui
                                    .add_enabled(
                                        !is_pending && !has_pending_info,
                                        egui::Button::new("Add default tracker"),
                                    )
                                    .on_hover_text(format!(
                                        "{DEFAULT_TRACKER}:{TRACKER_DEFAULT_PORT}"
                                    ))
                                    .clicked()
                            {
                                form_host = DEFAULT_TRACKER.to_string();
                                form_port = TRACKER_DEFAULT_PORT.to_string();
                                add_request = true;
                            }
                        });
                    });

                    // Confirmation dialog
                    let maybe_tracker = pending_info_arc.read().ok().and_then(|g| g.clone());
                    if let Some(ref tracker) = maybe_tracker {
                        let decision = confirm_tracker_key(
                            ctx,
                            tracker,
                            &format!("Add tracker {}?", tracker.as_string()),
                        );
                        let confirmed = decision == Some(true);
                        let cancelled = decision == Some(false);

                        if confirmed {
                            if let Some(tracker) = maybe_tracker {
                                let client = client_arc.clone();
                                let err_arc = error_arc.clone();
                                let pending = op_pending_arc.clone();
                                let info_arc = pending_info_arc.clone();
                                pending.store(true, Ordering::SeqCst);
                                tokio::spawn(async move {
                                    if let Err(e) = client.add_tracker_with_key(tracker).await
                                        && let Ok(mut err) = err_arc.write()
                                    {
                                        *err = Some(e.to_string());
                                    }
                                    if let Ok(mut info) = info_arc.write() {
                                        *info = None;
                                    }
                                    pending.store(false, Ordering::SeqCst);
                                });
                            }
                        } else if cancelled && let Ok(mut info) = pending_info_arc.write() {
                            *info = None;
                        }
                    }

                    if let Some((name, port)) = remove_request {
                        let client = client_arc.clone();
                        let err_arc = error_arc.clone();
                        let pending = op_pending_arc.clone();
                        pending.store(true, Ordering::SeqCst);
                        tokio::spawn(async move {
                            if let Err(e) = client.remove_tracker(&name, port).await
                                && let Ok(mut err) = err_arc.write()
                            {
                                *err = Some(e.to_string());
                            }
                            pending.store(false, Ordering::SeqCst);
                        });
                    }

                    if add_request {
                        let err_arc = error_arc.clone();
                        let pending = op_pending_arc.clone();
                        let info_arc = pending_info_arc.clone();
                        pending.store(true, Ordering::SeqCst);
                        if let Ok(mut err) = err_arc.write() {
                            *err = None;
                        }

                        let name = std::mem::take(&mut form_host);
                        let port_str = std::mem::take(&mut form_port);
                        let Ok(port) = port_str.parse::<u16>() else {
                            error!("Invalid port: {port_str}");
                            if let Ok(mut err) = err_arc.write() {
                                *err = Some(format!("Invalid port: {port_str}"));
                            }
                            pending.store(false, Ordering::SeqCst);
                            ctx.data_mut(|d| {
                                d.insert_temp(form_host_id, name);
                                d.insert_temp(form_port_id, port_str);
                            });
                            return;
                        };

                        tokio::spawn(async move {
                            let tracker = Tracker { host: name, port };
                            match tracker.as_with_key().await {
                                Ok(tracker) => {
                                    if let Ok(mut info) = info_arc.write() {
                                        *info = Some(tracker);
                                    }
                                }
                                Err(e) => {
                                    if let Ok(mut err) = err_arc.write() {
                                        *err = Some(format!("Failed to get tracker key: {e}"));
                                    }
                                }
                            }
                            pending.store(false, Ordering::SeqCst);
                        });
                    }

                    ctx.data_mut(|d| {
                        d.insert_temp(form_host_id, form_host);
                        d.insert_temp(form_port_id, form_port);
                    });
                },
            );
        }
    }

    /// Render the bookmarks window when open.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn bookmarks_window(&mut self, ui: &mut egui::Ui) {
        // ── Bookmarks viewport ────────────────────────────────────────────
        if self.windows.bookmarks.open {
            let closer = self.windows.bookmarks.closer();
            let error_arc = self.bookmarks_error.clone();
            let op_pending_arc = self.bookmarks_op_pending.clone();
            let client_arc = self.client.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of("bookmarks"),
                egui::ViewportBuilder::default()
                    .with_title("Bookmarks")
                    .with_inner_size([460.0, 520.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    closer.handle(ctx);
                    if op_pending_arc.load(Ordering::SeqCst) {
                        ctx.request_repaint();
                    }

                    let is_pending = op_pending_arc.load(Ordering::SeqCst);
                    let bookmarks = client_arc.bookmarks();

                    // Form fields live in egui temp data, keyed once here.
                    let name_id = egui::Id::unique("bm_form_name");
                    let host_id = egui::Id::unique("bm_form_host");
                    let port_id = egui::Id::unique("bm_form_port");
                    let display_id = egui::Id::unique("bm_form_display");
                    let user_id = egui::Id::unique("bm_form_user");
                    let pass_id = egui::Id::unique("bm_form_pass");
                    let share_id = egui::Id::unique("bm_form_share");
                    let avatar_id = egui::Id::unique("bm_form_avatar");
                    let profile_field_id = egui::Id::unique("bm_form_profile");
                    let urls_field_id = egui::Id::unique("bm_form_urls");
                    let edit_id = egui::Id::unique("bm_form_edit_index");

                    let mut f_name =
                        ctx.data(|d| d.get_temp::<String>(name_id).unwrap_or_default());
                    let mut f_host =
                        ctx.data(|d| d.get_temp::<String>(host_id).unwrap_or_default());
                    let mut f_port = ctx.data(|d| {
                        d.get_temp::<String>(port_id)
                            .unwrap_or_else(|| SERVER_DEFAULT_PORT.to_string())
                    });
                    let mut f_display =
                        ctx.data(|d| d.get_temp::<String>(display_id).unwrap_or_default());
                    let mut f_user =
                        ctx.data(|d| d.get_temp::<String>(user_id).unwrap_or_default());
                    let mut f_pass =
                        ctx.data(|d| d.get_temp::<String>(pass_id).unwrap_or_default());
                    let mut f_share = ctx.data(|d| d.get_temp::<bool>(share_id).unwrap_or(false));
                    let mut f_avatar = ctx
                        .data(|d| d.get_temp::<Option<Vec<u8>>>(avatar_id))
                        .flatten();
                    let mut f_profile =
                        ctx.data(|d| d.get_temp::<String>(profile_field_id).unwrap_or_default());
                    let mut f_urls = ctx.data(|d| {
                        d.get_temp::<Vec<(String, String)>>(urls_field_id)
                            .unwrap_or_default()
                    });
                    let mut edit_index =
                        ctx.data(|d| d.get_temp::<Option<usize>>(edit_id)).flatten();

                    let mut delete_request: Option<usize> = None;
                    let mut edit_request: Option<usize> = None;
                    let mut save_request = false;
                    let mut cancel_request = false;

                    egui::CentralPanel::default().show(ctx, |ui| {
                        if is_pending {
                            ui.horizontal(|ui| {
                                ui.add(egui::Spinner::new());
                                ui.label("Working...");
                            });
                        } else {
                            let Ok(error_msg) = error_arc.read() else {
                                error!("Failed to read bookmarks error state");
                                return;
                            };
                            if let Some(err) = error_msg.clone() {
                                ui.colored_label(egui::Color32::RED, err);
                            }
                        }

                        ui.separator();

                        egui::ScrollArea::vertical()
                            .max_height(240.0)
                            .show(ui, |ui| {
                                if bookmarks.is_empty() {
                                    ui.label(egui::RichText::new("No bookmarks yet.").weak());
                                }
                                for (i, bookmark) in bookmarks.iter().enumerate() {
                                    ui.group(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(egui::RichText::new(&bookmark.name).strong());
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "{}:{}",
                                                    bookmark.server.host, bookmark.server.port
                                                ))
                                                .monospace()
                                                .weak(),
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(egui::Align::Center),
                                                |ui| {
                                                    if !is_pending && ui.button("Delete").clicked()
                                                    {
                                                        delete_request = Some(i);
                                                    }
                                                    if !is_pending && ui.button("Edit").clicked() {
                                                        edit_request = Some(i);
                                                    }
                                                },
                                            );
                                        });
                                        if !bookmark.display_name.is_empty() {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "as {}",
                                                    bookmark.display_name
                                                ))
                                                .weak(),
                                            );
                                        }
                                        if let Some(auth) = &bookmark.auth {
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "Username: {}",
                                                    auth.username
                                                ))
                                                .weak(),
                                            );
                                        }

                                        // The server key is hidden until asked for.
                                        let show_key_id = egui::Id::unique(("bm_show_key", i));
                                        let mut show_key = ui
                                            .data(|d| d.get_temp::<bool>(show_key_id))
                                            .unwrap_or(false);
                                        if ui
                                            .button(if show_key { "Hide key" } else { "Show key" })
                                            .clicked()
                                        {
                                            show_key = !show_key;
                                            ui.data_mut(|d| {
                                                d.insert_temp(show_key_id, show_key);
                                            });
                                        }
                                        if show_key {
                                            let key = &bookmark.server.key;
                                            let key_hex = base64::Engine::encode(
                                                &base64::engine::general_purpose::STANDARD,
                                                key.as_bytes(),
                                            );
                                            let key_sha256 = key.fingerprint();
                                            ui.label(egui::RichText::new("Key (base64):").strong());
                                            egui::ScrollArea::vertical()
                                                .id_salt(("bm_key_hex", i))
                                                .max_height(48.0)
                                                .show(ui, |ui| {
                                                    ui.add(
                                                        egui::Label::new(
                                                            egui::RichText::new(&key_hex)
                                                                .monospace()
                                                                .size(10.0),
                                                        )
                                                        .wrap(),
                                                    );
                                                });
                                            ui.label(
                                                egui::RichText::new("Fingerprint (SHA-384):")
                                                    .strong(),
                                            );
                                            ui.add(
                                                egui::Label::new(
                                                    egui::RichText::new(&key_sha256)
                                                        .monospace()
                                                        .size(10.0),
                                                )
                                                .wrap(),
                                            );
                                        }
                                    });
                                }
                            });

                        ui.separator();
                        ui.label(
                            egui::RichText::new(if edit_index.is_some() {
                                "Edit Bookmark"
                            } else {
                                "Add Bookmark"
                            })
                            .strong(),
                        );
                        egui::Grid::new("bookmark_form_grid")
                            .num_columns(2)
                            .spacing([8.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("Server name:");
                                ui.add(
                                    egui::TextEdit::singleline(&mut f_name)
                                        .hint_text("fetched from server if blank"),
                                );
                                ui.end_row();
                                ui.label("Host:");
                                ui.text_edit_singleline(&mut f_host);
                                ui.end_row();
                                ui.label("Port:");
                                ui.add(egui::TextEdit::singleline(&mut f_port).desired_width(60.0));
                                ui.end_row();
                                ui.label("Display name:");
                                ui.text_edit_singleline(&mut f_display);
                                ui.end_row();
                                ui.label("Username:");
                                ui.text_edit_singleline(&mut f_user);
                                ui.end_row();
                                ui.label("Password:");
                                ui.add(egui::TextEdit::singleline(&mut f_pass).password(true));
                                ui.end_row();
                                ui.label("Share local time:");
                                ui.checkbox(&mut f_share, "");
                                ui.end_row();
                                ui.label("Profile:");
                                ui.vertical(|ui| {
                                    ui.add(
                                        egui::TextEdit::multiline(&mut f_profile)
                                            .hint_text("Optional; falls back to your default.")
                                            .desired_rows(2)
                                            .desired_width(220.0),
                                    );
                                });
                                ui.end_row();
                                ui.label("Links:");
                                ui.vertical(|ui| {
                                    urls_editor(ui, "bm_urls", &mut f_urls);
                                    ui.label(
                                        egui::RichText::new(
                                            "Optional; falls back to your default links.",
                                        )
                                        .weak(),
                                    );
                                });
                                ui.end_row();
                                ui.label("Avatar:");
                                ui.vertical(|ui| {
                                    if let Some(bytes) = &f_avatar
                                        && let Some(texture) = avatar_texture(ui.ctx(), bytes)
                                    {
                                        ui.add(
                                            egui::Image::new(&texture)
                                                .fit_to_exact_size(egui::vec2(48.0, 48.0)),
                                        );
                                    }
                                    ui.horizontal(|ui| {
                                        if ui.button("Paste").clicked() {
                                            match load_clipboard_avatar() {
                                                Ok(png) => f_avatar = Some(png),
                                                Err(e) => {
                                                    if let Ok(mut err) = error_arc.write() {
                                                        *err = Some(format!("Paste failed: {e}"));
                                                    }
                                                }
                                            }
                                        }
                                        if ui.button("File…").clicked() {
                                            match load_file_avatar() {
                                                Ok(Some(png)) => f_avatar = Some(png),
                                                Ok(None) => {}
                                                Err(e) => {
                                                    if let Ok(mut err) = error_arc.write() {
                                                        *err = Some(format!(
                                                            "Could not load image: {e}"
                                                        ));
                                                    }
                                                }
                                            }
                                        }
                                        if f_avatar.is_some() && ui.button("Clear").clicked() {
                                            f_avatar = None;
                                        }
                                    });
                                    ui.label(
                                        egui::RichText::new(
                                            "Optional; falls back to your default avatar.",
                                        )
                                        .weak(),
                                    );
                                });
                                ui.end_row();
                            });

                        ui.add_space(4.0);
                        // The server name may be left blank; it is fetched from
                        // the server when the bookmark is saved.
                        let can_save =
                            !is_pending && !f_host.is_empty() && f_port.parse::<u16>().is_ok();
                        ui.horizontal(|ui| {
                            let save_label = if edit_index.is_some() { "Save" } else { "Add" };
                            if ui
                                .add_enabled(can_save, egui::Button::new(save_label))
                                .clicked()
                            {
                                save_request = true;
                            }
                            if edit_index.is_some() && ui.button("Cancel").clicked() {
                                cancel_request = true;
                            }
                        });
                    });

                    // Load a bookmark into the form for editing.
                    if let Some(i) = edit_request
                        && let Some(bookmark) = bookmarks.get(i)
                    {
                        f_name.clone_from(&bookmark.name);
                        f_host.clone_from(&bookmark.server.host);
                        f_port = bookmark.server.port.to_string();
                        f_display.clone_from(&bookmark.display_name);
                        f_user = bookmark
                            .auth
                            .as_ref()
                            .map(|a| a.username.clone())
                            .unwrap_or_default();
                        f_pass = bookmark
                            .auth
                            .as_ref()
                            .map(|a| a.password.clone())
                            .unwrap_or_default();
                        f_share = bookmark.share_time;
                        f_avatar.clone_from(&bookmark.avatar);
                        f_profile.clone_from(&bookmark.profile);
                        f_urls = map_to_pairs(&bookmark.urls);
                        edit_index = Some(i);
                    }

                    if cancel_request {
                        f_name.clear();
                        f_host.clear();
                        f_port.clear();
                        f_display.clear();
                        f_user.clear();
                        f_pass.clear();
                        f_share = false;
                        f_avatar = None;
                        f_profile.clear();
                        f_urls.clear();
                        edit_index = None;
                    }

                    if let Some(i) = delete_request {
                        // If the deleted entry was being edited, leave edit mode.
                        if edit_index == Some(i) {
                            f_name.clear();
                            f_host.clear();
                            f_port.clear();
                            f_display.clear();
                            f_user.clear();
                            f_pass.clear();
                            f_share = false;
                            f_avatar = None;
                            f_profile.clear();
                            f_urls.clear();
                            edit_index = None;
                        }
                        let client = client_arc.clone();
                        let err_arc = error_arc.clone();
                        let pending = op_pending_arc.clone();
                        pending.store(true, Ordering::SeqCst);
                        tokio::spawn(async move {
                            if let Err(e) = client.remove_bookmark_by_index(i).await
                                && let Ok(mut err) = err_arc.write()
                            {
                                *err = Some(e.to_string());
                            }
                            pending.store(false, Ordering::SeqCst);
                        });
                    }

                    if save_request && let Ok(port) = f_port.parse::<u16>() {
                        // Reuse the stored key when the address is unchanged;
                        // otherwise fetch the server's key.
                        let key_reuse = edit_index
                            .and_then(|i| bookmarks.get(i))
                            .filter(|b| b.server.host == f_host && b.server.port == port)
                            .map(|b| b.server.key.clone());

                        let name = std::mem::take(&mut f_name);
                        let host = std::mem::take(&mut f_host);
                        let display = std::mem::take(&mut f_display);
                        let user = std::mem::take(&mut f_user);
                        let pass = std::mem::take(&mut f_pass);
                        let share = f_share;
                        let avatar = std::mem::take(&mut f_avatar);
                        let profile = std::mem::take(&mut f_profile);
                        let urls = pairs_to_map(&std::mem::take(&mut f_urls));
                        let index = edit_index;

                        // Reset the form back to add mode.
                        f_port.clear();
                        f_share = false;
                        edit_index = None;

                        let client = client_arc.clone();
                        let err_arc = error_arc.clone();
                        let pending = op_pending_arc.clone();
                        pending.store(true, Ordering::SeqCst);
                        if let Ok(mut err) = err_arc.write() {
                            *err = None;
                        }

                        tokio::spawn(async move {
                            let key = match key_reuse {
                                Some(key) => Ok(key),
                                None => Client::fetch_server_key(&host, port).await,
                            };
                            let key = match key {
                                Ok(key) => key,
                                Err(e) => {
                                    if let Ok(mut err) = err_arc.write() {
                                        *err = Some(format!("Failed to get server key: {e}"));
                                    }
                                    pending.store(false, Ordering::SeqCst);
                                    return;
                                }
                            };

                            // Fetch the server's name when the user left it blank.
                            let name = if name.is_empty() {
                                let handshake_auth =
                                    (!user.is_empty() || !pass.is_empty()).then(|| {
                                        UserAuthentication {
                                            username: user.clone(),
                                            password: pass.clone(),
                                        }
                                    });
                                match Client::fetch_server_info(&host, port, &key, handshake_auth)
                                    .await
                                {
                                    Ok(info) => info.name,
                                    Err(e) => {
                                        if let Ok(mut err) = err_arc.write() {
                                            *err =
                                                Some(format!("Failed to fetch server name: {e}"));
                                        }
                                        pending.store(false, Ordering::SeqCst);
                                        return;
                                    }
                                }
                            } else {
                                name
                            };

                            let auth = (!user.is_empty() || !pass.is_empty()).then(|| UserAuth {
                                username: user,
                                password: pass,
                            });
                            let entry = BookmarkEntry {
                                server: KnownHost { host, port, key },
                                name,
                                display_name: display,
                                profile,
                                urls,
                                auth,
                                share_time: share,
                                avatar,
                            };
                            let result = if let Some(i) = index {
                                client.update_bookmark(i, &entry).await
                            } else {
                                client.add_bookmark(&entry).await
                            };
                            if let Err(e) = result
                                && let Ok(mut err) = err_arc.write()
                            {
                                *err = Some(e.to_string());
                            }
                            pending.store(false, Ordering::SeqCst);
                        });
                    }

                    ctx.data_mut(|d| {
                        d.insert_temp(name_id, f_name);
                        d.insert_temp(host_id, f_host);
                        d.insert_temp(port_id, f_port);
                        d.insert_temp(display_id, f_display);
                        d.insert_temp(user_id, f_user);
                        d.insert_temp(pass_id, f_pass);
                        d.insert_temp(share_id, f_share);
                        d.insert_temp(avatar_id, f_avatar);
                        d.insert_temp(profile_field_id, f_profile);
                        d.insert_temp(urls_field_id, f_urls);
                        d.insert_temp(edit_id, edit_index);
                    });
                },
            );
        }
    }

    /// Render the tracker-advertised-servers window when open.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn tracker_servers_window(&mut self, ui: &mut egui::Ui) {
        // ── Tracker Servers viewport ──────────────────────────────────────
        if self.windows.tracker_servers.open {
            let closer = self.windows.tracker_servers.closer();
            let servers_arc = self.tracker_servers.clone();
            let pending_server_arc = self.pending_server.clone();
            let connect_error_arc = self.connect_error.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of("tracker_servers"),
                egui::ViewportBuilder::default()
                    .with_title("Tracker Servers")
                    .with_inner_size([780.0, 400.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    closer.handle(ctx);
                    // The listing is pushed by the trackers; repaint periodically
                    // so those updates show up promptly.
                    ctx.request_repaint_after(std::time::Duration::from_millis(500));

                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.horizontal(|ui| {
                            ui.heading("Servers via Trackers");
                            ui.add_space(8.0);
                            ui.label(
                                egui::RichText::new("live")
                                    .small()
                                    .color(egui::Color32::from_rgb(0x4c, 0xaf, 0x50)),
                            );
                        });
                        ui.separator();

                        let Ok(servers) = servers_arc.read() else {
                            error!("Failed to read tracker servers");
                            return;
                        };

                        if servers.is_empty() {
                            ui.label(
                                "No servers found. Make sure trackers are configured and reachable.",
                            );
                        } else {
                            egui::ScrollArea::both().show(ui, |ui| {
                                egui::Grid::new("tracker_servers_grid")
                                    .striped(true)
                                    .spacing([12.0, 4.0])
                                    .show(ui, |ui| {
                                        ui.label(egui::RichText::new("Name").strong());
                                        ui.label(egui::RichText::new("Version").strong());
                                        ui.label(egui::RichText::new("Address").strong());
                                        ui.label(egui::RichText::new("Users").strong());
                                        ui.label(egui::RichText::new("Uptime").strong());
                                        ui.label(egui::RichText::new("Description").strong());
                                        ui.label(egui::RichText::new("").strong());
                                        ui.end_row();

                                        for server in servers.iter() {
                                            let name = ui.label(
                                                egui::RichText::new(server_list_name(
                                                    &server.name,
                                                    server.anonymous,
                                                ))
                                                .strong(),
                                            );
                                            if !server.anonymous {
                                                name.on_hover_text(LOCKED_SERVER_HINT);
                                            }
                                            ui.label(
                                                egui::RichText::new(format!(
                                                    "v{}",
                                                    server.version
                                                ))
                                                .monospace(),
                                            );
                                            ui.label(
                                                egui::RichText::new(&server.url).monospace(),
                                            );
                                            let users = ui.label(server_list_users(
                                                server.users_connected,
                                                server.max_users,
                                            ));
                                            if server.max_users != u16::MAX {
                                                users.on_hover_text(
                                                    "Connected users out of the server's \
                                                     maximum.",
                                                );
                                            }
                                            ui.label(format_uptime(server.uptime()));
                                            ui.label(&server.description);
                                            if let Ok(ServerUrl { host, port, .. }) =
                                                parse_server_url(&server.url)
                                            {
                                                if ui.button("Connect").clicked() {
                                                    if let Ok(mut p) =
                                                        pending_server_arc.write()
                                                    {
                                                        *p = Some(PendingServer {
                                                            host,
                                                            port,
                                                            key: Some(server.key.clone()),
                                                            name: server.name.clone(),
                                                            anonymous_allowed: server.anonymous,
                                                        });
                                                    }
                                                    if let Ok(mut e) =
                                                        connect_error_arc.write()
                                                    {
                                                        *e = None;
                                                    }
                                                }
                                            } else {
                                                ui.label("—");
                                            }
                                            ui.end_row();
                                        }
                                    });
                            });
                        }
                    });
                },
            );
        }
    }

    /// Render the per-server login window when open.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn login_window(&mut self, ui: &mut egui::Ui) {
        // ── Login window ──────────────────────────────────────────────────
        let pending_info: Option<PendingServer> =
            self.pending_server.read().ok().and_then(|p| p.clone());

        if let Some(server) = pending_info {
            let closer = self.windows.login_closed.clone();
            let pending_arc = self.pending_server.clone();
            let connect_pending = self.connect_pending.clone();
            let connect_error = self.connect_error.clone();
            let active_conns = self.active_connections.clone();
            let client = self.client.clone();
            let default_name = self.default_display_name.clone();
            let default_share = self.default_share_timezone;

            ui.ctx().show_viewport_deferred(
                login_viewport(),
                egui::ViewportBuilder::default()
                    .with_title(format!("Connect to {}", server.name))
                    .with_inner_size([360.0, 250.0])
                    .with_resizable(false),
                move |ctx, _class| {
                    closer.handle(ctx);
                    if connect_pending.load(Ordering::SeqCst) {
                        ctx.request_repaint();
                    }

                    let login_name_id = egui::Id::unique("login_display_name");
                    let login_user_id = login_username_id();
                    let login_pass_id = login_password_id();
                    let login_share_id = egui::Id::unique("login_share_time");

                    let mut display_name: String = ctx.data(|d| {
                        d.get_temp(login_name_id)
                            .unwrap_or_else(|| default_name.clone())
                    });
                    let mut username: String =
                        ctx.data(|d| d.get_temp(login_user_id).unwrap_or_default());
                    let mut password: String =
                        ctx.data(|d| d.get_temp(login_pass_id).unwrap_or_default());
                    let mut share_time: bool =
                        ctx.data(|d| d.get_temp(login_share_id).unwrap_or(default_share));

                    let is_pending = connect_pending.load(Ordering::SeqCst);
                    let conn_error: Option<String> =
                        connect_error.read().ok().and_then(|e| e.clone());

                    let mut connect_clicked = false;
                    let mut cancel_clicked = false;

                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.label(format!(
                            "{}  ({}:{})",
                            server.name, server.host, server.port
                        ));
                        ui.separator();

                        if is_pending {
                            ui.horizontal(|ui| {
                                ui.add(egui::Spinner::new());
                                ui.label("Connecting…");
                            });
                            return;
                        }

                        if let Some(ref err) = conn_error {
                            ui.colored_label(egui::Color32::RED, err);
                            ui.separator();
                        }

                        // Servers that don't allow guests require credentials.
                        let credentials_required = !server.anonymous_allowed;
                        if credentials_required {
                            ui.label(
                                egui::RichText::new(LOCKED_SERVER_HINT)
                                    .small()
                                    .color(egui::Color32::from_rgb(0xff, 0xa5, 0x00)),
                            );
                            ui.add_space(4.0);
                        }

                        egui::Grid::new("login_form_grid")
                            .num_columns(2)
                            .spacing([8.0, 6.0])
                            .show(ui, |ui| {
                                ui.label("Display name:");
                                ui.text_edit_singleline(&mut display_name);
                                ui.end_row();

                                ui.label("Share local time:");
                                ui.checkbox(&mut share_time, "");
                                ui.end_row();

                                ui.label("Username:");
                                ui.text_edit_singleline(&mut username);
                                ui.end_row();

                                ui.label("Password:");
                                ui.add(egui::TextEdit::singleline(&mut password).password(true));
                                ui.end_row();
                            });

                        ui.add_space(8.0);

                        // A display name is always needed; guests-disallowed
                        // servers additionally require a username and password.
                        let has_credentials = !username.is_empty() && !password.is_empty();
                        let can_connect =
                            !display_name.is_empty() && (!credentials_required || has_credentials);

                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(can_connect, egui::Button::new("Connect"))
                                .clicked()
                            {
                                connect_clicked = true;
                            }
                            if ui.button("Cancel").clicked() {
                                cancel_clicked = true;
                            }
                        });
                    });

                    ctx.data_mut(|d| {
                        d.insert_temp(login_name_id, display_name.clone());
                        d.insert_temp(login_user_id, username.clone());
                        d.insert_temp(login_pass_id, password.clone());
                        d.insert_temp(login_share_id, share_time);
                    });

                    if cancel_clicked {
                        if let Ok(mut p) = pending_arc.write() {
                            *p = None;
                        }
                        if let Ok(mut e) = connect_error.write() {
                            *e = None;
                        }
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    } else if connect_clicked {
                        let auth = (!username.is_empty()).then_some(UserAuthentication {
                            username: username.clone(),
                            password: password.clone(),
                        });
                        spawn_connect(
                            client.clone(),
                            active_conns.clone(),
                            connect_pending.clone(),
                            connect_error.clone(),
                            Some(pending_arc.clone()),
                            server.host.clone(),
                            server.port,
                            share_time,
                            display_name,
                            auth,
                            server.key.clone(),
                            // No per-server avatar here; connect falls back to the
                            // client's default avatar.
                            None,
                            // Likewise no per-server profile override; connect
                            // falls back to the client's default profile/links.
                            String::new(),
                            BTreeMap::new(),
                        );
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                },
            );
        }
    }

    /// Drop connections whose listener has ended.
    #[inline]
    fn prune_dead_connections(&mut self) {
        // ── Prune dead connections ────────────────────────────────────────
        // A connection whose listener has ended (the server closed it or kicked
        // us) is removed so it no longer appears in the servers list, as if we
        // had never connected. Its socket is released here and, asynchronously,
        // from the client's own connection list.
        {
            let mut removed_any = false;
            if let Ok(mut conns) = self.active_connections.write() {
                let before = conns.len();
                conns.retain(|conn| conn.connected_since().is_some());
                removed_any = conns.len() != before;
            }
            if removed_any {
                let client = self.client.clone();
                tokio::spawn(async move {
                    client.prune_disconnected().await;
                });
            }
        }
    }

    /// Snapshot the active connections for this frame's per-server windows.
    #[inline]
    fn snapshot_connections(&mut self) -> Vec<ConnSnapshot> {
        // ── Snapshot active connections ───────────────────────────────────
        // (stable key = hash of the server's public key, display name,
        //  still-connected flag, and a clone of the connection).
        // Clone the handles out from under the std RwLock first so the guard is
        // released before building the snapshot. server_info()/connected_users()
        // are synchronous reads, so no async runtime is touched on this thread.
        let conns: Vec<ConclaveConnection> = self
            .active_connections
            .read()
            .map(|c| c.clone())
            .unwrap_or_default();

        // Server public keys shared by more than one connection, so those
        // windows can be disambiguated by the user's display name.
        let mut server_counts: HashMap<String, usize> = HashMap::new();
        for conn in &conns {
            *server_counts
                .entry(conn.server_info().key.fingerprint())
                .or_default() += 1;
        }

        // Each snapshot is keyed uniquely per connection (server key + a
        // process-unique connection id) so two connections to the same server
        // don't collide on egui window/viewport ids or temp state.
        let conn_snapshots: Vec<(String, String, bool, ConclaveConnection)> = conns
            .into_iter()
            .map(|conn| {
                let info = conn.server_info();
                let server_key = info.key.fingerprint();
                let active = conn.connected_since().is_some();
                let key = format!("{server_key}:{}", conn.local_id());
                let name = if server_counts.get(&server_key).is_some_and(|&n| n > 1) {
                    format!("{} ({})", info.name, conn.display_name())
                } else {
                    info.name
                };
                (key, name, active, conn)
            })
            .collect();

        // Auto-open a user window once per newly-seen server and surface the
        // Connected Servers window when the first connection appears.
        for (key, _, _, _) in &conn_snapshots {
            if self.seen_servers.insert(key.clone()) {
                self.windows.users.open(key.clone());
                self.windows.servers.open = true;
            }
        }

        // Forget servers that are no longer connected so their windows close and
        // a later reconnect re-opens them.
        {
            let live: HashSet<String> = conn_snapshots.iter().map(|(k, ..)| k.clone()).collect();
            self.seen_servers.retain(|k| live.contains(k));
            self.windows.users.retain(|k| live.contains(k));
            self.windows.admin.retain(|k| live.contains(k));
            self.windows.broadcast.retain(|k| live.contains(k));
        }

        conn_snapshots
    }

    /// Render the Connected Servers overview window when open.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn connected_servers_window(&mut self, ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        // ── Connected Servers window ──────────────────────────────────────
        if self.windows.servers.open {
            let closer = self.windows.servers.closer();
            let active_conns = self.active_connections.clone();
            let open_users = self.windows.users.clone();
            let open_admin = self.windows.admin.clone();
            let open_broadcast = self.windows.broadcast.clone();
            let open_files = self.windows.files.clone();
            let open_chats = self.windows.chats.clone();
            let open_forums = self.windows.forums.clone();
            let servers: Vec<ConnSnapshot> = conn_snapshots.to_vec();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of("connected_servers"),
                egui::ViewportBuilder::default()
                    .with_title("Connected Servers")
                    .with_inner_size([300.0, 360.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    closer.handle(ctx);

                    let mut disconnect_key: Option<String> = None;
                    let mut repaint_root = false;

                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.heading("Servers");
                        ui.separator();

                        if servers.is_empty() {
                            ui.label(egui::RichText::new("Not connected to any server.").weak());
                        }

                        for (key, name, active, conn) in &servers {
                            let info = conn.server_info();
                            let is_admin = conn.is_admin();
                            ui.group(|ui| {
                                ui.horizontal(|ui| {
                                    let label = if *active {
                                        name.clone()
                                    } else {
                                        format!("{name} (disconnected)")
                                    };
                                    ui.label(egui::RichText::new(label).strong());
                                    // A per-server actions menu, on the right: open
                                    // any feature the server supports, or disconnect.
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.menu_button(format!("Open {}", glyph::MENU), |ui| {
                                                if ui.button("User list").clicked() {
                                                    open_users.open(key.clone());
                                                    repaint_root = true;
                                                }
                                                // Chat: a submenu of the server's
                                                // rooms when chat is enabled.
                                                if info.chat_enabled {
                                                    let rooms = conn.chatrooms_available();
                                                    ui.menu_button("Chat", |ui| {
                                                        if rooms.is_empty() {
                                                            ui.add_enabled(
                                                                false,
                                                                egui::Button::new(
                                                                    "No chatrooms available",
                                                                ),
                                                            );
                                                        }
                                                        for room in &rooms {
                                                            if ui
                                                                .button(restricted_name(
                                                                    &room.name,
                                                                    &room.restricted_to,
                                                                ))
                                                                .on_hover_text(audience(
                                                                    &room.restricted_to,
                                                                ))
                                                                .clicked()
                                                            {
                                                                open_chats
                                                                    .open((key.clone(), room.id));
                                                                repaint_root = true;
                                                            }
                                                        }
                                                    });
                                                }
                                                if info.sharing_enabled
                                                    && ui.button("Files").clicked()
                                                {
                                                    open_files.open(key.clone());
                                                    repaint_root = true;
                                                }
                                                if info.forums_enabled
                                                    && ui.button("Forums").clicked()
                                                {
                                                    open_forums.open(key.clone());
                                                    repaint_root = true;
                                                }
                                                // The admin panel is offered only for
                                                // connections holding admin rights.
                                                if is_admin && ui.button("Admin").clicked() {
                                                    open_admin.open(key.clone());
                                                    repaint_root = true;
                                                }
                                                if is_admin && ui.button("Broadcast…").clicked() {
                                                    open_broadcast.open(key.clone());
                                                    repaint_root = true;
                                                }
                                                ui.separator();
                                                if ui.button("Disconnect").clicked() {
                                                    disconnect_key = Some(key.clone());
                                                }
                                            });
                                        },
                                    );
                                });
                            });
                        }
                    });

                    if repaint_root {
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }

                    if let Some(key) = disconnect_key {
                        // server_info() is a synchronous (std-lock) read, so it is safe
                        // to match on it while briefly holding the connections write lock.
                        // The window key is `{server_key}:{local_id}`, so reconstruct
                        // it per connection to find the exact one to disconnect.
                        let removed = active_conns.write().ok().and_then(|mut c| {
                            let idx = c.iter().position(|conn| {
                                format!(
                                    "{}:{}",
                                    conn.server_info().key.fingerprint(),
                                    conn.local_id()
                                ) == key
                            });
                            idx.map(|i| c.remove(i))
                        });
                        if let Some(conn) = removed {
                            open_users.remove(&key);
                            tokio::spawn(async move {
                                let _ = conn.disconnect().await;
                            });
                        }
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                },
            );
        }
    }

    /// Render each open per-server user list window.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn user_windows(&mut self, ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        // ── Per-server user windows ───────────────────────────────────────
        let open_keys = self.windows.users.keys();

        for (key, name, _active, conn) in conn_snapshots {
            if !open_keys.contains(key) {
                continue;
            }
            let conn = conn.clone();
            let key_owned = key.clone();
            let title = format!("Users — {name}");
            let windows = self.windows.users.clone();
            let open_dms = self.windows.dms.clone();
            let open_groups = self.windows.groups.clone();
            let active_server = self.active_server.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of(format!("server_users:{key}")),
                egui::ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([420.0, 360.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    note_active_server(&active_server, ctx, &key_owned);
                    windows.handle_close(ctx, &key_owned);

                    let server_info = conn.server_info();
                    let users = conn.get_connected_users();
                    let is_admin = conn.is_admin();
                    let details = conn.user_details();
                    let own_name = conn.display_name();

                    // Which user's detail panel is expanded (by connection id).
                    let selected_id = egui::Id::unique(format!("user_details_sel:{key_owned}"));
                    let selected: Option<u16> = ctx
                        .data(|d| d.get_temp::<Option<u16>>(selected_id))
                        .flatten();

                    // Group conversations: the ones this user is in, and who is
                    // ticked for a new one.
                    let me = conn.my_connection_id();
                    let groups = conn.groups();
                    let picked_id = egui::Id::unique(format!("group_pick:{key_owned}"));
                    let mut picked: Vec<u16> =
                        ctx.data(|d| d.get_temp(picked_id).unwrap_or_default());
                    picked.retain(|id| users.iter().any(|u| u.id == *id));
                    let new_name_id = egui::Id::unique(format!("group_new_name:{key_owned}"));
                    let mut new_name: String =
                        ctx.data(|d| d.get_temp(new_name_id).unwrap_or_default());
                    let mut open_group_request: Option<conclave_common::group_dm::GroupId> = None;
                    let mut start_group = false;

                    let mut details_request: Option<u16> = None;
                    let mut kick_request: Option<u16> = None;
                    let mut clear_selection = false;
                    let mut open_dm_request: Option<u16> = None;

                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.heading(format!("Users on {}", server_info.name));
                        ui.separator();

                        if users.is_empty() {
                            ui.label(egui::RichText::new("No users connected yet.").weak());
                        } else {
                            egui::ScrollArea::vertical()
                                .id_salt(format!("users_scroll:{key_owned}"))
                                .max_height(160.0)
                                .show(ui, |ui| {
                                    egui::Grid::new(format!("users_grid:{key_owned}"))
                                        .striped(true)
                                        .spacing([12.0, 4.0])
                                        .show(ui, |ui| {
                                            ui.label(egui::RichText::new("Name").strong());
                                            ui.label(egui::RichText::new("Connected").strong());
                                            ui.label("");
                                            ui.end_row();

                                            for user in &users {
                                                // Avatar (if any) then the name,
                                                // tinted its groups' colour and
                                                // dulled when idle.
                                                ui.horizontal(|ui| {
                                                    show_avatar(
                                                        ui,
                                                        user.avatar.as_deref(),
                                                        is_idle(user.idle),
                                                    );
                                                    ui.label(styled_name(
                                                        &user.display_name,
                                                        base_name_color(user),
                                                        is_idle(user.idle),
                                                    ));
                                                });
                                                ui.label(format_uptime(user.connected_since));
                                                ui.horizontal(|ui| {
                                                    // The Details button toggles the
                                                    // detail panel for this user.
                                                    let shown = selected == Some(user.id);
                                                    let label =
                                                        if shown { "Hide" } else { "Details" };
                                                    if ui.small_button(label).clicked() {
                                                        if shown {
                                                            clear_selection = true;
                                                        } else {
                                                            details_request = Some(user.id);
                                                        }
                                                    }
                                                    // Open a direct-message window (not
                                                    // to oneself); the lock marks that
                                                    // every conversation is E2E encrypted.
                                                    if user.display_name != own_name
                                                        && ui
                                                            .small_button(format!(
                                                                "{} Message",
                                                                glyph::KEYED
                                                            ))
                                                            .clicked()
                                                    {
                                                        open_dm_request = Some(user.id);
                                                    }
                                                });
                                                ui.end_row();
                                            }
                                        });
                                });
                        }

                        // ── Group conversations ───────────────────────────────
                        ui.separator();
                        ui.label(
                            egui::RichText::new(format!("{} Group conversations", glyph::KEYED))
                                .strong(),
                        );
                        for g in &groups {
                            ui.horizontal(|ui| {
                                if ui.small_button("Open").clicked() {
                                    open_group_request = Some(g.id);
                                }
                                ui.label(g.title());
                            });
                        }
                        let others: Vec<_> = users.iter().filter(|u| Some(u.id) != me).collect();
                        if others.is_empty() {
                            ui.label(egui::RichText::new("Nobody else is connected.").weak());
                        } else {
                            ui.collapsing("Start a group conversation", |ui| {
                                ui.horizontal_wrapped(|ui| {
                                    for user in &others {
                                        let mut on = picked.contains(&user.id);
                                        if ui.checkbox(&mut on, &user.display_name).changed() {
                                            if on {
                                                picked.push(user.id);
                                            } else {
                                                picked.retain(|id| *id != user.id);
                                            }
                                        }
                                    }
                                });
                                ui.horizontal(|ui| {
                                    ui.add(
                                        egui::TextEdit::singleline(&mut new_name)
                                            .char_limit(MAX_GROUP_NAME_BYTES)
                                            .hint_text("Name (optional)"),
                                    );
                                    if ui
                                        .add_enabled(!picked.is_empty(), egui::Button::new("Start"))
                                        .clicked()
                                    {
                                        start_group = true;
                                    }
                                });
                            });
                        }

                        // ── Selected user's detail panel ──────────────────────
                        if let Some(sel) = selected {
                            if let Some(user) = users.iter().find(|u| u.id == sel) {
                                ui.separator();
                                ui.heading(&user.display_name);
                                ui.label(format!(
                                    "Connected: {}",
                                    format_uptime(user.connected_since)
                                ));
                                ui.label(format!("Idle: {}", format_uptime(user.idle)));
                                ui.label(timezone_offset_text(user.timezone, conn.own_timezone()));

                                match details.as_ref().filter(|d| d.connection_id == sel) {
                                    Some(d) => {
                                        if d.groups.is_empty() {
                                            ui.label("Groups: none");
                                        } else {
                                            ui.label(format!("Groups: {}", d.groups.join(", ")));
                                        }
                                        // Administrator-only fields.
                                        if let Some(username) = &d.username {
                                            ui.label(format!("Username: {username}"));
                                        }
                                        if let Some(ip) = &d.ip {
                                            ui.label(format!("IP: {ip}"));
                                        }
                                        // The user's shared profile and links.
                                        profile_view(ui, &d.profile, &d.urls);
                                        if is_admin && ui.button("Kick").clicked() {
                                            kick_request = Some(sel);
                                        }
                                    }
                                    None => {
                                        ui.label(egui::RichText::new("Loading details…").weak());
                                    }
                                }
                            } else {
                                // The selected user is no longer connected.
                                clear_selection = true;
                            }
                        }
                    });

                    // Perform queued actions outside the panel closure.
                    if let Some(group) = open_group_request {
                        open_groups.open((key_owned.clone(), group));
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                    if start_group {
                        // The new conversation's window opens by itself.
                        let peers = std::mem::take(&mut picked);
                        let name = std::mem::take(&mut new_name);
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.create_group(&peers, Some(&name)).await;
                        });
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                    ctx.data_mut(|d| {
                        d.insert_temp(picked_id, picked);
                        d.insert_temp(new_name_id, new_name);
                    });
                    if let Some(peer) = open_dm_request {
                        open_dms.open((key_owned.clone(), peer));
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                    if let Some(id) = details_request {
                        ctx.data_mut(|d| d.insert_temp(selected_id, Some(id)));
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.request_user_details(id).await;
                        });
                    }
                    if let Some(id) = kick_request {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.admin_kick_user(id).await;
                        });
                        ctx.data_mut(|d| d.insert_temp(selected_id, Option::<u16>::None));
                    }
                    if clear_selection {
                        ctx.data_mut(|d| d.insert_temp(selected_id, Option::<u16>::None));
                    }

                    // The server pushes roster changes automatically, and detail
                    // replies arrive asynchronously; repaint frequently so both
                    // are picked up promptly.
                    ctx.request_repaint_after(std::time::Duration::from_millis(200));
                },
            );
        }
    }

    /// Render each open chatroom window.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn chatroom_windows(&mut self, ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        // ── Chatroom windows ──────────────────────────────────────────────
        // Drain close requests (leaving the room) and drop chats whose server
        // has disconnected.
        {
            let live: HashSet<String> = conn_snapshots.iter().map(|(k, ..)| k.clone()).collect();
            let closed = self.windows.chats.drain_closed();
            self.windows.chats.retain(|(k, _)| live.contains(k));
            for (k, room) in closed {
                if let Some((.., conn)) = conn_snapshots.iter().find(|(key, ..)| *key == k) {
                    let conn = conn.clone();
                    tokio::spawn(async move {
                        // The room's window is where its voice is controlled, so
                        // closing it leaves the voice too.
                        if conn.voice_room() == Some(room) {
                            let _ = conn.voice_leave().await;
                        }
                        let _ = conn.chat_leave(room).await;
                    });
                }
            }
        }

        let open_chats = self.windows.chats.keys();

        for (key, room) in open_chats {
            let Some((_, server_name, _, conn)) = conn_snapshots.iter().find(|(k, ..)| *k == key)
            else {
                continue;
            };
            let conn = conn.clone();
            let key_owned = key.clone();
            let room_info = conn
                .chatrooms_available()
                .into_iter()
                .find(|r| r.id == room);
            let restricted_to = room_info
                .as_ref()
                .map(|r| r.restricted_to.clone())
                .unwrap_or_default();
            let room_name = room_info.map_or_else(
                || format!("Room {room}"),
                |r| restricted_name(&r.name, &r.restricted_to),
            );
            // Fold the current topic (and who set it) into the window title.
            let title = match conn.chat_room(room).and_then(|s| s.topic) {
                Some(t) => format!(
                    "{room_name}: {} (set by {}) — {server_name}",
                    t.text, t.set_by
                ),
                None => format!("{room_name} — {server_name}"),
            };
            let windows = self.windows.chats.clone();
            let active_server = self.active_server.clone();
            let show_swatch_time = self.show_swatch_time.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of(format!("chat:{key}:{room}")),
                egui::ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([640.0, 460.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    note_active_server(&active_server, ctx, &key_owned);
                    let show_beats = show_swatch_time.load(Ordering::Relaxed);
                    // Join the room when the window opens and leave when it
                    // closes (the close-drain spawns chat_leave). The joined flag
                    // is reset on close so reopening rejoins.
                    let joined_id = egui::Id::unique(format!("chat_joined:{key_owned}:{room}"));
                    if windows.handle_close(ctx, &(key_owned.clone(), room)) {
                        ctx.data_mut(|d| d.insert_temp(joined_id, false));
                    } else if !ctx.data(|d| d.get_temp::<bool>(joined_id).unwrap_or(false)) {
                        ctx.data_mut(|d| d.insert_temp(joined_id, true));
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.chat_join(room).await;
                        });
                    }

                    let state = conn.chat_room(room).unwrap_or_default();
                    // Name colour and idle state per connected user, so chat
                    // names can be tinted (and dulled when idle) to match, plus
                    // each user's avatar keyed by display name.
                    let roster = conn.get_connected_users();
                    let user_styles: HashMap<String, (Option<egui::Color32>, bool)> = roster
                        .iter()
                        .map(|u| {
                            let style = (base_name_color(u), is_idle(u.idle));
                            (u.display_name.clone(), style)
                        })
                        .collect();
                    let user_avatars: HashMap<String, Vec<u8>> = roster
                        .into_iter()
                        .filter_map(|u| u.avatar.map(|a| (u.display_name, a)))
                        .collect();

                    let input_id = egui::Id::unique(format!("chat_input:{key_owned}:{room}"));
                    let mut input: String = ctx.data(|d| d.get_temp(input_id).unwrap_or_default());
                    let mut send = false;

                    let topic_input_id =
                        egui::Id::unique(format!("chat_topic_input:{key_owned}:{room}"));
                    let mut topic_input: String =
                        ctx.data(|d| d.get_temp(topic_input_id).unwrap_or_default());
                    // Whether the inline topic editor is open for this room.
                    let editing_topic_id =
                        egui::Id::unique(format!("chat_topic_editing:{key_owned}:{room}"));
                    let mut editing_topic: bool =
                        ctx.data(|d| d.get_temp(editing_topic_id).unwrap_or(false));
                    // `None` = no change this frame; `Some(text)` sets the topic
                    // (an empty string clears it).
                    let mut set_topic: Option<String> = None;

                    // Top: the room topic. A pencil button opens an inline editor
                    // (input + Update + Clear); any member may set it. The topic
                    // and who set it also appear in the window title.
                    egui::Panel::top(format!("chat_topic:{key_owned}:{room}")).show(ctx, |ui| {
                        ui.add_space(4.0);
                        if editing_topic {
                            ui.horizontal(|ui| {
                                let response = ui.add(
                                    egui::TextEdit::singleline(&mut topic_input)
                                        .desired_width(ui.available_width() - 180.0)
                                        .hint_text("Room topic"),
                                );
                                let entered = response.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if (ui.button("Update").clicked() || entered)
                                    && !topic_input.trim().is_empty()
                                {
                                    set_topic = Some(std::mem::take(&mut topic_input));
                                    editing_topic = false;
                                }
                                // Clearing sends an empty topic, which the server
                                // interprets as removing it.
                                if ui.button("Clear").clicked() {
                                    set_topic = Some(String::new());
                                    topic_input.clear();
                                    editing_topic = false;
                                }
                                if ui.button(glyph::CROSS).on_hover_text("Cancel").clicked() {
                                    editing_topic = false;
                                }
                            });
                        } else {
                            ui.horizontal_wrapped(|ui| {
                                if ui.button("✏").on_hover_text("Edit topic").clicked() {
                                    // Seed the editor with the current topic text.
                                    topic_input = state
                                        .topic
                                        .as_ref()
                                        .map(|t| t.text.clone())
                                        .unwrap_or_default();
                                    editing_topic = true;
                                }
                                match &state.topic {
                                    Some(t) => {
                                        ui.label(egui::RichText::new(&t.text).strong());
                                        ui.label(
                                            egui::RichText::new(format!("— set by {}", t.set_by))
                                                .weak(),
                                        );
                                    }
                                    None => {
                                        ui.label(egui::RichText::new("No topic set").weak());
                                    }
                                }
                            });
                        }
                        // Who is able to read the room, under the topic that
                        // says what it is for.
                        audience_line(ui, &restricted_to);
                        ui.add_space(4.0);
                    });

                    // Bottom: message composer.
                    egui::Panel::bottom(format!("chat_compose:{key_owned}:{room}")).show(
                        ctx,
                        |ui| {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let response = ui.add(
                                    egui::TextEdit::singleline(&mut input)
                                        .desired_width(ui.available_width() - 60.0)
                                        .hint_text("Message"),
                                );
                                let entered = response.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if (ui.button("Send").clicked() || entered)
                                    && !input.trim().is_empty()
                                {
                                    send = true;
                                }
                            });
                            ui.add_space(4.0);
                        },
                    );

                    // Right: the room's user list.
                    egui::Panel::right(format!("chat_users:{key_owned}:{room}"))
                        .resizable(true)
                        .default_size(140.0)
                        .show(ctx, |ui| {
                            ui.heading("Users");
                            ui.separator();
                            egui::ScrollArea::vertical().show(ui, |ui| {
                                for user in &state.users {
                                    let (color, idle) =
                                        user_styles.get(user).copied().unwrap_or((None, false));
                                    ui.horizontal(|ui| {
                                        show_avatar(
                                            ui,
                                            user_avatars.get(user).map(Vec::as_slice),
                                            idle,
                                        );
                                        ui.label(styled_name(user, color, idle));
                                    });
                                }
                            });
                            if conn.server_info().voice_enabled {
                                ui.add_space(8.0);
                                voice_panel(ui, &conn, room);
                            }
                        });

                    // Which reactions are this user's own is a matter of
                    // connection id: two people may share a display name.
                    let me = conn.my_connection_id();
                    let mut react: Option<(u32, ReactionClick)> = None;

                    // Center: the conversation.
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                for line in &state.lines {
                                    match line {
                                        ChatLine::System(text) => {
                                            ui.label(egui::RichText::new(text).weak().italics());
                                        }
                                        ChatLine::Notice { time, text } => {
                                            ui.horizontal_wrapped(|ui| {
                                                ui.label(
                                                    egui::RichText::new(
                                                        time.strftime("%H:%M:%S").to_string(),
                                                    )
                                                    .weak()
                                                    .monospace(),
                                                );
                                                if show_beats {
                                                    beat_label(ui, time.timestamp());
                                                }
                                                ui.label(
                                                    egui::RichText::new(text).weak().italics(),
                                                );
                                            });
                                        }
                                        ChatLine::Message {
                                            time,
                                            id,
                                            display_name,
                                            message,
                                            ..
                                        } => {
                                            // The message and its reactions are
                                            // two rows of one entry, so they
                                            // are scoped together with no gap
                                            // between them: the reactions
                                            // belong to the line above, not to
                                            // the space between messages.
                                            ui.scope(|ui| {
                                                ui.spacing_mut().item_spacing.y = 0.0;
                                                ui.horizontal_wrapped(|ui| {
                                                    let idle = user_styles
                                                        .get(display_name)
                                                        .is_some_and(|(_, idle)| *idle);
                                                    show_avatar(
                                                        ui,
                                                        user_avatars
                                                            .get(display_name)
                                                            .map(Vec::as_slice),
                                                        idle,
                                                    );
                                                    ui.label(
                                                        egui::RichText::new(
                                                            time.strftime("%H:%M:%S").to_string(),
                                                        )
                                                        .weak()
                                                        .monospace(),
                                                    );
                                                    if show_beats {
                                                        beat_label(ui, time.timestamp());
                                                    }
                                                    ui.label(
                                                        egui::RichText::new(format!(
                                                            "{display_name}:"
                                                        ))
                                                        .strong(),
                                                    );
                                                    ui.label(message);
                                                });
                                                // Indented clear of the avatar,
                                                // so the row reads as sitting
                                                // under the message rather than
                                                // under the name.
                                                ui.horizontal_wrapped(|ui| {
                                                    ui.add_space(AVATAR_EDGE);
                                                    let tallies = line.reaction_tallies(me);
                                                    if let Some(click) =
                                                        compact_reaction_row(ui, &tallies)
                                                    {
                                                        react = Some((*id, click));
                                                    }
                                                });
                                            });
                                        }
                                    }
                                }
                            });
                    });

                    if send {
                        let message = std::mem::take(&mut input);
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.chat_send(room, message).await;
                        });
                    }
                    if let Some((message, click)) = react {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn
                                .chat_react(room, message, &click.emoji, click.add)
                                .await;
                        });
                    }
                    if let Some(topic) = set_topic {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.chat_set_topic(room, topic).await;
                        });
                    }
                    ctx.data_mut(|d| {
                        d.insert_temp(input_id, input);
                        d.insert_temp(topic_input_id, topic_input);
                        d.insert_temp(editing_topic_id, editing_topic);
                    });
                    // Messages arrive asynchronously; repaint so they show promptly.
                    ctx.request_repaint_after(std::time::Duration::from_millis(150));
                },
            );
        }
    }

    /// Render each open direct-message window.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn dm_windows(&mut self, ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        // ── Direct-message windows ────────────────────────────────────────
        // Drain close requests and drop windows whose server disconnected.
        {
            let live: HashSet<String> = conn_snapshots.iter().map(|(k, ..)| k.clone()).collect();
            self.windows.dms.drain_closed();
            self.windows.dms.retain(|(k, _)| live.contains(k));
        }

        // Auto-open a window for any peer that just sent a direct message and
        // does not already have one open.
        for (key, _, _, conn) in conn_snapshots {
            let requests = conn.take_dm_open_requests();
            if requests.is_empty() {
                continue;
            }
            for peer in requests {
                self.windows.dms.open((key.clone(), peer));
            }
        }
        // Poll while connected so inbound messages surface even when the main
        // window is otherwise idle.
        if !conn_snapshots.is_empty() {
            ui.ctx()
                .request_repaint_after(std::time::Duration::from_millis(300));
        }

        let open_dms = self.windows.dms.keys();

        for (key, peer) in open_dms {
            let Some((_, server_name, _, conn)) = conn_snapshots.iter().find(|(k, ..)| *k == key)
            else {
                continue;
            };
            let conn = conn.clone();
            let key_owned = key.clone();
            let own_name = conn.display_name();
            let peer_name = conn
                .get_connected_users()
                .into_iter()
                .find(|u| u.id == peer)
                .map_or_else(|| format!("#{peer}"), |u| u.display_name);
            // A fingerprint means the peer is still on the roster, so there is a
            // key to encrypt to. Once they leave, nothing more can be sent.
            let fingerprint = conn.peer_key_fingerprint(peer);
            let present = fingerprint.is_some();
            let title = format!("DM {peer_name} — {server_name}");
            let windows = self.windows.dms.clone();
            let active_server = self.active_server.clone();
            let show_swatch_time = self.show_swatch_time.clone();

            // The window is identified by server name plus both display names,
            // as requested.
            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of(format!("dm:{server_name}:{own_name}:{peer_name}")),
                egui::ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([460.0, 420.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    note_active_server(&active_server, ctx, &key_owned);
                    let show_beats = show_swatch_time.load(Ordering::Relaxed);
                    windows.handle_close(ctx, &(key_owned.clone(), peer));

                    let thread = conn.dm_thread(peer);
                    let input_id = egui::Id::unique(format!("dm_input:{key_owned}:{peer}"));
                    let mut input: String = ctx.data(|d| d.get_temp(input_id).unwrap_or_default());
                    let mut send = false;
                    let mut offer: Option<std::path::PathBuf> = None;

                    // Top: encryption status and the peer's key fingerprint.
                    egui::Panel::top(format!("dm_status:{key_owned}:{peer}")).show(ctx, |ui| {
                        ui.add_space(2.0);
                        ui.label(
                            egui::RichText::new(format!("{} End-to-end encrypted", glyph::KEYED))
                                .color(egui::Color32::from_rgb(0x33, 0xaa, 0x33))
                                .strong(),
                        );
                        if let Some(fp) = &fingerprint {
                            ui.label(
                                egui::RichText::new(format!("Key: {fp}"))
                                    .weak()
                                    .monospace()
                                    .small(),
                            );
                        } else {
                            ui.label(
                                egui::RichText::new("This user has disconnected")
                                    .color(egui::Color32::from_rgb(0xcc, 0x88, 0x00)),
                            );
                        }
                        ui.add_space(2.0);
                    });

                    // Bottom: message composer.
                    egui::Panel::bottom(format!("dm_compose:{key_owned}:{peer}")).show(ctx, |ui| {
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            let response = ui.add(
                                egui::TextEdit::singleline(&mut input)
                                    .desired_width(ui.available_width() - 100.0)
                                    .hint_text("Message"),
                            );
                            let entered = response.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter));
                            if (ui.button("Send").clicked() || entered) && !input.trim().is_empty()
                            {
                                send = true;
                            }
                            // The peer decides whether to accept; nothing leaves
                            // this machine until they do. A file is only ever
                            // sent encrypted, so a peer who has left cannot be
                            // offered one at all.
                            let attach = ui.add_enabled(present, egui::Button::new("📎"));
                            let attach = if present {
                                attach.on_hover_text("Offer a file to this user")
                            } else {
                                attach.on_disabled_hover_text(
                                    "This user has disconnected, so a file cannot be encrypted to them",
                                )
                            };
                            if attach.clicked() {
                                offer = rfd::FileDialog::new().pick_file();
                            }
                        });
                        ui.add_space(4.0);
                    });

                    // A reaction is sent once the thread is no longer borrowed.
                    let mut react: Option<(u32, bool, ReactionClick)> = None;

                    // Center: the conversation.
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                for msg in &thread {
                                    // A message and its reactions are two rows
                                    // of one entry, with no gap between them,
                                    // as in a chatroom.
                                    ui.scope(|ui| {
                                        ui.spacing_mut().item_spacing.y = 0.0;
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                egui::RichText::new(
                                                    msg.time.strftime("%H:%M:%S").to_string(),
                                                )
                                                .weak()
                                                .monospace(),
                                            );
                                            if show_beats {
                                                beat_label(ui, msg.time.timestamp());
                                            }
                                            let who = if msg.from_me {
                                                "You"
                                            } else {
                                                peer_name.as_str()
                                            };
                                            match &msg.body {
                                                DmBody::Text(text) => {
                                                    ui.label(
                                                        egui::RichText::new(format!("{who}:"))
                                                            .strong(),
                                                    );
                                                    ui.label(text);
                                                }
                                                // The transfer is looked up fresh
                                                // so the row tracks its progress.
                                                DmBody::File(key) => {
                                                    if let Some(transfer) =
                                                        conn.file_transfer(*key)
                                                    {
                                                        dm_file_entry(ui, &conn, who, &transfer);
                                                    }
                                                }
                                                DmBody::Notice(notice) => {
                                                    ui.label(
                                                        egui::RichText::new(notice)
                                                            .weak()
                                                            .italics(),
                                                    );
                                                }
                                            }
                                        });
                                        // Only something said can be reacted to:
                                        // a notice is this client talking to
                                        // itself, and a transfer is not a remark.
                                        if let Some(id) = msg.id {
                                            ui.horizontal_wrapped(|ui| {
                                                ui.add_space(AVATAR_EDGE);
                                                let tallies =
                                                    msg.reaction_tallies(peer_name.as_str());
                                                if let Some(click) =
                                                    compact_reaction_row(ui, &tallies)
                                                {
                                                    react = Some((id, msg.from_me, click));
                                                }
                                            });
                                        }
                                    });
                                }
                            });
                    });

                    if send {
                        let message = std::mem::take(&mut input);
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.send_dm(peer, message).await;
                        });
                    }
                    if let Some(path) = offer {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.offer_file(peer, &path).await;
                        });
                    }
                    if let Some((message, from_me, click)) = react {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn
                                .react_dm(peer, message, from_me, &click.emoji, click.add)
                                .await;
                        });
                    }
                    ctx.data_mut(|d| d.insert_temp(input_id, input));
                    // Messages arrive asynchronously; repaint so they show promptly.
                    ctx.request_repaint_after(std::time::Duration::from_millis(150));
                },
            );
        }
    }

    /// Render each open group-conversation window.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn group_windows(&mut self, ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        // Drain close requests and drop windows whose server disconnected.
        // Closing a window only hides it: the conversation goes on, and can be
        // reopened from the user list.
        {
            let live: HashSet<String> = conn_snapshots.iter().map(|(k, ..)| k.clone()).collect();
            self.windows.groups.drain_closed();
            self.windows.groups.retain(|(k, _)| live.contains(k));
        }

        // Open a window for any group with new activity.
        for (key, _, _, conn) in conn_snapshots {
            for group in conn.take_group_open_requests() {
                self.windows.groups.open((key.clone(), group));
            }
        }

        for (key, group) in self.windows.groups.keys() {
            let Some((_, server_name, _, conn)) = conn_snapshots.iter().find(|(k, ..)| *k == key)
            else {
                continue;
            };
            // Left (or never joined): nothing to show.
            let Some(conversation) = conn.group(group) else {
                self.windows.groups.remove(&(key, group));
                continue;
            };
            let conn = conn.clone();
            let key_owned = key.clone();
            let title = format!("Group: {} — {server_name}", conversation.title());
            let windows = self.windows.groups.clone();
            let active_server = self.active_server.clone();
            let show_swatch_time = self.show_swatch_time.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of(format!("group:{key}:{group}")),
                egui::ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([480.0, 440.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    note_active_server(&active_server, ctx, &key_owned);
                    let show_beats = show_swatch_time.load(Ordering::Relaxed);
                    windows.handle_close(ctx, &(key_owned.clone(), group));

                    let Some(conversation) = conn.group(group) else {
                        return;
                    };
                    let me = conn.my_connection_id();
                    let input_id = egui::Id::unique(format!("group_input:{key_owned}:{group}"));
                    let mut input: String = ctx.data(|d| d.get_temp(input_id).unwrap_or_default());
                    let mut send = false;
                    let mut offer: Option<std::path::PathBuf> = None;
                    let mut invite: Option<u16> = None;
                    let mut leave = false;
                    // Renaming: whether the editor is open, and what's typed in it.
                    let editing_id =
                        egui::Id::unique(format!("group_renaming:{key_owned}:{group}"));
                    let draft_id = egui::Id::unique(format!("group_rename:{key_owned}:{group}"));
                    let mut editing: bool = ctx.data(|d| d.get_temp(editing_id).unwrap_or(false));
                    let mut draft: String = ctx.data(|d| d.get_temp(draft_id).unwrap_or_default());
                    let mut rename: Option<Option<String>> = None;

                    // Top: name, encryption status, members, and membership actions.
                    egui::Panel::top(format!("group_status:{key_owned}:{group}")).show(ctx, |ui| {
                        ui.add_space(2.0);
                        if editing {
                            ui.horizontal(|ui| {
                                let response = ui.add(
                                    egui::TextEdit::singleline(&mut draft)
                                        .char_limit(MAX_GROUP_NAME_BYTES)
                                        .hint_text("Conversation name"),
                                );
                                let entered = response.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if ui.button("Save").clicked() || entered {
                                    rename = Some(Some(draft.clone()));
                                }
                                if conversation.name.is_some()
                                    && ui
                                        .button("Remove name")
                                        .on_hover_text(
                                            "Show the conversation by its members' names",
                                        )
                                        .clicked()
                                {
                                    rename = Some(None);
                                }
                                if ui.button("Cancel").clicked() {
                                    editing = false;
                                }
                            });
                        } else {
                            ui.horizontal(|ui| {
                                ui.heading(conversation.title());
                                if ui
                                    .small_button("✏ Rename")
                                    .on_hover_text("Change the name everyone in it sees")
                                    .clicked()
                                {
                                    draft = conversation.name.clone().unwrap_or_default();
                                    editing = true;
                                }
                            });
                        }
                        ui.label(
                            egui::RichText::new(format!("{} End-to-end encrypted", glyph::KEYED))
                                .color(egui::Color32::from_rgb(0x33, 0xaa, 0x33))
                                .strong(),
                        );
                        ui.horizontal_wrapped(|ui| {
                            ui.label(egui::RichText::new("Members:").strong());
                            let names: Vec<String> = conversation
                                .members
                                .iter()
                                .map(|m| {
                                    if Some(m.id) == me {
                                        format!("{} (you)", m.display_name)
                                    } else {
                                        m.display_name.clone()
                                    }
                                })
                                .collect();
                            ui.label(names.join(", "));
                        });
                        ui.horizontal(|ui| {
                            let candidates: Vec<_> = conn
                                .get_connected_users()
                                .into_iter()
                                .filter(|u| Some(u.id) != me && !conversation.has_member(u.id))
                                .collect();
                            ui.add_enabled_ui(!candidates.is_empty(), |ui| {
                                ui.menu_button("Add…", |ui| {
                                    for user in &candidates {
                                        if ui.button(&user.display_name).clicked() {
                                            invite = Some(user.id);
                                        }
                                    }
                                });
                            });
                            if ui
                                .button("Leave")
                                .on_hover_text("Leave this conversation for good")
                                .clicked()
                            {
                                leave = true;
                            }
                        });
                        ui.add_space(2.0);
                    });

                    // Bottom: message composer.
                    let others = conversation.members.iter().any(|m| Some(m.id) != me);
                    egui::Panel::bottom(format!("group_compose:{key_owned}:{group}")).show(
                        ctx,
                        |ui| {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                let response = ui.add(
                                    egui::TextEdit::singleline(&mut input)
                                        .desired_width(ui.available_width() - 100.0)
                                        .hint_text("Message"),
                                );
                                let entered = response.lost_focus()
                                    && ui.input(|i| i.key_pressed(egui::Key::Enter));
                                if (ui.button("Send").clicked() || entered)
                                    && !input.trim().is_empty()
                                {
                                    send = true;
                                }
                                // Each other member is offered the file on its
                                // own and answers for themselves.
                                if ui
                                    .add_enabled(others, egui::Button::new("📎"))
                                    .on_hover_text("Offer a file to everyone in this conversation")
                                    .clicked()
                                {
                                    offer = rfd::FileDialog::new().pick_file();
                                }
                            });
                            ui.add_space(4.0);
                        },
                    );

                    let mut react: Option<(u16, u32, ReactionClick)> = None;

                    // Center: the conversation.
                    egui::CentralPanel::default().show(ctx, |ui| {
                        egui::ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .stick_to_bottom(true)
                            .show(ui, |ui| {
                                for line in &conversation.lines {
                                    ui.scope(|ui| {
                                        ui.spacing_mut().item_spacing.y = 0.0;
                                        ui.horizontal_wrapped(|ui| {
                                            ui.label(
                                                egui::RichText::new(
                                                    line.time.strftime("%H:%M:%S").to_string(),
                                                )
                                                .weak()
                                                .monospace(),
                                            );
                                            if show_beats {
                                                beat_label(ui, line.time.timestamp());
                                            }
                                            let mine = line.author.is_some() && line.author == me;
                                            let who = if mine {
                                                "You".to_string()
                                            } else {
                                                line.author_name.clone()
                                            };
                                            match &line.body {
                                                DmBody::Text(text) => {
                                                    ui.label(
                                                        egui::RichText::new(format!("{who}:"))
                                                            .strong(),
                                                    );
                                                    ui.label(text);
                                                }
                                                DmBody::File(key) => {
                                                    if let Some(transfer) = conn.file_transfer(*key)
                                                    {
                                                        // One row per recipient of a
                                                        // file this user shared.
                                                        let who = if transfer.outgoing {
                                                            format!(
                                                                "You → {}",
                                                                conversation
                                                                    .member_name(transfer.peer)
                                                            )
                                                        } else {
                                                            who
                                                        };
                                                        dm_file_entry(ui, &conn, &who, &transfer);
                                                    }
                                                }
                                                DmBody::Notice(notice) => {
                                                    ui.label(
                                                        egui::RichText::new(notice)
                                                            .weak()
                                                            .italics(),
                                                    );
                                                }
                                            }
                                        });
                                        if let (Some(author), Some(id)) = (line.author, line.id) {
                                            ui.horizontal_wrapped(|ui| {
                                                ui.add_space(AVATAR_EDGE);
                                                let tallies = line.reaction_tallies(me);
                                                if let Some(click) =
                                                    compact_reaction_row(ui, &tallies)
                                                {
                                                    react = Some((author, id, click));
                                                }
                                            });
                                        }
                                    });
                                }
                            });
                    });

                    if send {
                        let message = std::mem::take(&mut input);
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.send_group_message(group, message).await;
                        });
                    }
                    if let Some(path) = offer {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.offer_group_file(group, &path).await;
                        });
                    }
                    if let Some(peer) = invite {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.invite_to_group(group, &[peer]).await;
                        });
                    }
                    if let Some((author, message, click)) = react {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn
                                .react_group(group, author, message, &click.emoji, click.add)
                                .await;
                        });
                    }
                    if leave {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.leave_group(group).await;
                        });
                        windows.remove(&(key_owned.clone(), group));
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                    if let Some(name) = rename {
                        let conn = conn.clone();
                        tokio::spawn(async move {
                            let _ = conn.rename_group(group, name.as_deref()).await;
                        });
                        editing = false;
                        draft.clear();
                        // The window title follows the name.
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                    ctx.data_mut(|d| {
                        d.insert_temp(input_id, input);
                        d.insert_temp(editing_id, editing);
                        d.insert_temp(draft_id, draft);
                    });
                    ctx.request_repaint_after(std::time::Duration::from_millis(150));
                },
            );
        }
    }

    /// Render each open file-browser window.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn file_windows(&mut self, ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        // ── Per-server file-browser windows ───────────────────────────────
        {
            let live: HashSet<String> = conn_snapshots.iter().map(|(k, ..)| k.clone()).collect();
            self.windows.files.drain_closed();
            self.windows.files.retain(|k| live.contains(k));
        }
        let file_open_keys = self.windows.files.keys();

        for (key, name, _active, conn) in conn_snapshots {
            if !file_open_keys.contains(key) {
                continue;
            }
            let conn = conn.clone();
            let key_owned = key.clone();
            let title = format!("Files — {name}");
            let windows = self.windows.files.clone();
            let active_server = self.active_server.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of(format!("server_files:{key}")),
                egui::ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([460.0, 420.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    note_active_server(&active_server, ctx, &key_owned);
                    windows.handle_close(ctx, &key_owned);

                    let path_id = egui::Id::unique(format!("file_path:{key_owned}"));
                    let req_id = egui::Id::unique(format!("file_req:{key_owned}"));
                    let status_id = egui::Id::unique(format!("file_status:{key_owned}"));
                    let mut path: String = ctx.data(|d| d.get_temp(path_id).unwrap_or_default());

                    // Fetch the listing whenever the path changes.
                    let requested: Option<String> = ctx.data(|d| d.get_temp(req_id));
                    if requested.as_deref() != Some(path.as_str()) {
                        ctx.data_mut(|d| d.insert_temp(req_id, path.clone()));
                        let c = conn.clone();
                        let p = path.clone();
                        tokio::spawn(async move {
                            let _ = c.request_file_list(p).await;
                        });
                    }

                    // Save a completed download.
                    if let Some(download) = conn.download()
                        && download.done
                    {
                        let name = download
                            .path
                            .rsplit('/')
                            .next()
                            .unwrap_or("download")
                            .to_string();
                        let status = match save_download(&name, &download.data) {
                            Ok(saved) => format!("Saved to {}", saved.display()),
                            Err(e) => format!("Failed to save {name}: {e}"),
                        };
                        ctx.data_mut(|d| d.insert_temp(status_id, status));
                        conn.clear_download();
                    }
                    let status: String = ctx.data(|d| d.get_temp(status_id).unwrap_or_default());

                    let mut nav: Option<String> = None;
                    let is_admin = conn.is_admin();

                    egui::CentralPanel::default().show(ctx, |ui| {
                        // Path bar.
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(!path.is_empty(), egui::Button::new("⬆ Up"))
                                .clicked()
                            {
                                nav = Some(
                                    path.rsplit_once('/')
                                        .map_or_else(String::new, |(parent, _)| parent.to_string()),
                                );
                            }
                            let shown = if path.is_empty() { "/" } else { path.as_str() };
                            ui.label(egui::RichText::new(shown).monospace());
                        });

                        // Create a new directory in the current folder (server-
                        // enforced by the Write permission).
                        ui.horizontal(|ui| {
                            let newdir_id = egui::Id::unique(format!("newdir:{key_owned}"));
                            let mut newdir: String =
                                ui.data(|d| d.get_temp(newdir_id).unwrap_or_default());
                            ui.add(
                                egui::TextEdit::singleline(&mut newdir)
                                    .desired_width(140.0)
                                    .hint_text("new folder"),
                            );
                            if ui
                                .add_enabled(!newdir.trim().is_empty(), egui::Button::new("📁+"))
                                .on_hover_text("Create folder")
                                .clicked()
                            {
                                let target = if path.is_empty() {
                                    newdir.trim().to_string()
                                } else {
                                    format!("{path}/{}", newdir.trim())
                                };
                                let c = conn.clone();
                                let refresh = path.clone();
                                tokio::spawn(async move {
                                    let _ = c.create_dir(target).await;
                                    let _ = c.request_file_list(refresh).await;
                                });
                                newdir.clear();
                            }
                            ui.data_mut(|d| d.insert_temp(newdir_id, newdir));
                        });
                        ui.separator();

                        // Listing (only shown when it matches the current path).
                        match conn.file_listing() {
                            Some((listed, entries)) if listed == path => {
                                egui::ScrollArea::vertical().show(ui, |ui| {
                                    if entries.is_empty() {
                                        ui.label(egui::RichText::new("Empty.").weak());
                                    }
                                    for entry in &entries {
                                        ui.horizontal(|ui| {
                                            let child = if path.is_empty() {
                                                entry.name.clone()
                                            } else {
                                                format!("{path}/{}", entry.name)
                                            };
                                            if entry.is_dir {
                                                if ui.button(format!("📁 {}", entry.name)).clicked()
                                                {
                                                    nav = Some(child);
                                                }
                                            } else {
                                                ui.label(format!("📄 {}", entry.name));
                                                ui.label(
                                                    egui::RichText::new(human_size(entry.size))
                                                        .weak()
                                                        .small(),
                                                );
                                                if ui
                                                    .small_button("⬇")
                                                    .on_hover_text("Download")
                                                    .clicked()
                                                {
                                                    let c = conn.clone();
                                                    let target = child.clone();
                                                    tokio::spawn(async move {
                                                        let _ =
                                                            c.request_file_download(target).await;
                                                    });
                                                }
                                                // Deletion is server-enforced by the
                                                // Delete permission; the listing is
                                                // refreshed afterwards.
                                                if ui
                                                    .small_button(glyph::BIN)
                                                    .on_hover_text("Delete")
                                                    .clicked()
                                                {
                                                    let c = conn.clone();
                                                    let target = child.clone();
                                                    let refresh = path.clone();
                                                    tokio::spawn(async move {
                                                        let _ = c.delete_file(target).await;
                                                        let _ = c.request_file_list(refresh).await;
                                                    });
                                                }
                                            }
                                        });
                                    }
                                });
                            }
                            _ => {
                                ui.label(egui::RichText::new("Loading…").weak());
                            }
                        }

                        // Download progress / status.
                        if let Some(download) = conn.download() {
                            if !download.done {
                                ui.separator();
                                ui.label(format!(
                                    "Downloading {}: {} / {}",
                                    download.path,
                                    human_size(download.data.len() as u64),
                                    human_size(download.size),
                                ));
                            }
                        } else if !status.is_empty() {
                            ui.separator();
                            ui.label(egui::RichText::new(&status).weak());
                        }

                        // Upload (server-enforced by the Write permission). A
                        // drop box works even without List: type the destination
                        // folder directly.
                        ui.separator();
                        file_upload_panel(ui, &conn, &key_owned, &path);

                        // Admin: per-directory permissions.
                        if is_admin {
                            ui.separator();
                            file_acl_editor(ui, &conn, &key_owned, &path);
                        }
                    });

                    if let Some(target) = nav {
                        path = target;
                    }
                    ctx.data_mut(|d| d.insert_temp(path_id, path));
                    ctx.request_repaint_after(std::time::Duration::from_millis(200));
                },
            );
        }
    }

    /// Render each open forum window.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn forum_windows(&mut self, ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        // ── Per-server forum windows ──────────────────────────────────────
        {
            let live: HashSet<String> = conn_snapshots.iter().map(|(k, ..)| k.clone()).collect();
            self.windows.forums.drain_closed();
            self.windows.forums.retain(|k| live.contains(k));
        }
        let forum_open_keys = self.windows.forums.keys();

        for (key, name, _active, conn) in conn_snapshots {
            if !forum_open_keys.contains(key) {
                continue;
            }
            let conn = conn.clone();
            let key_owned = key.clone();
            let title = format!("Forums — {name}");
            let windows = self.windows.forums.clone();
            let active_server = self.active_server.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of(format!("server_forums:{key}")),
                egui::ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([560.0, 500.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    note_active_server(&active_server, ctx, &key_owned);
                    windows.handle_close(ctx, &key_owned);

                    let topic_id = egui::Id::unique(format!("forum_topic:{key_owned}"));
                    let thread_id = egui::Id::unique(format!("forum_thread:{key_owned}"));
                    let opened_id = egui::Id::unique(format!("forum_opened:{key_owned}"));
                    let treq_id = egui::Id::unique(format!("forum_treq:{key_owned}"));
                    let nt_subject_id = egui::Id::unique(format!("forum_nt_subject:{key_owned}"));
                    let nt_body_id = egui::Id::unique(format!("forum_nt_body:{key_owned}"));
                    let nt_md_id = egui::Id::unique(format!("forum_nt_md:{key_owned}"));
                    let nt_sign_id = egui::Id::unique(format!("forum_nt_sign:{key_owned}"));
                    let nt_poll_id = egui::Id::unique(format!("forum_nt_poll:{key_owned}"));
                    let pick_id = egui::Id::unique(format!("forum_poll_pick:{key_owned}"));
                    let reply_to_id = egui::Id::unique(format!("forum_reply_to:{key_owned}"));
                    let reply_body_id = egui::Id::unique(format!("forum_reply_body:{key_owned}"));
                    let reply_md_id = egui::Id::unique(format!("forum_reply_md:{key_owned}"));
                    let reply_sign_id = egui::Id::unique(format!("forum_reply_sign:{key_owned}"));

                    let mut sel_topic: Option<u32> = ctx.data(|d| d.get_temp(topic_id)).flatten();
                    let mut sel_thread: Option<u32> = ctx.data(|d| d.get_temp(thread_id)).flatten();
                    let mut nt_subject: String =
                        ctx.data(|d| d.get_temp(nt_subject_id).unwrap_or_default());
                    let mut nt_body: String =
                        ctx.data(|d| d.get_temp(nt_body_id).unwrap_or_default());
                    let mut nt_md: bool = ctx.data(|d| d.get_temp(nt_md_id).unwrap_or(false));
                    let mut nt_sign: bool = ctx.data(|d| d.get_temp(nt_sign_id).unwrap_or(false));
                    let mut nt_poll: PollDraft =
                        ctx.data(|d| d.get_temp(nt_poll_id).unwrap_or_default());
                    let mut picked: Vec<u32> =
                        ctx.data(|d| d.get_temp(pick_id).unwrap_or_default());
                    let mut reply_to: Option<u32> = ctx.data(|d| d.get_temp(reply_to_id)).flatten();
                    let mut reply_body: String =
                        ctx.data(|d| d.get_temp(reply_body_id).unwrap_or_default());
                    let mut reply_md: bool = ctx.data(|d| d.get_temp(reply_md_id).unwrap_or(false));
                    let mut reply_sign: bool =
                        ctx.data(|d| d.get_temp(reply_sign_id).unwrap_or(false));

                    let is_admin = conn.is_admin();
                    let topics = conn.forum_topics();

                    let mut open_topic: Option<Option<u32>> = None;
                    let mut open_thread: Option<Option<u32>> = None;
                    let mut post_actions: Vec<ForumAction> = Vec::new();
                    let mut create_thread = false;
                    let mut send_reply = false;
                    let mut cast_vote = false;

                    egui::CentralPanel::default().show(ctx, |ui| {
                        // Breadcrumb navigation.
                        ui.horizontal(|ui| {
                            if ui.selectable_label(sel_topic.is_none(), "Topics").clicked() {
                                open_topic = Some(None);
                                open_thread = Some(None);
                            }
                            if let Some(tid) = sel_topic {
                                let selected = topics.iter().find(|t| t.id == tid);
                                let tname = selected.map_or_else(
                                    || format!("Topic {tid}"),
                                    |t| restricted_name(&t.name, &t.restricted_to),
                                );
                                let gating = selected.map(|t| t.restricted_to.as_slice());
                                ui.label("›");
                                if ui
                                    .selectable_label(sel_thread.is_none(), tname)
                                    .on_hover_text(audience(gating.unwrap_or_default()))
                                    .clicked()
                                {
                                    open_thread = Some(None);
                                }
                                // The topic list has scrolled away by now, so
                                // the breadcrumb keeps saying who is reading.
                                if let Some(gating) = gating {
                                    group_chips(ui, gating);
                                }
                                if let Some(th) = sel_thread {
                                    let subject = conn
                                        .forum_threads(tid)
                                        .into_iter()
                                        .find(|t| t.id == th)
                                        .map_or_else(|| format!("Thread {th}"), |t| t.subject);
                                    ui.label("›");
                                    ui.label(egui::RichText::new(subject).strong());
                                }
                            }
                        });
                        ui.separator();

                        match (sel_topic, sel_thread) {
                            // Topic list.
                            (None, _) => {
                                if topics.is_empty() {
                                    ui.label(egui::RichText::new("No topics available.").weak());
                                }
                                egui::ScrollArea::vertical().show(ui, |ui| {
                                    for topic in &topics {
                                        ui.horizontal(|ui| {
                                            if ui
                                                .button(restricted_name(
                                                    &topic.name,
                                                    &topic.restricted_to,
                                                ))
                                                .on_hover_text(audience(&topic.restricted_to))
                                                .clicked()
                                            {
                                                open_topic = Some(Some(topic.id));
                                            }
                                            group_chips(ui, &topic.restricted_to);
                                            if !topic.description.is_empty() {
                                                ui.label(
                                                    egui::RichText::new(&topic.description).weak(),
                                                );
                                            }
                                        });
                                    }
                                });
                            }
                            // Thread list + new-thread form.
                            (Some(topic), None) => {
                                let threads = conn.forum_threads(topic);
                                egui::ScrollArea::vertical()
                                    .max_height(260.0)
                                    .show(ui, |ui| {
                                        if threads.is_empty() {
                                            ui.label(egui::RichText::new("No threads yet.").weak());
                                        }
                                        for th in &threads {
                                            ui.horizontal(|ui| {
                                                let label = if th.has_poll {
                                                    format!("{} {}", glyph::POLL, th.subject)
                                                } else {
                                                    th.subject.clone()
                                                };
                                                if ui.button(label).clicked() {
                                                    open_thread = Some(Some(th.id));
                                                }
                                                ui.label(
                                                    egui::RichText::new(format!(
                                                        "by {} · {} repl{} · {}",
                                                        th.author_name,
                                                        th.reply_count,
                                                        if th.reply_count == 1 {
                                                            "y"
                                                        } else {
                                                            "ies"
                                                        },
                                                        local_time(th.last_activity)
                                                            .strftime("%Y-%m-%d %H:%M")
                                                    ))
                                                    .weak()
                                                    .small(),
                                                );
                                            });
                                        }
                                    });
                                ui.separator();
                                ui.label(egui::RichText::new("New thread").strong());
                                audience_line(ui, gating_for(&topics, topic));
                                ui.add(
                                    egui::TextEdit::singleline(&mut nt_subject)
                                        .hint_text("Subject")
                                        .desired_width(f32::INFINITY),
                                );
                                ui.add(
                                    egui::TextEdit::multiline(&mut nt_body)
                                        .hint_text("Body")
                                        .desired_rows(3)
                                        .desired_width(f32::INFINITY),
                                );
                                poll_composer(ui, &mut nt_poll);
                                ui.horizontal(|ui| {
                                    ui.checkbox(&mut nt_md, "Markdown");
                                    ui.checkbox(&mut nt_sign, "Sign");
                                    // A poll that was asked for but is not yet
                                    // a valid poll holds the thread back, so it
                                    // cannot be posted without the poll on it.
                                    let can = !nt_subject.trim().is_empty()
                                        && !nt_body.trim().is_empty()
                                        && nt_poll.problem().is_none();
                                    if ui.add_enabled(can, egui::Button::new("Create")).clicked() {
                                        create_thread = true;
                                    }
                                });
                            }
                            // Thread view: posts + reply composer.
                            (Some(topic), Some(thread)) => {
                                if let Some(poll) = conn.forum_poll(thread) {
                                    // Bounded: a poll with the full sixteen
                                    // options must not push the posts out of
                                    // the window.
                                    egui::ScrollArea::vertical()
                                        .id_salt(format!("forum_poll_scroll:{key_owned}"))
                                        .max_height(220.0)
                                        .show(ui, |ui| {
                                            render_poll(ui, &poll, &mut picked, &mut cast_vote);
                                        });
                                    ui.separator();
                                }
                                egui::ScrollArea::vertical()
                                    .max_height(320.0)
                                    .show(ui, |ui| match conn.forum_posts(thread) {
                                        Some(posts) if !posts.is_empty() => {
                                            render_forum_posts(
                                                ui,
                                                &key_owned,
                                                &posts,
                                                None,
                                                0,
                                                is_admin,
                                                &mut post_actions,
                                            );
                                        }
                                        Some(_) => {
                                            ui.label(egui::RichText::new("No posts.").weak());
                                        }
                                        None => {
                                            ui.horizontal(|ui| {
                                                ui.add(egui::Spinner::new());
                                                ui.label("Loading…");
                                            });
                                        }
                                    });
                                ui.separator();
                                ui.horizontal(|ui| {
                                    let label = match reply_to {
                                        Some(id) => format!("Replying to post #{id}"),
                                        None => "Reply to thread".to_string(),
                                    };
                                    ui.label(egui::RichText::new(label).small());
                                    if reply_to.is_some() && ui.small_button("clear").clicked() {
                                        reply_to = None;
                                    }
                                });
                                audience_line(ui, gating_for(&topics, topic));
                                ui.add(
                                    egui::TextEdit::multiline(&mut reply_body)
                                        .hint_text("Reply")
                                        .desired_rows(2)
                                        .desired_width(f32::INFINITY),
                                );
                                ui.horizontal(|ui| {
                                    ui.checkbox(&mut reply_md, "Markdown");
                                    ui.checkbox(&mut reply_sign, "Sign");
                                    if ui
                                        .add_enabled(
                                            !reply_body.trim().is_empty(),
                                            egui::Button::new("Send"),
                                        )
                                        .clicked()
                                    {
                                        send_reply = true;
                                    }
                                });
                            }
                        }
                    });

                    // Apply navigation.
                    if let Some(v) = open_topic {
                        sel_topic = v;
                        sel_thread = None;
                    }
                    if let Some(v) = open_thread {
                        sel_thread = v;
                    }

                    // Apply post actions (reply target / delete).
                    for action in post_actions {
                        match action {
                            ForumAction::Reply(pid) => reply_to = Some(pid),
                            ForumAction::Delete(pid) => {
                                let c = conn.clone();
                                tokio::spawn(async move {
                                    let _ = c.delete_forum_post(pid).await;
                                });
                            }
                            ForumAction::React(pid, click) => {
                                let c = conn.clone();
                                tokio::spawn(async move {
                                    let _ = c.react_forum_post(pid, &click.emoji, click.add).await;
                                });
                            }
                        }
                    }

                    // Keep the thread subscription in sync with the selection.
                    let current_open: Option<u32> = ctx.data(|d| d.get_temp(opened_id)).flatten();
                    if current_open != sel_thread {
                        // A ballot half-assembled in one thread's poll has no
                        // meaning in the next one's.
                        picked.clear();
                        if let Some(old) = current_open {
                            let c = conn.clone();
                            tokio::spawn(async move {
                                let _ = c.close_forum_thread(old).await;
                            });
                        }
                        if let Some(new) = sel_thread {
                            let c = conn.clone();
                            tokio::spawn(async move {
                                let _ = c.open_forum_thread(new).await;
                            });
                        }
                        ctx.data_mut(|d| d.insert_temp(opened_id, sel_thread));
                    }

                    // Fetch a topic's thread list the first time it is viewed.
                    if let Some(topic) = sel_topic
                        && sel_thread.is_none()
                    {
                        let requested: Option<u32> = ctx.data(|d| d.get_temp(treq_id)).flatten();
                        if requested != Some(topic) {
                            ctx.data_mut(|d| d.insert_temp(treq_id, Some(topic)));
                            let c = conn.clone();
                            tokio::spawn(async move {
                                let _ = c.request_forum_threads(topic).await;
                            });
                        }
                    }

                    if create_thread && let Some(topic) = sel_topic {
                        let subject = std::mem::take(&mut nt_subject);
                        let body = std::mem::take(&mut nt_body);
                        let (md, sign) = (nt_md, nt_sign);
                        let poll = nt_poll.to_poll();
                        nt_poll = PollDraft::default();
                        let c = conn.clone();
                        tokio::spawn(async move {
                            let _ = c
                                .new_forum_thread(topic, subject, body, md, sign, poll)
                                .await;
                        });
                    }

                    if cast_vote
                        && let Some(thread) = sel_thread
                        && let Some(poll) = conn.forum_poll(thread)
                    {
                        // The ballot goes as picked; the server decides whether
                        // it counts and pushes back the poll as it now stands.
                        let options = std::mem::take(&mut picked);
                        let c = conn.clone();
                        tokio::spawn(async move {
                            let _ = c.vote_forum_poll(poll.id, options).await;
                        });
                    }

                    if send_reply && let Some(thread) = sel_thread {
                        let body = std::mem::take(&mut reply_body);
                        let (md, sign) = (reply_md, reply_sign);
                        // A "reply to thread" (no explicit target) attaches under
                        // the opening post so the tree stays rooted.
                        let parent = reply_to.or_else(|| {
                            conn.forum_posts(thread).and_then(|posts| {
                                posts.iter().find(|p| p.reply_to.is_none()).map(|p| p.id)
                            })
                        });
                        reply_to = None;
                        let c = conn.clone();
                        tokio::spawn(async move {
                            let _ = c.new_forum_post(thread, parent, body, md, sign).await;
                        });
                    }

                    ctx.data_mut(|d| {
                        d.insert_temp(topic_id, sel_topic);
                        d.insert_temp(thread_id, sel_thread);
                        d.insert_temp(nt_subject_id, nt_subject);
                        d.insert_temp(nt_body_id, nt_body);
                        d.insert_temp(nt_md_id, nt_md);
                        d.insert_temp(nt_sign_id, nt_sign);
                        d.insert_temp(nt_poll_id, nt_poll);
                        d.insert_temp(pick_id, picked);
                        d.insert_temp(reply_to_id, reply_to);
                        d.insert_temp(reply_body_id, reply_body);
                        d.insert_temp(reply_md_id, reply_md);
                        d.insert_temp(reply_sign_id, reply_sign);
                    });
                    ctx.request_repaint_after(std::time::Duration::from_millis(250));
                },
            );
        }
    }

    /// Render each open administration window.
    #[inline]
    fn admin_windows(&mut self, ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        // ── Per-server admin windows (admin connections only) ─────────────
        let admin_open_keys = self.windows.admin.keys();

        for (key, name, _active, conn) in conn_snapshots {
            if !admin_open_keys.contains(key) || !conn.is_admin() {
                continue;
            }
            let conn = conn.clone();
            let key_owned = key.clone();
            let title = format!("Admin — {name}");
            let windows = self.windows.admin.clone();
            let active_server = self.active_server.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of(format!("server_admin:{key}")),
                egui::ViewportBuilder::default()
                    .with_title(title)
                    .with_inner_size([500.0, 400.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    note_active_server(&active_server, ctx, &key_owned);
                    windows.handle_close(ctx, &key_owned);

                    conclave_client::adminui::admin_ui(ctx, &conn, &key_owned);
                },
            );
        }
    }

    /// Render each open broadcast composer: a window to write a message and send
    /// it to everyone on that server. Admin connections only; the server refuses
    /// it from anyone else regardless.
    #[inline]
    fn broadcast_compose_windows(&mut self, ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        let open_keys = self.windows.broadcast.keys();

        for (key, name, _active, conn) in conn_snapshots {
            if !open_keys.contains(key) || !conn.is_admin() {
                continue;
            }
            let conn = conn.clone();
            let key_owned = key.clone();
            let windows = self.windows.broadcast.clone();
            let active_server = self.active_server.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of(format!("server_broadcast_compose:{key}")),
                egui::ViewportBuilder::default()
                    .with_title(format!("Broadcast — {name}"))
                    .with_inner_size([400.0, 220.0])
                    .with_resizable(true),
                move |ctx, _class| {
                    note_active_server(&active_server, ctx, &key_owned);
                    if windows.handle_close(ctx, &key_owned) {
                        return;
                    }

                    // Kept while the window is closed, so a half-written message survives.
                    let draft_id = egui::Id::unique(format!("broadcast_draft:{key_owned}"));
                    let mut draft: String = ctx.data(|d| d.get_temp(draft_id).unwrap_or_default());
                    let mut sent = false;

                    egui::Panel::bottom(format!("server_broadcast_send:{key_owned}")).show(
                        ctx,
                        |ui| {
                            ui.add_space(4.0);
                            let message = draft.trim().to_string();
                            let sendable =
                                !message.is_empty() && message.len() <= MAX_BROADCAST_LEN;
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(format!(
                                        "{} / {MAX_BROADCAST_LEN}",
                                        draft.len()
                                    ))
                                    .weak()
                                    .small(),
                                );
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add_enabled(sendable, egui::Button::new("Send"))
                                            .clicked()
                                        {
                                            let conn = conn.clone();
                                            tokio::spawn(async move {
                                                let _ = conn.admin_send_broadcast(message).await;
                                            });
                                            sent = true;
                                        }
                                    },
                                );
                            });
                            ui.add_space(4.0);
                        },
                    );
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.label("Shown as a pop-up to every user connected right now.");
                        ui.add_space(4.0);
                        ui.add_sized(
                            ui.available_size(),
                            egui::TextEdit::multiline(&mut draft)
                                .char_limit(MAX_BROADCAST_LEN)
                                .hint_text("e.g. The server restarts in 10 minutes"),
                        );
                    });

                    if sent {
                        draft.clear();
                        windows.remove(&key_owned);
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                    ctx.data_mut(|d| d.insert_temp(draft_id, draft));
                },
            );
        }
    }

    /// Pop up administrator broadcasts: one window per server, showing its oldest
    /// unread broadcast until it is dismissed, then the next.
    #[inline]
    fn broadcast_windows(ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        for (key, name, _active, conn) in conn_snapshots {
            if conn.pending_broadcast().is_none() {
                continue;
            }
            let conn = conn.clone();
            let key_owned = key.clone();

            ui.ctx().show_viewport_deferred(
                egui::ViewportId::from_hash_of(format!("server_broadcast:{key}")),
                egui::ViewportBuilder::default()
                    .with_title(format!("Message from {name}"))
                    .with_inner_size([380.0, 200.0])
                    .with_resizable(true)
                    .with_active(true),
                move |ctx, _class| {
                    let Some((broadcast, waiting)) = conn.pending_broadcast() else {
                        return;
                    };

                    // Closing the window counts as reading the message. If more are
                    // waiting, keep the window and show the next one instead.
                    if ctx.input(|i| i.viewport().close_requested()) {
                        conn.dismiss_broadcast();
                        if waiting > 1 {
                            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                        }
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                        return;
                    }

                    let mut dismissed = false;
                    egui::Panel::bottom(format!("server_broadcast_buttons:{key_owned}")).show(
                        ctx,
                        |ui| {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                if waiting > 1 {
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{} more waiting",
                                            waiting - 1
                                        ))
                                        .weak()
                                        .small(),
                                    );
                                }
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        dismissed = ui.button("OK").clicked();
                                    },
                                );
                            });
                            ui.add_space(4.0);
                        },
                    );
                    egui::CentralPanel::default().show(ctx, |ui| {
                        let sender = if broadcast.console {
                            "From the server console"
                        } else {
                            "From an administrator"
                        };
                        ui.label(egui::RichText::new(sender).strong());
                        ui.label(
                            egui::RichText::new(
                                local_time(broadcast.sent)
                                    .strftime("%Y-%m-%d %H:%M:%S %Z")
                                    .to_string(),
                            )
                            .weak(),
                        );
                        ui.add_space(4.0);
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            ui.add(egui::Label::new(&broadcast.message).wrap().selectable(true));
                        });
                    });

                    if dismissed {
                        conn.dismiss_broadcast();
                        ctx.request_repaint_of(egui::ViewportId::ROOT);
                    }
                    // Broadcasts arrive from the network; check for the next one.
                    ctx.request_repaint_after(std::time::Duration::from_millis(500));
                },
            );
        }
    }

    /// Act on any `conclave://` links that have arrived: open the login window
    /// for the server a link names, with any user name and password it carried
    /// filled in, and bring it to the front; or, for a link that names no
    /// server, bring the main window forward to say so. Nothing connects until
    /// the user says so.
    fn open_links(&mut self, ctx: &egui::Context) {
        let links = crate::url_handler::take();
        // Several links at once is somebody clicking twice; the last is where
        // they mean to go.
        let Some(link) = links.last() else {
            return;
        };
        // The link as it is safe to log or show.
        let shown = without_credentials(link);
        match parse_server_url(link) {
            Ok(ServerUrl {
                host,
                port,
                username,
                password,
            }) => {
                info!("Opening {shown}: the login window for {host}:{port}");
                if let Ok(mut p) = self.pending_server.write() {
                    *p = Some(pending_from_link(host, port));
                }
                if let Ok(mut e) = self.connect_error.write() {
                    *e = None;
                }
                // Whatever was typed before was for whichever server the window
                // was last open for, so it goes either way.
                ctx.data_mut(|d| {
                    d.insert_temp(login_username_id(), username.unwrap_or_default());
                    d.insert_temp(login_password_id(), password.unwrap_or_default());
                });
                // A login window opening for the first time comes up in
                // front by itself; one already open has to be asked.
                ctx.send_viewport_cmd_to(login_viewport(), egui::ViewportCommand::Focus);
            }
            Err(e) => {
                error!("Could not open {shown}: {e}");
                if let Ok(mut err) = self.connect_error.write() {
                    *err = Some(format!("Could not open {shown}: {e}"));
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
        }
    }

    /// Render the direct-connect host/port window when open.
    ///
    /// The main window is locked to a size that only fits the launcher, so this
    /// form gets its own viewport like every other way to connect; inline, its
    /// Connect button fell below the bottom edge and could not be reached.
    #[inline]
    fn direct_connect_window(&mut self, ui: &mut egui::Ui) {
        // ── Direct Connect viewport ───────────────────────────────────────
        if !self.windows.direct_connect.open {
            return;
        }

        let closer = self.windows.direct_connect.closer();
        let connect_pending = self.connect_pending.clone();
        let connect_error = self.connect_error.clone();
        let pending_server = self.pending_server.clone();
        let srv_result = self.srv_result.clone();
        let srv_pending = self.srv_pending.clone();

        ui.ctx().show_viewport_deferred(
            egui::ViewportId::from_hash_of("direct_connect"),
            egui::ViewportBuilder::default()
                .with_title("Direct Connect")
                .with_inner_size([380.0, 100.0])
                .with_resizable(false),
            move |ctx, _class| {
                closer.handle(ctx);

                let host_id = egui::Id::unique("direct_connect_host");
                let port_id = egui::Id::unique("direct_connect_port");
                let mut host: String = ctx.data(|d| d.get_temp(host_id).unwrap_or_default());
                let mut port_str: String = ctx.data(|d| {
                    d.get_temp(port_id)
                        .unwrap_or_else(|| SERVER_DEFAULT_PORT.to_string())
                });

                // A completed SRV lookup fills in the resolved host and port so
                // the user can see and use them.
                if let Some((srv_host, srv_port)) =
                    srv_result.write().ok().and_then(|mut r| r.take())
                {
                    host = srv_host;
                    port_str = srv_port.to_string();
                }

                let lookup_pending = srv_pending.load(Ordering::SeqCst);
                let busy = lookup_pending || connect_pending.load(Ordering::SeqCst);
                if busy {
                    ctx.request_repaint();
                }

                egui::CentralPanel::default().show(ctx, |ui| {
                    // Enter in either field submits, the same as the button.
                    let mut submit = false;
                    ui.horizontal(|ui| {
                        ui.label("Host:");
                        let host_edit =
                            ui.add(egui::TextEdit::singleline(&mut host).desired_width(160.0));
                        ui.label("Port:");
                        let port_edit =
                            ui.add(egui::TextEdit::singleline(&mut port_str).desired_width(50.0));
                        submit = (host_edit.lost_focus() || port_edit.lost_focus())
                            && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    });

                    let port_ok = port_str.parse::<u16>().is_ok();
                    let no_port = port_str.trim().is_empty();
                    // Connecting is allowed with a valid port, or with no port
                    // (which triggers an SRV lookup instead).
                    let can_connect = !host.is_empty() && (port_ok || no_port) && !busy;

                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        if ui
                            .add_enabled(can_connect, egui::Button::new("Connect"))
                            .clicked()
                        {
                            submit = true;
                        }
                        if lookup_pending {
                            ui.add(egui::Spinner::new());
                            ui.label("Looking up SRV record…");
                        }
                    });

                    if submit && can_connect {
                        if no_port {
                            // No port given: resolve one from the SRV record and
                            // fill the fields in above.
                            spawn_srv_lookup(host.clone(), srv_result.clone(), srv_pending.clone());
                        } else {
                            let port = port_str.parse::<u16>().unwrap_or(SERVER_DEFAULT_PORT);
                            if let Ok(mut p) = pending_server.write() {
                                *p = Some(PendingServer {
                                    host: host.clone(),
                                    port,
                                    key: None,
                                    name: format!("{host}:{port}"),
                                    anonymous_allowed: true,
                                });
                            }
                            if let Ok(mut e) = connect_error.write() {
                                *e = None;
                            }
                            // The login window takes over from here.
                            ui.ctx().request_repaint_of(egui::ViewportId::ROOT);
                        }
                    }
                });

                ctx.data_mut(|d| {
                    d.insert_temp(host_id, host);
                    d.insert_temp(port_id, port_str);
                });
            },
        );
    }

    /// Render the root connection-launcher panel.
    #[inline]
    #[allow(clippy::too_many_lines)]
    fn root_window(&mut self, ui: &mut egui::Ui, conn_snapshots: &[ConnSnapshot]) {
        // ── Root window: connection launcher ──────────────────────────────
        // The active server's banner (or a placeholder) tops the main window.
        let active_key = self.active_server.read().ok().and_then(|a| a.clone());
        let active_banner = active_key.as_ref().and_then(|key| {
            conn_snapshots
                .iter()
                .find(|(k, ..)| k == key)
                .and_then(|(.., conn)| conn.server_banner())
        });
        egui::CentralPanel::default().show(ui, |ui| {
            render_banner(ui, active_banner.as_deref());
            ui.separator();
            if !conn_snapshots.is_empty() {
                ui.horizontal(|ui| {
                    ui.label(format!("Connected to {} server(s).", conn_snapshots.len()));
                    if ui.small_button("Show Servers").clicked() {
                        self.windows.servers.open = true;
                    }
                });
                ui.separator();
            }

            {
                // The main window is a launcher: it shows connection status and,
                // when opened from the Connect menu, the Direct Connect form. All
                // ways to connect live in the Connect menu.
                ui.vertical_centered(|ui| {
                    // ── Connection status (bookmark or in-flight connect) ─────
                    let bm_is_pending = self.connect_pending.load(Ordering::SeqCst);
                    let bm_error: Option<String> =
                        self.connect_error.read().ok().and_then(|e| e.clone());

                    if bm_is_pending {
                        ui.add_space(8.0);
                        ui.horizontal(|ui| {
                            ui.add(egui::Spinner::new());
                            ui.label("Connecting…");
                        });
                    }
                    if let Some(ref err) = bm_error {
                        ui.add_space(4.0);
                        ui.colored_label(egui::Color32::RED, err);
                    }

                    // When nothing else is on screen, point to the Connect menu.
                    if conn_snapshots.is_empty() {
                        ui.add_space(24.0);
                        ui.label(
                            egui::RichText::new(
                                "Use the Connect menu to find and connect to a server.",
                            )
                            .weak(),
                        );
                    }
                });

                ui.with_layout(egui::Layout::bottom_up(egui::Align::LEFT), |ui| {
                    egui::warn_if_debug_build(ui);
                });
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use conclave_common::poll::PollOption;

    fn poll(votes: Option<u32>, has_voted: bool, multiple_choice: bool) -> Poll {
        Poll {
            id: 1,
            question: "Where are we going?".to_string(),
            options: vec![
                PollOption {
                    id: 1,
                    text: "Tacos".to_string(),
                    votes,
                },
                PollOption {
                    id: 2,
                    text: "Pizza".to_string(),
                    votes,
                },
            ],
            multiple_choice,
            closes_at: Timestamp::now() + SignedDuration::from_hours(48),
            public_results: votes.is_some(),
            total_voters: votes.map(|_| 3),
            voted: has_voted,
        }
    }

    /// Every state a poll can be drawn in: a ballot waiting to be cast, a
    /// tally, and a poll whose results are withheld.
    #[test]
    fn a_poll_draws_in_each_of_its_states() {
        for (poll, mut picked) in [
            (poll(None, false, false), Vec::new()),
            (poll(None, false, true), vec![1]),
            (poll(Some(2), true, false), Vec::new()),
            (poll(None, true, false), Vec::new()),
        ] {
            let mut vote = false;
            egui::__run_test_ui(|ui| render_poll(ui, &poll, &mut picked, &mut vote));
            assert!(!vote, "nothing was clicked, so no ballot should be cast");
        }
    }

    /// A context with the fonts built, ready to be asked what it can draw.
    fn font_context() -> egui::Context {
        let ctx = egui::Context::default();
        install_fonts(&ctx);
        // One frame builds the fonts. Its texture deltas belong to a painter
        // there is none of here, and are dropped deliberately rather than left
        // to panic on drop.
        let mut output = ctx.run_ui(egui::RawInput::default(), |_| {});
        output.textures_delta.clear();
        ctx
    }

    /// The glyphs `text` lays out as in `family`, and whether each is drawn
    /// in colour. Spaces draw nothing, so are not among them.
    fn laid_out_in(ctx: &egui::Context, family: egui::FontFamily, text: &str) -> Vec<bool> {
        let font = egui::FontId::new(14.0, family);
        let galley =
            ctx.fonts_mut(|f| f.layout_no_wrap(text.to_string(), font, egui::Color32::WHITE));
        galley
            .rows
            .iter()
            .flat_map(|row| row.glyphs.iter())
            // The rest of a sequence rides along as empty placeholders behind
            // the glyph that draws all of it.
            .filter(|g| !g.uv_rect.is_nothing())
            .map(|g| g.is_color)
            .collect()
    }

    /// The glyphs `text` lays out as in running text.
    fn laid_out(ctx: &egui::Context, text: &str) -> Vec<bool> {
        laid_out_in(ctx, egui::FontFamily::Proportional, text)
    }

    /// The glyphs `text` lays out as where only an emoji is drawn.
    fn laid_out_alone(ctx: &egui::Context, text: &str) -> Vec<bool> {
        laid_out_in(ctx, emoji_family(), text)
    }

    /// Every emoji the picker offers, in every skin tone it offers them in,
    /// comes out as a single colour picture. An emoji the font lacks draws as
    /// an empty box, and a sequence it lacks falls apart into its pieces — a
    /// thumb next to a swatch of brown — so the palette is only as good as the
    /// font behind it.
    #[test]
    fn the_palette_renders_in_colour() {
        let ctx = font_context();
        for entry in REACTION_PALETTE {
            let tones = std::iter::once(None).chain(SKIN_TONES.iter().map(|(t, _)| Some(*t)));
            for tone in tones {
                let emoji = entry.in_tone(tone);
                assert!(can_draw(&ctx, &emoji), "no glyph for {emoji}");
                assert_eq!(
                    laid_out_alone(&ctx, &emoji),
                    vec![true],
                    "{emoji} is not one colour glyph"
                );
            }
        }
    }

    /// The emoji people actually type come out whole and in colour, sequences
    /// included, while the text around them stays text.
    #[test]
    fn emoji_in_text_render_in_colour() {
        let ctx = font_context();
        for emoji in ["❤️", "🇳🇿", "👩🏽‍💻", "🏳️‍🌈", "👨‍👩‍👧‍👦"]
        {
            assert_eq!(
                laid_out(&ctx, emoji),
                vec![true],
                "{emoji} is not one colour glyph"
            );
            assert_eq!(laid_out_alone(&ctx, emoji), vec![true], "{emoji} alone");
        }
        // A keycap starts with a digit, and the digit decides the font: in
        // running text that is the text font. Drawn alone, as a reaction is,
        // it is the picture.
        assert_eq!(laid_out_alone(&ctx, "1️⃣"), vec![true]);
        // Digits, `#` and `*` are in the emoji font for the sake of keycaps,
        // but on their own they are text and must be drawn as text.
        assert!(laid_out(&ctx, "a1#*").iter().all(|colour| !colour));
        assert_eq!(laid_out(&ctx, "ok 👍"), vec![false, false, true]);
    }

    /// And so does every glyph the interface itself draws. A glyph no
    /// installed font has becomes an empty box with nothing said about it.
    #[test]
    fn ui_glyphs_render() {
        let ctx = font_context();
        let font = egui::FontId::proportional(14.0);
        for glyph in [
            glyph::KEYED,
            glyph::SIGNED,
            glyph::CROSS,
            glyph::PLUS,
            glyph::BIN,
            glyph::POLL,
            glyph::MENU,
            LOCKED_SERVER_PREFIX.trim(),
            RESTRICTED_PREFIX.trim(),
        ] {
            assert!(
                ctx.fonts_mut(|f| f.has_glyphs(&font, glyph)),
                "no glyph for {glyph} in the bundled fonts"
            );
        }
    }

    /// Both sizes of reaction row draw, and a reaction nobody clicked is not
    /// sent.
    #[test]
    fn a_reaction_row_draws_and_reports_nothing_unclicked() {
        let tallies = vec![
            ReactionTally {
                emoji: "👍".to_string(),
                who: vec!["Ada".to_string()],
                mine: true,
            },
            ReactionTally {
                emoji: "🇳🇿".to_string(),
                who: vec!["Grace".to_string()],
                mine: false,
            },
        ];
        let mut clicked = None;
        egui::__run_test_ui(|ui| clicked = reaction_row(ui, &tallies));
        assert!(clicked.is_none());

        // An item with no reactions still offers the picker.
        egui::__run_test_ui(|ui| clicked = reaction_row(ui, &[]));
        assert!(clicked.is_none());

        // And the small form a chat message gets, which draws the same row
        // through the same code.
        egui::__run_test_ui(|ui| clicked = compact_reaction_row(ui, &tallies));
        assert!(clicked.is_none());
        egui::__run_test_ui(|ui| clicked = compact_reaction_row(ui, &[]));
        assert!(clicked.is_none());
    }

    /// The row a chat message gets really is the smaller one. Chat lines are
    /// dense and one sits under every message, so this is the whole point of
    /// there being two sizes.
    #[test]
    fn the_chat_reaction_row_is_smaller_than_a_post_s() {
        let tallies = vec![ReactionTally {
            emoji: "👍".to_string(),
            who: vec!["Ada".to_string()],
            mine: true,
        }];
        let height = |small: bool| {
            let mut rect = egui::Rect::ZERO;
            egui::__run_test_ui(|ui| {
                reaction_row_sized(ui, &tallies, small);
                rect = ui.min_rect();
            });
            rect.height()
        };
        assert!(
            height(true) < height(false),
            "compact {} should be shorter than full size {}",
            height(true),
            height(false)
        );
    }

    /// The composer refuses to hand over a poll until what was typed is one,
    /// and says why in the meantime.
    #[test]
    fn the_composer_withholds_an_unfinished_poll() {
        let mut draft = PollDraft::default();
        egui::__run_test_ui(|ui| poll_composer(ui, &mut draft));
        // Not asked for: nothing to attach and nothing to complain about.
        assert!(draft.to_poll().is_none());
        assert!(draft.problem().is_none());

        draft.enabled = true;
        egui::__run_test_ui(|ui| poll_composer(ui, &mut draft));
        assert!(draft.to_poll().is_none());
        assert!(draft.problem().is_some());

        draft.question = "What are we having?".to_string();
        draft.options = vec!["Tacos".to_string(), "Pizza".to_string()];
        egui::__run_test_ui(|ui| poll_composer(ui, &mut draft));
        assert!(draft.problem().is_none());
        let poll = draft.to_poll().expect("a finished poll");
        assert_eq!(poll.duration.whole_days(), 7);
        assert!(poll.public_results);
    }
}
