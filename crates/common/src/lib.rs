// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![deny(clippy::all)]
//#![deny(clippy::cargo)]
#![deny(clippy::pedantic)]
#![allow(clippy::assert_is_empty)]
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::{LazyLock, Once};

use semver::Version;

/// Administrative data structures
pub mod admin;

/// Data structures for communicating with the tracker
pub mod tracker;

/// Networking utilities
pub mod net;

/// Post-quantum primitives, from the `RustCrypto` project's `ml-dsa` and `ml-kem` crates
pub mod pqc;

/// End-to-end encryption for direct messages between users
pub mod dm;

/// Server and user identity keys
pub mod identity;

/// End-to-end encryption for group direct messages
pub mod group_dm;

/// Data structures for the optional file-sharing feature
pub mod files;

/// Data structures for the optional threaded-discussion (forum) feature
pub mod forum;

/// Group labels shown alongside whatever a group restricts.
pub mod group;

/// Voice chat in chatrooms: membership events and the media packet format
pub mod voice;

/// Polls: a question, a handful of options, and an anonymous tally
pub mod poll;

/// Reactions: an emoji somebody put on a message or a post
pub mod reaction;

/// Serialization and deserialization utilities for cryptographic keys. Keys stored in config files
/// are base64-encoded; the `_bytes` variants, along with the signature helpers, keep the same
/// material as raw bytes for the ML-DSA types sent over the network, which have no `serde`
/// implementations of their own.
pub mod serde;

/// Data structures for communicating with the server
pub mod server;

/// `conclave://` links: where a server is, written so it can be clicked
pub mod url;

/// The version every Conclave binary reports, worked out once by this crate's
/// build script and re-exported by the client, server and tracker crates so
/// there is only ever one answer.
///
/// The git commit the build came from — and `dirty` when the working tree had
/// uncommitted changes — ride along as semver build metadata, which comparisons
/// ignore: a working build is the same version as the release it was built
/// from, not an older one.
pub static VERSION: LazyLock<Version> =
    LazyLock::new(|| Version::parse(VERSION_STRING).expect("build script emits valid semver"));

/// [`VERSION`] as the build script wrote it, for display and for the places
/// that want it without parsing.
pub const VERSION_STRING: &str = env!("CONCLAVE_VERSION");

/// The date this was built (UTC, `YYYY-MM-DD`).
pub const BUILD_DATE: &str = env!("CONCLAVE_BUILD_DATE");

/// Version and build date as the binaries print them for `--version`.
pub const VERSION_BANNER: &str = concat!(
    "v",
    env!("CONCLAVE_VERSION"),
    " ",
    env!("CONCLAVE_BUILD_DATE")
);

/// URL protocol
pub const URL_PROTOCOL: &str = "conclave://";

/// Endpoint name for use with Multicast DNS
pub const MDNS_NAME: &str = "_conclave._tcp.local.";

/// Multicast DNS property indicating whether anonymous connections are allowed
pub const MDNS_ANONYMOUS: &str = "anonymous";

/// Multicast DNS property for the server's description
pub const MDNS_DESCRIPTION: &str = "description";

/// Multicast DNS property containing the base64 [`server::ServerKey::key_hash`] of the server's public key.
///
/// The key itself is too big for a TXT property, so clients fetch it from the server and check it
/// against this.
pub const MDNS_KEY_HASH: &str = "keyhash";

/// Multicast DNS property for the server's version
pub const MDNS_VERSION: &str = "version";

/// DNS SRV record if just given a domain name without a port
/// `https://www.cloudflare.com/learning/dns/dns-records/dns-srv-record/`
pub const DNS_SRV_RECORD: &str = "_conclave._tcp.conclave-srv.";

/// Default server port
pub const SERVER_DEFAULT_PORT: u16 = 9123;

/// Default tracker port
pub const TRACKER_DEFAULT_PORT: u16 = 9321;

/// The Conclave project's public tracker, offered to users who haven't added it
/// (on [`TRACKER_DEFAULT_PORT`]).
pub const DEFAULT_TRACKER: &str = "tracker.conclave-project.net";

/// Whether `host` names the [`DEFAULT_TRACKER`] (ignoring case and a trailing dot).
#[must_use]
pub fn is_default_tracker(host: &str) -> bool {
    host.strip_suffix('.')
        .unwrap_or(host)
        .eq_ignore_ascii_case(DEFAULT_TRACKER)
}

static TRACING: Once = Once::new();

/// Initialize tracing
pub fn init_tracing() {
    TRACING.call_once(tracing_subscriber::fmt::init);
}

/// Initialize tracing and use systemd (Linux) or the Windows Event Log
/// Defaults to the plain log initializer function [`init_tracing`] if the operating system
/// log initializer fails.
pub fn init_tracing_with_system_logger(
    #[cfg(target_family = "windows")] service_name: &'static str,
) {
    #[cfg(not(all(target_os = "linux", target_family = "windows")))]
    init_tracing();

    #[cfg(target_os = "linux")]
    if let Ok(layer) = tracing_journald::layer() {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;

        let fmt_layer = tracing_subscriber::fmt::layer();
        TRACING.call_once(|| {
            tracing_subscriber::registry()
                .with(fmt_layer)
                .with(layer)
                .init();
        });
    } else {
        init_tracing();
    }

    #[cfg(target_family = "windows")]
    if let Ok(eventlog) = tracing_layer_win_eventlog::EventLogLayer::new(service_name) {
        use tracing_subscriber::layer::SubscriberExt;
        use tracing_subscriber::util::SubscriberInitExt;

        let fmt_layer = tracing_subscriber::fmt::layer();
        TRACING.call_once(|| {
            tracing_subscriber::registry()
                .with(fmt_layer)
                .with(eventlog)
                .init();
        });
    } else {
        init_tracing();
    }
}

/// Operating system specific, system-wide configuration directory, if it exists:
///
/// * FreeBSD: `/usr/local/etc/conclave`
/// * macOS: `/Library/Preferences/Conclave`
/// * Other Unix flavours: `/etc/conclave`
///
/// Returns [`None`] if no such directory exists, or on platforms without one. Intended for
/// daemons (the server and the tracker); the client always uses [`default_config_directory`].
#[must_use]
pub fn system_config_directory() -> Option<PathBuf> {
    #[cfg(target_family = "unix")]
    {
        use std::path::Path;

        #[cfg(target_os = "freebsd")]
        {
            let config_path = Path::new("/usr/local/etc/conclave/");
            if config_path.exists() {
                return Some(config_path.to_path_buf());
            }
        }
        #[cfg(target_os = "macos")]
        {
            let config_path = Path::new("/Library/Preferences/Conclave/");
            if config_path.exists() {
                return Some(config_path.to_path_buf());
            }
        }
        let config_path = Path::new("/etc/conclave/");
        if config_path.exists() {
            return Some(config_path.to_path_buf());
        }
    }
    None
}

/// Get a path for storing various config files for Conclave in this order:
///
/// 1. User's home directory: `$HOME/.config/conclave/`, `%USERPROFILE%\AppData\Local\Conclave` on Windows, or
///    `/boot/home/config/settings/Conclave` on Haiku.
/// 2. The directory containing the executable.
/// 3. The current working directory.
///
/// # Panics
///
/// A panic occurs if the configuration directory cannot be created in the user's home directory. It's
/// expected that this function is only called when the program immediately loads, so it won't interfere
/// with a long-running process.
#[inline]
#[must_use]
pub fn default_config_directory() -> PathBuf {
    #[cfg(target_os = "haiku")]
    {
        use std::path::Path;

        let path = Path::new("/boot/home/config/settings/Conclave");
        if !path.exists() {
            std::fs::create_dir_all(path)
                .map_err(|e| {
                    panic!(
                        "Error creating Conclave's config directory {}: {e}",
                        path.display()
                    )
                })
                .unwrap();
        }
        return path.to_path_buf();
    }

    #[cfg(not(target_os = "haiku"))]
    if let Some(mut home_config) = home::home_dir() {
        #[cfg(target_family = "windows")]
        {
            home_config.push("AppData");
            home_config.push("Local");
            home_config.push("Conclave");
        }
        #[cfg(not(target_family = "windows"))]
        {
            home_config.push(".config");
            home_config.push("conclave");
        }
        if !home_config.exists() {
            std::fs::create_dir_all(&home_config)
                .map_err(|e| {
                    panic!(
                        "Error creating Conclave's config directory {}: {e}",
                        home_config.display()
                    )
                })
                .unwrap();
        }
        home_config
    } else if let Ok(exe_path) = std::env::current_exe()
        && let Some(parent) = exe_path.parent()
    {
        parent.into()
    } else {
        PathBuf::from("./")
    }
}
