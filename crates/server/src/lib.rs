// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]
#![deny(missing_docs)]
#![deny(clippy::all)]
//#![deny(clippy::cargo)]
#![deny(clippy::pedantic)]
#![forbid(unsafe_code)]

mod files;
mod sqltime;
mod voice;

/// Logic for inter-process communication, so a server binary may interact with a server
/// process for some admin actions
#[cfg(unix)]
pub mod ipc;

use crate::sqltime::DbTimestamp;
use crate::voice::{VoiceMember, VoiceRooms};
use conclave_common::admin::server::{
    AdminForumTopic, AdminTracker, AdminUser, Chatroom, ClientAdminMessagesEncrypted, CreateGroup,
    Group, MAX_BROADCAST_LEN, ServerAdminMessagesEncrypted, is_reserved_red,
};
use conclave_common::crypto::identity::{IdentityKey, UserKey};
use conclave_common::crypto::pqc::{
    KEY_HASH_BYTES, Keypair, ML_DSA_SEED_BYTES, MlDsaPrivateKey, MlDsaSeed,
};
use conclave_common::forum::{
    ForumPost, ForumSignature, ForumThreadInfo, ForumTopic, NewForumPost, NewForumThread,
};
use conclave_common::group::GroupTag;
use conclave_common::group_dm::{GroupId, MAX_GROUP_MEMBERS};
use conclave_common::net::DEFAULT_REKEY_INTERVAL;
use conclave_common::net::tcp::{
    DefaultEncryptedStream, EncryptedRead, EncryptedWrite, random_keypair,
};
use conclave_common::net::udp::{
    DefaultDatagramListener, DefaultListenerRead, DefaultListenerWrite, UdpTicket,
};
use conclave_common::poll::{NewPoll, Poll, PollOption, PollVote};
use conclave_common::reaction::{
    MAX_REACTIONS_PER_ITEM, ReactionTally, normalize_emoji, tally_reactions,
};
use conclave_common::server::{
    AuthRequest, ChatEvent, ChatTopic, ChatroomInfo, ClientMessagesEncrypted, ConnectedUser,
    GroupKeyDelivery, GroupMember, IDLE_TIMEOUT_MINUTES, MAX_AVATAR_BYTES, MAX_BANNER_BYTES,
    ServerError, ServerInformation, ServerKey, ServerMessagesEncrypted, UserAuthentication,
    UserDetails, unencrypted,
};
use conclave_common::tracker::TrackerProtocol::AdvertiseServer;
use conclave_common::tracker::{
    ServerAdvertisement, Tracker, TrackerKeyChanged, TrackerProtocol, TrackerWithKey,
};
use conclave_common::voice::{VoiceEvent, VoicePacket};
use conclave_common::{SERVER_DEFAULT_PORT, URL_PROTOCOL};

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::OpenOptions;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU16, AtomicU32, AtomicU64, Ordering};

use anyhow::{Result, anyhow, bail, ensure};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use async_sqlite::rusqlite::fallible_iterator::FallibleIterator;
use async_sqlite::rusqlite::{Batch, Connection, OptionalExtension, params};
use async_sqlite::{Client, ClientBuilder, JournalMode};
#[cfg(feature = "gui")]
use eframe::egui::{
    Context, Key, KeyboardShortcut, Modifiers, ViewportBuilder, ViewportCommand, ViewportId,
};
use ip_network::IpNetwork;
use jiff::{SignedDuration, Timestamp};
use mdns_sd::{ServiceDaemon, ServiceInfo};
use semver::Version;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, RwLock};
use tracing::{debug, error, info, trace, warn};
use uuid::Uuid;
use zeroize::Zeroizing;

/// Stops the server from any of its windows, as closing the main window does.
#[cfg(feature = "gui")]
const QUIT: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::Q);

/// Closes a secondary window. Not bound on the main window, where closing
/// stops the server.
#[cfg(feature = "gui")]
const CLOSE_WINDOW: KeyboardShortcut = KeyboardShortcut::new(Modifiers::COMMAND, Key::W);

/// Handle [`QUIT`] in the viewport `ctx` belongs to. Each viewport has its own
/// input, so every window that should quit must call this.
#[cfg(feature = "gui")]
fn quit_shortcut(ctx: &Context) {
    if ctx.input_mut(|i| i.consume_shortcut(&QUIT)) {
        ctx.send_viewport_cmd_to(ViewportId::ROOT, ViewportCommand::Close);
    }
}

/// Handle [`CLOSE_WINDOW`] in the viewport `ctx` belongs to. The close shows up
/// as `close_requested()` on the next frame, so the window's own close handling
/// runs as if its close button were clicked.
#[cfg(feature = "gui")]
fn close_window_shortcut(ctx: &Context) {
    if ctx.input_mut(|i| i.consume_shortcut(&CLOSE_WINDOW)) {
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }
}

/// Default config file name.
const DEFAULT_DATABASE: &str = "server.db";

/// Default server config file name
const DEFAULT_SERVER_CONFIG: &str = "server.toml";

const SCHEMA: &str = include_str!("schema.sql");

/// The version of Conclave
pub use conclave_common::VERSION;

/// Find the server config and database files from the common OS-specific Conclave config directory
///
/// # Panics
///
/// Panics if the config directory can't be created in the user's home directory.
#[must_use]
pub fn default_config_paths() -> (PathBuf, PathBuf) {
    #[cfg(not(feature = "gui"))]
    let mut config_file = conclave_common::system_config_directory()
        .unwrap_or_else(conclave_common::default_config_directory);
    #[cfg(feature = "gui")]
    let mut config_file = conclave_common::default_config_directory();
    let mut database_file = config_file.clone();
    config_file.push(DEFAULT_SERVER_CONFIG);
    database_file.push(DEFAULT_DATABASE);
    (config_file, database_file)
}

/// Config file
#[derive(Serialize, Deserialize)]
pub struct ServerConfig {
    /// IP Address to listen on
    #[serde(default = "default_ip")]
    pub ip: IpAddr,

    /// Listening port
    #[serde(default = "default_port")]
    pub port: u16,

    /// Advertised domain
    #[serde(default)]
    pub domain: Option<String>,

    /// Advertise this server via Multicast DNS
    #[serde(default)]
    pub mdns: bool,

    /// Directory to share with clients (enables file sharing)
    #[serde(default)]
    pub share: Option<PathBuf>,

    /// IP addresses or networks to refuse, in CIDR notation. Example: `127.0.0.1/32`.
    /// See: <https://en.wikipedia.org/wiki/Classless_Inter-Domain_Routing>
    #[serde(default)]
    pub blocked: Vec<IpNetwork>,
}

const fn default_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

const fn default_port() -> u16 {
    SERVER_DEFAULT_PORT
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            ip: default_ip(),
            port: default_port(),
            domain: None,
            mdns: false,
            share: None,
            blocked: Vec::new(),
        }
    }
}

impl ServerConfig {
    /// Load config from a file path, using the file extension to determine the format.
    ///
    /// Supported formats:
    /// - JSON
    /// - TOML
    ///
    /// # Errors
    ///
    /// Returns errors if the file cannot be read, doesn't have an extension, isn't JSON or TOML.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let contents = std::fs::read_to_string(&path)?;

        let config: Self = match path.as_ref().extension() {
            Some(ext) if ext == "toml" => toml::from_str(&contents)?,
            Some(ext) if ext == "json" => serde_json::from_str(&contents)?,
            Some(ext) => bail!("Unsupported file format {}", ext.display()),
            None => bail!("File {} has no extension", path.as_ref().display()),
        };

        Ok(config)
    }

    /// Save the config to a file path, using the file extension to determine the format
    ///
    /// Supported formats:
    /// - JSON
    /// - TOML
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written or if the extension doesn't indicate a JSON or TOML format.
    pub fn save<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let contents = match path.as_ref().extension() {
            Some(ext) if ext == "toml" => toml::to_string(&self)?,
            Some(ext) if ext == "json" => serde_json::to_string(&self)?,
            Some(ext) => bail!("Unsupported file format {}", ext.display()),
            None => bail!("File {} has no extension", path.as_ref().display()),
        };

        let mut options = OpenOptions::new();
        options
            .write(true)
            .create(true)
            .append(false)
            .truncate(true);

        #[cfg(target_family = "unix")]
        {
            use std::os::unix::fs::OpenOptionsExt;

            options.mode(0o600);
        }

        let mut file = options.open(&path)?;
        write!(file, "{contents}")?;
        Ok(())
    }

    /// Load or save config. If a file exists, it's loaded. Otherwise config is generated and saved.
    ///
    /// Supported formats:
    /// - JSON
    /// - TOML
    ///
    /// # Errors
    ///
    /// Returns an error if the file cannot be written or if the extension doesn't indicate a JSON or TOML format.
    pub fn load_or_save<P: AsRef<Path>>(path: P) -> Result<Self> {
        if path.as_ref().exists() {
            Self::load(path)
        } else {
            let config = Self::default();
            config.save(path)?;
            Ok(config)
        }
    }
}

/// Client connection
struct ClientConnection {
    /// Opaque, server-assigned handle for this connection.
    connection_id: u16,

    /// Write half of the encrypted connection to the client. The read half is
    /// owned by the per-client task spawned in [`State::serve`].
    conn: Arc<RwLock<EncryptedWrite<DEFAULT_REKEY_INTERVAL>>>,

    /// User information
    user: Arc<ConnectedUser>,

    /// Client's address
    addr: Arc<SocketAddr>,

    /// When the connection was established, for computing its duration.
    connected_at: Timestamp,

    /// Unix timestamp (seconds) of the user's last activity, for computing idle
    /// time. Shared so the per-client task can update it as messages arrive.
    last_active: Arc<AtomicI64>,

    /// Fired to kick this connection: the per-client task stops reading and the
    /// connection is torn down.
    cancel: Arc<Notify>,

    /// The user's free-form profile text, served to peers on demand via
    /// [`UserDetails`]. Kept off [`ConnectedUser`] so it is not rebroadcast on
    /// every roster change.
    profile: String,

    /// The user's shared links (description → URL), served to peers on demand
    /// via [`UserDetails`].
    urls: BTreeMap<String, String>,
}

impl Clone for ClientConnection {
    fn clone(&self) -> Self {
        Self {
            connection_id: self.connection_id,
            conn: self.conn.clone(),
            user: self.user.clone(),
            addr: self.addr.clone(),
            connected_at: self.connected_at,
            last_active: self.last_active.clone(),
            cancel: self.cancel.clone(),
            profile: self.profile.clone(),
            urls: self.urls.clone(),
        }
    }
}

impl std::fmt::Debug for ClientConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let user = (*self.user).clone().display_name;
        write!(f, "ClientConnection: {user}@{:?}", self.addr)
    }
}

/// Server state
#[derive(Clone)]
pub struct State {
    /// Server name (admin-editable at runtime; `std` lock so it can be read from
    /// both sync and async contexts without blocking the runtime)
    name: Arc<std::sync::RwLock<String>>,

    /// Server description (admin-editable at runtime)
    description: Arc<std::sync::RwLock<String>>,

    /// Advertised URL
    url: String,

    /// Domain name advertised in place of the IP address, if any
    domain: Option<String>,

    /// Listening IP
    ip: IpAddr,

    /// Server port
    port: u16,

    /// When the server started
    started: Timestamp,

    /// Public key for verification
    public_key: ServerKey,

    /// Private key for signing
    private_key: Arc<MlDsaPrivateKey>,

    /// SQL Lite client
    sqlite: Client,

    /// Directory holding the database; the IPC socket is created here.
    #[cfg(unix)]
    config_directory: PathBuf,

    /// The IPC listener task, while running (see [`State::start_ipc`]). Shared so
    /// any clone of the state can stop it.
    #[cfg(unix)]
    ipc_task: Arc<std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>>,

    /// Trackers
    trackers: Arc<RwLock<Vec<TrackerWithKey>>>,

    /// Trackers we currently hold a persistent advertising connection to, so we
    /// don't start a second task for the same tracker.
    advertising: Arc<RwLock<std::collections::HashSet<TrackerWithKey>>>,

    /// Trackers whose server list failed to verify with their saved key on the last try,
    /// so we aren't advertising to them (shown to the admin).
    tracker_key_changed: Arc<RwLock<HashSet<TrackerWithKey>>>,

    /// Bumped whenever advertised information changes (name, description, guest
    /// policy, connected-user count) so the advertising tasks re-send at once.
    tracker_update: Arc<tokio::sync::watch::Sender<u64>>,

    /// Active connections
    connections: Arc<RwLock<Vec<ClientConnection>>>,

    /// Total visitors
    total_visits: Arc<AtomicU32>,

    /// Incorrect login attempts
    incorrect_logins: Arc<AtomicU32>,

    /// Source of unique per-connection ids.
    next_connection_id: Arc<AtomicU16>,

    /// Whether anonymous connections are allowed
    allow_anonymous: Arc<AtomicBool>,

    /// Whether chat is enabled on the server
    chat_enabled: Arc<AtomicBool>,

    /// Chatroom membership: room id -> the connection ids currently present.
    chat_members: Arc<RwLock<HashMap<u16, HashSet<u16>>>>,

    /// Chatroom topics: room id -> the current topic and who set it. Held only
    /// in memory, so it survives the last member leaving but not a restart.
    chat_topics: Arc<RwLock<HashMap<u16, ChatTopic>>>,

    /// Who is in each chatroom's voice. A `std` lock, never held across an `.await`, as the
    /// media relay consults it for every packet.
    voice_rooms: Arc<std::sync::Mutex<VoiceRooms>>,

    /// The media (UDP) socket's write half and port, once [`State::serve`] has opened it.
    /// `None` means voice is unavailable.
    voice_socket: Arc<std::sync::RwLock<Option<(DefaultListenerWrite, u16)>>>,

    /// Whether an admin allows voice in chatrooms. Voice also needs chat
    /// enabled and the media socket open; see [`Self::voice_enabled`].
    voice_allowed: Arc<AtomicBool>,

    /// Whether threaded discussions (forums) are enabled on the server
    forums_enabled: Arc<AtomicBool>,

    /// Forum thread subscriptions: thread id -> connection ids currently viewing.
    forum_viewers: Arc<RwLock<HashMap<u32, HashSet<u16>>>>,

    /// Id given to the next chat message, so a reaction has something to name.
    /// Chat keeps no history, so this restarts with the server and a client
    /// only ever learns the ids of messages it was present for.
    next_chat_message_id: Arc<AtomicU32>,

    /// User-to-user file transfers being relayed, keyed by the sending
    /// connection's id and the transfer id it chose. The file's bytes are never
    /// held here — only what the server needs to hold a sender to the offer the
    /// recipient agreed to.
    dm_transfers: Arc<RwLock<HashMap<(u16, u32), DmTransfer>>>,

    /// Group conversations being relayed: each group's member connection ids, in
    /// the order they joined. The server never holds a group's key.
    groups: Arc<RwLock<HashMap<GroupId, Vec<u16>>>>,

    /// Optional server banner image (a 512×128 PNG), shown by clients.
    banner: Arc<RwLock<Option<Vec<u8>>>>,

    /// Whether the server is currently serving requests
    serving: Arc<AtomicBool>,

    /// Advertising via Multicast DNS
    mdns: Option<ServiceDaemon>,

    /// Root of the optional shared file directory, canonicalized; `None` when
    /// the server is not sharing files.
    share_directory: Option<PathBuf>,

    /// Maximum accepted file size, in bytes, applied both to uploads to the shared
    /// directory and to files users send each other.
    max_upload_size: Arc<AtomicU64>,

    /// Maximum number of concurrent connections.
    max_connections: Arc<AtomicU16>,

    /// Blocked IP addresses or networks
    blocked_ips: Arc<RwLock<Vec<IpNetwork>>>,

    /// Show the log window
    #[cfg(feature = "gui")]
    log: bool,

    /// Set when the log window has been closed, so the File ▸ Log window
    /// checkbox is cleared and the window is not shown again until ticked.
    #[cfg(feature = "gui")]
    log_closed: Arc<AtomicBool>,

    /// Show the version window
    #[cfg(feature = "gui")]
    show_version: bool,

    /// Set when the version window has been closed, so the next File ▸ Version
    /// opens it again rather than finding it already open.
    #[cfg(feature = "gui")]
    version_closed: Arc<AtomicBool>,

    /// Initial password
    #[cfg(feature = "gui")]
    password: Option<Arc<RwLock<Zeroizing<String>>>>,

    /// Whether the password has been acknowledged
    #[cfg(feature = "gui")]
    password_acknowledged: Arc<AtomicBool>,

    /// Why the last admin-password regeneration failed, shown until the next
    /// attempt. `None` when the last attempt succeeded or none has been made.
    #[cfg(feature = "gui")]
    password_error: Option<String>,

    /// Show the broadcast window
    #[cfg(feature = "gui")]
    show_broadcast: bool,

    /// Set when the broadcast window has been closed (or its message sent), so
    /// the next Admin ▸ Broadcast opens it again.
    #[cfg(feature = "gui")]
    broadcast_closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("name", &self.server_name())
            .field("description", &self.server_description())
            .field("url", &self.url)
            .field("started", &self.started)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Display for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let connections = futures::executor::block_on(self.connections.read()).len();
        write!(
            f,
            "Conclave Server {} with {connections} connections",
            self.server_name()
        )
    }
}

impl State {
    /// Create a new server state and also return the new admin password.
    ///
    /// # Errors
    ///
    /// An error results if the database creation fails, including inability to write to the provided file path.
    ///
    /// # Panics
    ///
    /// Panics if Multicast DNS is requested and fails to start
    #[allow(clippy::too_many_lines)]
    pub fn new<P: AsRef<Path>>(
        name: String,
        description: String,
        ip: IpAddr,
        advertised_domain: Option<String>,
        port: u16,
        mdns: bool,
        sqlite_path: P,
    ) -> Result<(Self, Zeroizing<String>)> {
        ensure!(
            !sqlite_path.as_ref().exists(),
            "Database path already exists"
        );
        let (private_key, public_key) = random_keypair();
        let new_admin_password = Zeroizing::new(Uuid::new_v4().to_string());

        #[cfg(unix)]
        let sqlite_dir = sqlite_path
            .as_ref()
            .parent()
            .ok_or_else(|| anyhow!("SQLite parent directory path error"))?
            .to_path_buf();

        {
            let conn = Connection::open(&sqlite_path)?;
            let mut batch = Batch::new(&conn, SCHEMA);
            while let Some(mut stmt) = batch.next()? {
                stmt.execute([])?;
            }

            let key_string = encode_server_key(&private_key);

            conn.execute(
                "INSERT INTO SERVER_CONFIG(name, description, key, version) VALUES(?1, ?2, ?3, ?4)",
                [&name, &description, &*key_string, env!("CARGO_PKG_VERSION")],
            )?;

            if let Some(advertised_domain) = &advertised_domain {
                conn.execute(
                    "UPDATE SERVER_CONFIG SET advertised_domain = ?1;",
                    [advertised_domain],
                )?;
            }

            let hashed = hash_password(&new_admin_password);
            conn.execute(
                "UPDATE USER SET password = ?1 WHERE username = 'admin'",
                [hashed],
            )?;

            #[cfg(target_family = "unix")]
            {
                use std::os::unix::fs::PermissionsExt;

                let mut perms = sqlite_path.as_ref().metadata()?.permissions();
                perms.set_mode(0o600);
                std::fs::set_permissions(&sqlite_path, perms)?;
            }
        }

        let url = if let Some(advertised_domain) = &advertised_domain {
            format!("{URL_PROTOCOL}{advertised_domain}:{port}")
        } else {
            format!("{URL_PROTOCOL}{ip}:{port}")
        };

        let sqlite = ClientBuilder::new()
            .journal_mode(JournalMode::Wal)
            .path(&sqlite_path)
            .open_blocking()?;

        sqlite.conn_blocking(|c| {
            c.pragma_update(None, "foreign_keys", "ON")?;
            c.pragma_update(None, "synchronous", "FULL")
        })?;

        Ok((
            Self {
                name: Arc::new(std::sync::RwLock::new(name)),
                description: Arc::new(std::sync::RwLock::new(description)),
                url,
                domain: advertised_domain,
                ip,
                port,
                started: Timestamp::now(),
                public_key: ServerKey::from(&public_key),
                private_key: Arc::new(private_key),
                sqlite,
                #[cfg(unix)]
                config_directory: sqlite_dir,
                #[cfg(unix)]
                ipc_task: Arc::new(std::sync::Mutex::new(None)),
                blocked_ips: Arc::new(RwLock::new(Vec::new())),
                trackers: Arc::new(RwLock::new(Vec::new())),
                advertising: Arc::new(RwLock::new(HashSet::new())),
                tracker_key_changed: Arc::new(RwLock::new(HashSet::new())),
                tracker_update: Arc::new(tokio::sync::watch::channel(0u64).0),
                connections: Arc::new(RwLock::new(Vec::new())),
                total_visits: Arc::new(AtomicU32::new(0)),
                incorrect_logins: Arc::new(AtomicU32::new(0)),
                next_connection_id: Arc::new(AtomicU16::new(0)),
                allow_anonymous: Arc::new(AtomicBool::new(true)), // Database default
                chat_enabled: Arc::new(AtomicBool::new(false)),   // Database default
                chat_members: Arc::new(RwLock::new(HashMap::new())),
                chat_topics: Arc::new(RwLock::new(HashMap::new())),
                voice_rooms: Arc::new(std::sync::Mutex::new(VoiceRooms::default())),
                voice_socket: Arc::new(std::sync::RwLock::new(None)),
                forums_enabled: Arc::new(AtomicBool::new(false)), // Database default
                voice_allowed: Arc::new(AtomicBool::new(true)),   // Database default
                forum_viewers: Arc::new(RwLock::new(HashMap::new())),
                next_chat_message_id: Arc::new(AtomicU32::new(0)),
                dm_transfers: Arc::new(RwLock::new(HashMap::new())),
                groups: Arc::new(RwLock::new(HashMap::new())),
                banner: Arc::new(RwLock::new(None)),
                serving: Arc::new(AtomicBool::new(false)),
                mdns: mdns.then(|| ServiceDaemon::new().expect("Failed to start Multicast DNS")),
                share_directory: None,
                max_upload_size: Arc::new(AtomicU64::new(u64::MAX)),
                max_connections: Arc::new(AtomicU16::new(u16::MAX)),
                #[cfg(feature = "gui")]
                log: false,
                #[cfg(feature = "gui")]
                log_closed: Arc::new(AtomicBool::new(false)),
                #[cfg(feature = "gui")]
                show_version: false,
                #[cfg(feature = "gui")]
                version_closed: Arc::new(AtomicBool::new(false)),
                #[cfg(feature = "gui")]
                password: Some(Arc::new(RwLock::new(new_admin_password.clone()))),
                #[cfg(feature = "gui")]
                password_acknowledged: Arc::new(AtomicBool::new(false)),
                #[cfg(feature = "gui")]
                password_error: None,
                #[cfg(feature = "gui")]
                show_broadcast: false,
                #[cfg(feature = "gui")]
                broadcast_closed: Arc::new(AtomicBool::new(false)),
            },
            new_admin_password,
        ))
    }

    /// Load a server from an existing database
    ///
    /// # Errors
    ///
    /// An error results if the database can't be read.
    ///
    /// # Panics
    ///
    /// Panics if Multicast DNS is requested and fails to start
    #[allow(clippy::too_many_lines)]
    pub fn load<P: AsRef<Path>>(ip: IpAddr, port: u16, mdns: bool, sqlite_path: P) -> Result<Self> {
        ensure!(
            sqlite_path.as_ref().exists(),
            "Database file does not exist"
        );
        ensure!(
            sqlite_path.as_ref().is_file(),
            "Database path is not a file"
        );

        #[cfg(unix)]
        let sqlite_dir = sqlite_path
            .as_ref()
            .parent()
            .ok_or_else(|| anyhow!("SQLite parent directory path error"))?
            .to_path_buf();

        let (
            name,
            description,
            private_key,
            public_key,
            url,
            domain,
            trackers,
            allow_anonymous,
            chat_enabled,
            forums_enabled,
            max_upload_size,
            max_connections,
            banner,
            voice_allowed,
        ) = {
            let conn = Connection::open(&sqlite_path)?;
            let mut stmt = conn
                .prepare("SELECT name, description, key, version, advertised_domain, allow_anonymous_clients, chat_enabled, forums_enabled, max_upload_size, max_connections, banner, voice_enabled FROM SERVER_CONFIG")?;
            let (
                name,
                description,
                keypair,
                version,
                advertised_domain,
                allow_anonymous,
                chat_enabled,
                forums_enabled,
                max_upload_size,
                max_connections,
                banner,
                voice_allowed,
            ) = stmt.query_row([], |row| {
                let name: String = row.get(0)?;
                let description: String = row.get(1)?;
                let key_string: String = row.get(2)?;
                let version: String = row.get(3)?;
                let advertised_domain: Option<String> = row.get(4)?;
                let allow_anonymous: bool = row.get(5)?;
                let chat_enabled: bool = row.get(6)?;
                let forums_enabled: bool = row.get(7)?;
                let max_upload_size: Option<u64> = row.get(8)?;
                let max_connections: Option<u16> = row.get(9)?;
                let banner: Option<Vec<u8>> = row.get(10)?;
                let voice_allowed: bool = row.get(11)?;
                Ok((
                    name,
                    description,
                    key_string,
                    version,
                    advertised_domain,
                    allow_anonymous,
                    chat_enabled,
                    forums_enabled,
                    max_upload_size,
                    max_connections,
                    banner,
                    voice_allowed,
                ))
            })?;

            let private_key = decode_server_key(&keypair)?;
            let public_key = private_key.verifying_key();

            let trackers = {
                let mut stmt =
                    conn.prepare("SELECT host, port, key FROM TRACKER WHERE enabled = true;")?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, u16>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })?
                    .collect::<async_sqlite::rusqlite::Result<Vec<(String, u16, String)>>>()?;
                rows.into_iter()
                    .map(TrackerWithKey::try_from)
                    .collect::<Result<Vec<TrackerWithKey>>>()?
            };

            let database_version = Version::parse(&version)?;
            let binary_version = Version::parse(env!("CARGO_PKG_VERSION"))?;
            if binary_version > database_version {
                warn!(
                    "Binary version {binary_version} is newer than database version {database_version}"
                );
            }

            if database_version > binary_version {
                warn!(
                    "Database version {database_version} is newer than binary version {binary_version}"
                );
            }

            let url = if let Some(advertised_domain) = &advertised_domain {
                format!("{URL_PROTOCOL}{advertised_domain}:{port}")
            } else {
                format!("{URL_PROTOCOL}{ip}:{port}")
            };

            (
                name,
                description,
                private_key,
                public_key,
                url,
                advertised_domain,
                trackers,
                allow_anonymous,
                chat_enabled,
                forums_enabled,
                max_upload_size,
                max_connections,
                banner,
                voice_allowed,
            )
        };

        let sqlite = ClientBuilder::new()
            .journal_mode(JournalMode::Wal)
            .path(sqlite_path)
            .open_blocking()?;

        sqlite.conn_blocking(|c| {
            c.pragma_update(None, "foreign_keys", "ON")?;
            c.pragma_update(None, "synchronous", "FULL")
        })?;

        Ok(Self {
            name: Arc::new(std::sync::RwLock::new(name)),
            description: Arc::new(std::sync::RwLock::new(description)),
            url,
            domain,
            ip,
            port,
            started: Timestamp::now(),
            public_key: ServerKey::from(&public_key),
            private_key: Arc::new(private_key),
            sqlite,
            #[cfg(unix)]
            config_directory: sqlite_dir,
            #[cfg(unix)]
            ipc_task: Arc::new(std::sync::Mutex::new(None)),
            blocked_ips: Arc::new(RwLock::new(Vec::new())),
            trackers: Arc::new(RwLock::new(trackers)),
            advertising: Arc::new(RwLock::new(HashSet::new())),
            tracker_key_changed: Arc::new(RwLock::new(HashSet::new())),
            tracker_update: Arc::new(tokio::sync::watch::channel(0u64).0),
            connections: Arc::new(RwLock::new(Vec::new())),
            total_visits: Arc::new(AtomicU32::new(0)),
            incorrect_logins: Arc::new(AtomicU32::new(0)),
            next_connection_id: Arc::new(AtomicU16::new(0)),
            allow_anonymous: Arc::new(AtomicBool::new(allow_anonymous)),
            chat_enabled: Arc::new(AtomicBool::new(chat_enabled)),
            chat_members: Arc::new(RwLock::new(HashMap::new())),
            chat_topics: Arc::new(RwLock::new(HashMap::new())),
            voice_rooms: Arc::new(std::sync::Mutex::new(VoiceRooms::default())),
            voice_socket: Arc::new(std::sync::RwLock::new(None)),
            forums_enabled: Arc::new(AtomicBool::new(forums_enabled)),
            voice_allowed: Arc::new(AtomicBool::new(voice_allowed)),
            forum_viewers: Arc::new(RwLock::new(HashMap::new())),
            next_chat_message_id: Arc::new(AtomicU32::new(0)),
            dm_transfers: Arc::new(RwLock::new(HashMap::new())),
            groups: Arc::new(RwLock::new(HashMap::new())),
            banner: Arc::new(RwLock::new(banner)),
            serving: Arc::new(AtomicBool::new(false)),
            mdns: mdns.then(|| ServiceDaemon::new().expect("Failed to start Multicast DNS")),
            share_directory: None,
            max_upload_size: Arc::new(AtomicU64::new(max_upload_size.unwrap_or(u64::MAX))),
            max_connections: Arc::new(AtomicU16::new(max_connections.unwrap_or(u16::MAX))),
            #[cfg(feature = "gui")]
            log: false,
            #[cfg(feature = "gui")]
            log_closed: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "gui")]
            show_version: false,
            #[cfg(feature = "gui")]
            version_closed: Arc::new(AtomicBool::new(false)),
            #[cfg(feature = "gui")]
            password: None,
            #[cfg(feature = "gui")]
            password_acknowledged: Arc::new(AtomicBool::new(true)),
            #[cfg(feature = "gui")]
            password_error: None,
            #[cfg(feature = "gui")]
            show_broadcast: false,
            #[cfg(feature = "gui")]
            broadcast_closed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Set the IP addresses and networks whose connections are refused (builder-style).
    /// Call before the state is cloned/served.
    #[must_use]
    pub fn with_blocked_ips(mut self, blocked: Vec<IpNetwork>) -> Self {
        if !blocked.is_empty() {
            info!("Blocking {} IP address(es) or network(s)", blocked.len());
        }
        self.blocked_ips = Arc::new(RwLock::new(blocked));
        self
    }

    /// Set the shared file directory (builder-style). The path is canonicalized;
    /// if it does not resolve to an existing directory, file sharing stays off
    /// and a warning is logged. Call before the state is cloned/served.
    #[must_use]
    pub fn with_share_directory(mut self, dir: Option<PathBuf>) -> Self {
        self.share_directory = match dir {
            Some(dir) => match std::fs::canonicalize(&dir) {
                Ok(canonical) if canonical.is_dir() => {
                    info!("Sharing files from {}", canonical.display());
                    Some(canonical)
                }
                Ok(_) => {
                    warn!(
                        "Share path {} is not a directory; file sharing disabled",
                        dir.display()
                    );
                    None
                }
                Err(e) => {
                    warn!(
                        "Cannot use share path {}: {e}; file sharing disabled",
                        dir.display()
                    );
                    None
                }
            },
            None => None,
        };
        self
    }

    /// The current maximum accepted upload size in bytes, or `None` if uncapped.
    fn max_upload_size(&self) -> Option<u64> {
        let value = self.max_upload_size.load(Ordering::Relaxed);
        if value == u64::MAX { None } else { Some(value) }
    }

    /// The current maximum number of concurrent connections, or `None` if
    /// unlimited.
    fn max_connections(&self) -> Option<u16> {
        let value = self.max_connections.load(Ordering::Relaxed);
        if value == u16::MAX { None } else { Some(value) }
    }

    /// Set the maximum accepted upload size in bytes, persisting it to the
    /// database. `None` removes the cap (stores SQL NULL).
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn set_max_upload_size(&self, max: Option<u64>) -> Result<()> {
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "UPDATE SERVER_CONFIG SET max_upload_size = ?1;",
                    params![max],
                )
            })
            .await?;
        self.max_upload_size
            .store(max.unwrap_or(u64::MAX), Ordering::Relaxed);
        Ok(())
    }

    /// Set the maximum number of concurrent connections, persisting it to the
    /// database. `None` removes the limit (stores SQL NULL).
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn set_max_connections(&self, max: Option<u16>) -> Result<()> {
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "UPDATE SERVER_CONFIG SET max_connections = ?1;",
                    params![max],
                )
            })
            .await?;
        self.max_connections
            .store(max.unwrap_or(u16::MAX), Ordering::Relaxed);
        self.notify_trackers();
        Ok(())
    }

    /// Returns the number of total visitors
    #[inline]
    #[must_use]
    pub fn visitors(&self) -> u32 {
        self.total_visits.load(Ordering::Relaxed)
    }

    /// Returns duration since the server started
    #[inline]
    #[must_use]
    pub fn since(&self) -> SignedDuration {
        Timestamp::now() - self.started
    }

    /// Reset the admin password
    ///
    /// # Errors
    ///
    /// Might return an SQL error if the database update fails.
    pub async fn reset_admin_password(&self, new_password: &str) -> Result<()> {
        let hashed = hash_password(new_password);
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "UPDATE USER SET password = ?1 WHERE username = 'admin'",
                    [hashed],
                )
            })
            .await?;
        Ok(())
    }

    /// Replace the admin password with a freshly generated one, returning it so
    /// it can be shown to the administrator once. The previous password stops
    /// working as soon as this returns.
    ///
    /// Generated the same way as the password [`State::new`] hands back, for an
    /// administrator who has no way to type one in — a GUI server has no prompt
    /// to confirm a chosen password at, where the command line has
    /// `admin reset-admin-password`.
    ///
    /// # Errors
    ///
    /// Might return an SQL error if the database update fails.
    pub async fn regenerate_admin_password(&self) -> Result<Zeroizing<String>> {
        let password = Zeroizing::new(Uuid::new_v4().to_string());
        self.reset_admin_password(&password).await?;
        Ok(password)
    }

    /// Whether anonymous clients are allowed to connect to the server.
    ///
    /// # Errors
    ///
    /// Database errors can occur if the query fails.
    #[inline]
    #[must_use]
    pub fn anonymous_clients_allowed(&self) -> bool {
        self.allow_anonymous.load(Ordering::Relaxed)
    }

    /// Enable or disable anonymous client connections
    ///
    /// # Errors
    ///
    /// Database errors can occur if the query fails.
    pub async fn anonymous_clients_enabled(&self, anon: bool) -> Result<()> {
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "UPDATE SERVER_CONFIG SET allow_anonymous_clients = ?1;",
                    [anon],
                )
            })
            .await?;
        self.allow_anonymous.store(anon, Ordering::Relaxed);
        self.broadcast_server_info().await;
        self.notify_trackers();
        Ok(())
    }

    /// Authenticate a user, returns the user's ID and whether they belong to the
    /// administrators group if authenticated.
    ///
    /// # Errors
    ///
    /// Errors result if the password is incorrect, of the user doesn't have a password or doesn't exist,
    /// or if there's a database error.
    pub async fn authenticate_user(&self, auth: UserAuthentication) -> Result<(u32, bool)> {
        let auth_clone = auth.clone();
        let (id, db_password, admin) = self
            .sqlite
            .conn(move |conn| {
                conn.query_one(
                    "SELECT u.id, u.password, \
                     EXISTS(SELECT 1 FROM USERGROUP ug JOIN GRP g ON ug.gid = g.id \
                            WHERE ug.uid = u.id AND g.name = 'admin') AS admin \
                     FROM USER u WHERE u.username = ?1;",
                    [&auth_clone.username],
                    |row| {
                        let id: i32 = row.get(0)?;
                        let password: String = row.get(1)?;
                        let admin: bool = row.get(2)?;
                        Ok((id, password, admin))
                    },
                )
            })
            .await?;

        let password_hashed = PasswordHash::new(&db_password)?;
        Argon2::default().verify_password(auth.password.as_ref(), &password_hashed)?;

        Ok((u32::try_from(id)?, admin || id == 0))
    }

    /// The server's current display name.
    #[must_use]
    pub fn server_name(&self) -> String {
        self.name
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// The server's current description.
    #[must_use]
    pub fn server_description(&self) -> String {
        self.description
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// (Admin) Set the server's display name and persist it.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn set_server_name(&self, name: String) -> Result<()> {
        name.clone_into(
            &mut self
                .name
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        self.sqlite
            .conn(move |conn| conn.execute("UPDATE SERVER_CONFIG SET name = ?1", [name]))
            .await?;
        self.broadcast_server_info().await;
        self.notify_trackers();
        Ok(())
    }

    /// (Admin) Set the server's description and persist it.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn set_server_description(&self, description: String) -> Result<()> {
        description.clone_into(
            &mut self
                .description
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        self.sqlite
            .conn(move |conn| {
                conn.execute("UPDATE SERVER_CONFIG SET description = ?1", [description])
            })
            .await?;
        self.broadcast_server_info().await;
        self.notify_trackers();
        Ok(())
    }

    /// (Admin) List all user accounts.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    ///
    /// # Panics
    ///
    /// Despite the call to `unwrap()`, a panic is not possible as the same variable used for
    /// insertion is then used for retrieval.
    pub async fn admin_list_users(&self) -> Result<Vec<AdminUser>> {
        let rows = self
            .sqlite
            .conn(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, username, (password IS NOT NULL) AS enabled, readonly, created \
                    FROM USER ORDER BY id;",
                )?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, u32>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, bool>(2)?,
                            row.get::<_, bool>(3)?,
                            row.get::<_, DbTimestamp>(4)?.0,
                        ))
                    })?
                    .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()?;
                Ok(rows)
            })
            .await?;

        let mut groups_map = HashMap::new();
        for row in &rows {
            let id = row.0;
            let groups = self.user_groups(id).await?;
            groups_map.insert(id, groups);
        }

        Ok(rows
            .into_iter()
            .map(|(id, username, enabled, readonly, created)| {
                let groups = groups_map.get(&id).unwrap().to_owned();
                let admin = groups.contains(&"admin".to_string());
                AdminUser {
                    id,
                    username,
                    admin,
                    enabled,
                    readonly,
                    created,
                    groups,
                }
            })
            .collect())
    }

    /// (Admin) Create a user account and grant its initial group memberships.
    ///
    /// # Errors
    ///
    /// Returns an error if the username already exists, a named group does not
    /// exist, or on a database failure.
    pub async fn create_user_admin(
        &self,
        username: String,
        password: &str,
        groups: Vec<String>,
    ) -> Result<()> {
        let uid = self.create_user(username.clone(), password).await?;
        for group in groups {
            let gid = self.group_id(&group).await?;
            self.add_user_to_group(uid, gid).await?;
        }
        Ok(())
    }

    /// (Admin) The groups a user account may belong to.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn admin_list_groups(&self) -> Result<Vec<Group>> {
        let groups = self
            .sqlite
            .conn(move |conn| {
                let mut statement =
                    conn.prepare("SELECT id, name, description, color FROM GRP ORDER BY name;")?;
                statement
                    .query_map([], |row| {
                        Ok(Group {
                            id: row.get::<_, u32>(0)?,
                            name: row.get::<_, String>(1)?,
                            description: row.get::<_, Option<String>>(2)?,
                            color: row.get::<_, Option<i64>>(3)?.map(color_from_db),
                        })
                    })?
                    .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()
            })
            .await?;
        Ok(groups)
    }

    /// (Admin) Create a group. Red is reserved for the built-in admin group, so
    /// a red colour is rejected here.
    ///
    /// # Errors
    ///
    /// Returns an error on an empty/duplicate name, a reserved-red colour, or a
    /// database failure.
    pub async fn create_group(
        &self,
        name: String,
        description: Option<String>,
        color: Option<[u8; 3]>,
    ) -> Result<()> {
        ensure!(!name.trim().is_empty(), "Group name cannot be empty");
        ensure!(
            !color.is_some_and(is_reserved_red),
            "Red is reserved for the admin group"
        );
        let color_db = color.map(color_to_db);
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "INSERT INTO GRP(name, description, color) VALUES(?1, ?2, ?3);",
                    params![name, description, color_db],
                )
            })
            .await?;
        Ok(())
    }

    /// (Admin) Rename a group and set its description and colour. The built-in
    /// admin group (id 0) keeps its name; only it may be red.
    ///
    /// # Errors
    ///
    /// Returns an error on an empty name, a reserved-red colour on a non-admin
    /// group, or a database failure.
    pub async fn edit_group(
        &self,
        id: u32,
        name: String,
        description: Option<String>,
        color: Option<[u8; 3]>,
    ) -> Result<()> {
        ensure!(!name.trim().is_empty(), "Group name cannot be empty");
        // Only the admin group (id 0) may be red.
        ensure!(
            id == 0 || !color.is_some_and(is_reserved_red),
            "Red is reserved for the admin group"
        );
        // Don't let the admin group be renamed; admin detection relies on it.
        let name = if id == 0 { "admin".to_string() } else { name };
        let color_db = color.map(color_to_db);
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "UPDATE GRP SET name = ?1, description = ?2, color = ?3 WHERE id = ?4;",
                    params![name, description, color_db, id],
                )
            })
            .await?;
        self.refresh_user_colors().await;
        Ok(())
    }

    /// (Admin) Delete a group by id. The built-in admin group (id 0) cannot be
    /// deleted. Removes the group's memberships and chatroom restrictions too.
    ///
    /// # Errors
    ///
    /// Returns an error when deleting the admin group or on a database failure.
    pub async fn delete_group(&self, id: u32) -> Result<()> {
        ensure!(id != 0, "The admin group cannot be deleted");
        self.sqlite
            .conn(move |conn| {
                conn.execute("DELETE FROM USERGROUP WHERE gid = ?1;", [id])?;
                conn.execute("DELETE FROM CHATROOM_GROUP WHERE gid = ?1;", [id])?;
                conn.execute("DELETE FROM GRP WHERE id = ?1;", [id])
            })
            .await?;
        self.refresh_user_colors().await;
        Ok(())
    }

    /// The mixed name colour for a user: the component-wise average of the
    /// colours of the coloured groups they belong to, or `None` if none.
    async fn user_color(&self, uid: u32) -> Option<[u8; 3]> {
        let colors: Vec<i64> = self
            .sqlite
            .conn(move |conn| {
                let mut statement = conn.prepare(
                    "SELECT g.color FROM GRP g JOIN USERGROUP ug ON ug.gid = g.id \
                     WHERE ug.uid = ?1 AND g.color IS NOT NULL;",
                )?;
                statement
                    .query_map([uid], |row| row.get::<_, i64>(0))?
                    .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()
            })
            .await
            .unwrap_or_default();

        if colors.is_empty() {
            return None;
        }
        let count = i64::try_from(colors.len()).unwrap_or(1).max(1);
        let (mut r, mut g, mut b) = (0_i64, 0_i64, 0_i64);
        for color in colors {
            let [cr, cg, cb] = color_from_db(color);
            r += i64::from(cr);
            g += i64::from(cg);
            b += i64::from(cb);
        }
        let avg = |sum: i64| u8::try_from(sum / count).unwrap_or(u8::MAX);
        Some([avg(r), avg(g), avg(b)])
    }

    /// Recompute the mixed colour of every connected authenticated user and, if
    /// any changed, re-broadcast the roster. Called after group or membership
    /// changes so tinting stays current.
    async fn refresh_user_colors(&self) {
        let targets: Vec<(u16, u32)> = self
            .connections
            .read()
            .await
            .iter()
            .filter_map(|c| c.user.user_id.map(|uid| (c.connection_id, uid)))
            .collect();

        let mut new_colors: HashMap<u16, Option<[u8; 3]>> = HashMap::new();
        for (connection_id, uid) in targets {
            new_colors.insert(connection_id, self.user_color(uid).await);
        }

        let mut changed = false;
        {
            let mut connections = self.connections.write().await;
            for conn in connections.iter_mut() {
                if let Some(color) = new_colors.get(&conn.connection_id)
                    && conn.user.color != *color
                {
                    let mut updated = (*conn.user).clone();
                    updated.color = *color;
                    conn.user = Arc::new(updated);
                    changed = true;
                }
            }
        }
        if changed {
            self.broadcast_user_list().await;
        }
    }

    /// Resolve a group name to its id, erroring if no such group exists.
    async fn group_id(&self, group: &str) -> Result<u32> {
        let group_owned = group.to_string();
        let id = self
            .sqlite
            .conn(move |conn| {
                conn.query_one(
                    "SELECT id FROM GRP WHERE name = ?1;",
                    [group_owned],
                    |row| row.get::<_, u32>(0),
                )
                .optional()
            })
            .await?;
        id.ok_or_else(|| anyhow!("No such group: {group}"))
    }

    /// (Admin) Add a user account to a group by id. Adding a membership the user
    /// already has is a no-op, and an unknown group id is also a no-op (the
    /// `SELECT` yields no row to insert).
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn add_user_to_group(&self, uid: u32, gid: u32) -> Result<()> {
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "INSERT OR IGNORE INTO USERGROUP(uid, gid) VALUES(?1, ?2);",
                    params![uid, gid],
                )
            })
            .await?;
        self.refresh_user_colors().await;
        Ok(())
    }

    /// (Admin) Remove a user account from a group by id. The built-in `admin`
    /// account (id 0) cannot be removed from the built-in `admin` group (id 0),
    /// so the server can't be locked out of its own administration.
    ///
    /// # Errors
    ///
    /// Returns an error when removing the built-in admin from the admin group or
    /// on a database failure.
    pub async fn remove_user_from_group(&self, uid: u32, gid: u32) -> Result<()> {
        // The schema seeds both the admin user and admin group with id 0.
        ensure!(
            !(uid == 0 && gid == 0),
            "The built-in admin account cannot be removed from the admin group"
        );
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "DELETE FROM USERGROUP WHERE uid = ?1 AND gid = ?2;",
                    params![uid, gid],
                )
            })
            .await?;
        self.refresh_user_colors().await;
        Ok(())
    }

    async fn user_groups(&self, uid: u32) -> Result<Vec<String>> {
        self.sqlite
            .conn(move |conn| {
                let mut statement = conn
                    .prepare("SELECT g.name FROM GRP g JOIN USERGROUP ug ON (ug.gid = g.id) WHERE ug.uid = ?1;")?;
                statement
                    .query_map([uid], |row| row.get::<_, String>(0))?
                    .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()
            })
            .await
            .map_err(Into::into)
    }

    /// Group names for a connection's requester (empty for a guest).
    async fn requester_groups(&self, user: &ConnectedUser) -> Vec<String> {
        match user.user_id {
            Some(uid) => self.user_groups(uid).await.unwrap_or_default(),
            None => Vec::new(),
        }
    }

    /// Handle a shared-directory listing request, producing the reply to send.
    async fn file_list(&self, path: &str, user: &ConnectedUser) -> ClientMessagesEncrypted {
        use conclave_common::files::FilePermission;
        let Some(root) = self.share_directory.clone() else {
            return file_error("File sharing is not enabled");
        };
        let dir = match files::resolve(&root, path) {
            Ok(dir) if dir.is_dir() => dir,
            Ok(_) => return file_error("Not a directory"),
            Err(e) => return file_error(e.to_string()),
        };
        let groups = self.requester_groups(user).await;
        let allowed = user.admin
            || files::has_permission(
                &root,
                &dir,
                &groups,
                user.user_id.is_none(),
                FilePermission::List,
            );
        if !allowed {
            return ClientMessagesEncrypted::Error(ServerError::NotAuthorized);
        }
        match files::list_dir(&dir) {
            Ok(entries) => ClientMessagesEncrypted::FileListResponse {
                path: path.to_string(),
                entries,
            },
            Err(e) => file_error(e.to_string()),
        }
    }

    /// Handle a file-download request by streaming the file to the client.
    async fn file_download(
        &self,
        path: &str,
        user: &ConnectedUser,
        write: &Arc<RwLock<EncryptedWrite<{ DEFAULT_REKEY_INTERVAL }>>>,
        addr: &SocketAddr,
    ) {
        use conclave_common::files::FilePermission;
        let Some(root) = self.share_directory.clone() else {
            reply(write, addr, &file_error("File sharing is not enabled")).await;
            return;
        };
        let file = match files::resolve(&root, path) {
            Ok(file) if file.is_file() => file,
            Ok(_) => {
                reply(write, addr, &file_error("Not a file")).await;
                return;
            }
            Err(e) => {
                reply(write, addr, &file_error(e.to_string())).await;
                return;
            }
        };
        // Read permission is checked on the file's containing directory.
        let dir = file.parent().unwrap_or(&root).to_path_buf();
        let groups = self.requester_groups(user).await;
        let allowed = user.admin
            || files::has_permission(
                &root,
                &dir,
                &groups,
                user.user_id.is_none(),
                FilePermission::Read,
            );
        if !allowed {
            reply(
                write,
                addr,
                &ClientMessagesEncrypted::Error(ServerError::NotAuthorized),
            )
            .await;
            return;
        }

        let mut handle = match std::fs::File::open(&file) {
            Ok(handle) => handle,
            Err(e) => {
                reply(write, addr, &file_error(e.to_string())).await;
                return;
            }
        };
        let size = handle.metadata().map_or(0, |m| m.len());
        let begin = ClientMessagesEncrypted::FileDownloadBegin {
            path: path.to_string(),
            size,
        };
        if write.write().await.send(&begin.to_vec()).await.is_err() {
            return;
        }
        let mut buffer = vec![0u8; 64 * 1024];
        loop {
            let read = match std::io::Read::read(&mut handle, &mut buffer) {
                Ok(0) => break,
                Ok(read) => read,
                Err(e) => {
                    error!("Error reading {}: {e}", file.display());
                    break;
                }
            };
            let chunk = ClientMessagesEncrypted::FileDownloadChunk {
                data: buffer[..read].to_vec(),
            };
            if write.write().await.send(&chunk.to_vec()).await.is_err() {
                return;
            }
        }
        let _ = write
            .write()
            .await
            .send(&ClientMessagesEncrypted::FileDownloadEnd.to_vec())
            .await;
    }

    /// Validate an upload request and open the temp file to receive it.
    async fn file_upload_begin(
        &self,
        path: &str,
        size: u64,
        user: &ConnectedUser,
        connection_id: u16,
    ) -> Result<Upload> {
        use conclave_common::files::FilePermission;
        let root = self
            .share_directory
            .clone()
            .ok_or_else(|| anyhow!("File sharing is not enabled"))?;
        if let Some(max) = self.max_upload_size() {
            ensure!(size <= max, "Upload exceeds the size limit of {max} bytes");
        }
        let final_path = files::resolve_target(&root, path)?;
        ensure!(
            std::fs::symlink_metadata(&final_path).is_err(),
            "A file with that name already exists"
        );
        let parent = final_path.parent().unwrap_or(&root).to_path_buf();
        let groups = self.requester_groups(user).await;
        let allowed = user.admin
            || files::has_permission(
                &root,
                &parent,
                &groups,
                user.user_id.is_none(),
                FilePermission::Write,
            );
        ensure!(allowed, "Permission denied");

        let temp_path = parent.join(format!(".conclave-upload-{connection_id}.tmp"));
        let _ = std::fs::remove_file(&temp_path);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp_path)?;
        Ok(Upload {
            temp_path,
            final_path,
            file,
            written: 0,
            max: self.max_upload_size(),
        })
    }

    /// Delete a shared file or empty directory, returning an error reply on
    /// failure and `None` on success.
    async fn file_delete(
        &self,
        path: &str,
        user: &ConnectedUser,
    ) -> Option<ClientMessagesEncrypted> {
        use conclave_common::files::FilePermission;
        let root = self.share_directory.clone()?;
        let target = match files::resolve(&root, path) {
            Ok(target) => target,
            Err(e) => return Some(file_error(e.to_string())),
        };
        let parent = target.parent().unwrap_or(&root).to_path_buf();
        let groups = self.requester_groups(user).await;
        let allowed = user.admin
            || files::has_permission(
                &root,
                &parent,
                &groups,
                user.user_id.is_none(),
                FilePermission::Delete,
            );
        if !allowed {
            return Some(ClientMessagesEncrypted::Error(ServerError::NotAuthorized));
        }
        match files::delete(&target) {
            Ok(()) => None,
            Err(e) => Some(file_error(e.to_string())),
        }
    }

    /// Create a new directory, returning an error reply on failure and `None` on
    /// success. Requires the `Write` permission on the parent directory.
    async fn file_mkdir(
        &self,
        path: &str,
        user: &ConnectedUser,
    ) -> Option<ClientMessagesEncrypted> {
        use conclave_common::files::FilePermission;
        let root = self.share_directory.clone()?;
        // Validates the parent exists safely and the name is a non-reserved
        // single component; the target itself must not yet exist.
        let target = match files::resolve_target(&root, path) {
            Ok(target) => target,
            Err(e) => return Some(file_error(e.to_string())),
        };
        let parent = target.parent().unwrap_or(&root).to_path_buf();
        let groups = self.requester_groups(user).await;
        let allowed = user.admin
            || files::has_permission(
                &root,
                &parent,
                &groups,
                user.user_id.is_none(),
                FilePermission::Write,
            );
        if !allowed {
            return Some(ClientMessagesEncrypted::Error(ServerError::NotAuthorized));
        }
        match std::fs::create_dir(&target) {
            Ok(()) => None,
            Err(e) => Some(file_error(e.to_string())),
        }
    }

    /// (Admin) The current server-wide limits.
    #[inline]
    fn server_limits(&self) -> conclave_common::admin::server::ServerLimits {
        conclave_common::admin::server::ServerLimits {
            max_upload_size: self.max_upload_size(),
            max_connections: self.max_connections(),
        }
    }

    /// (Admin) Read-only information about the shared directory: its path and
    /// the total/available space on its filesystem.
    #[inline]
    fn share_info(&self) -> Option<conclave_common::files::ShareInfo> {
        let root = self.share_directory.as_ref()?;
        // The filesystem holding the share is the disk whose mount point is the
        // deepest prefix of the share path.
        let (total_bytes, available_bytes) = if let Ok(disks) =
            sysinfo::Disks::new_with_refreshed_list()
            && let Some(disk) = disks
                .iter()
                .filter(|disk| root.starts_with(disk.mount_point()))
                .max_by_key(|disk| disk.mount_point().as_os_str().len())
        {
            (disk.total_space(), disk.available_space())
        } else {
            (0, 0)
        };

        Some(conclave_common::files::ShareInfo {
            path: root.display().to_string(),
            total_bytes,
            available_bytes,
        })
    }

    /// (Admin) Read a shared directory's ACL.
    #[inline]
    fn get_file_acl(&self, path: &str) -> Result<files::DirAcl> {
        let root = self
            .share_directory
            .clone()
            .ok_or_else(|| anyhow!("File sharing is not enabled"))?;
        let dir = files::resolve(&root, path)?;
        ensure!(dir.is_dir(), "Not a directory");
        Ok(files::read_acl(&dir))
    }

    /// (Admin) Replace a shared directory's ACL.
    fn set_file_acl(&self, path: &str, acl: &files::DirAcl) -> Result<()> {
        let root = self
            .share_directory
            .clone()
            .ok_or_else(|| anyhow!("File sharing is not enabled"))?;
        let dir = files::resolve(&root, path)?;
        ensure!(dir.is_dir(), "Not a directory");
        files::write_acl(&dir, acl)
    }

    /// (Admin) Delete a user account by login name. The built-in `admin`
    /// account cannot be deleted.
    ///
    /// # Errors
    ///
    /// Returns an error when deleting the built-in admin or on a database failure.
    pub async fn delete_user(&self, uid: u32) -> Result<()> {
        ensure!(uid != 0, "The built-in admin account cannot be deleted");
        self.sqlite
            .conn(move |conn| {
                conn.execute("DELETE FROM USERGROUP WHERE uid = ?1;", [&uid])?;
                conn.execute("DELETE FROM USER WHERE id = ?1;", [&uid])
            })
            .await?;
        Ok(())
    }

    /// (Admin) The configured trackers as `(host, port)` pairs.
    pub async fn list_trackers(&self) -> Vec<TrackerWithKey> {
        self.trackers.read().await.clone()
    }

    /// (Admin) The configured trackers, enabled ones first, with whether each
    /// one's key has changed.
    ///
    /// # Errors
    ///
    /// Returns an error if the disabled trackers can't be read from the
    /// database.
    pub async fn admin_list_trackers(&self) -> Result<Vec<AdminTracker>> {
        let mut list: Vec<AdminTracker> = {
            let changed = self.tracker_key_changed.read().await;
            self.trackers
                .read()
                .await
                .iter()
                .map(|tracker| AdminTracker {
                    tracker: tracker.clone(),
                    key_changed: changed.contains(tracker),
                    enabled: true,
                })
                .collect()
        };

        let disabled = self
            .sqlite
            .conn(|conn| {
                conn.prepare("SELECT host, port, key FROM TRACKER WHERE enabled = false")?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                    .collect::<async_sqlite::rusqlite::Result<Vec<(String, u16, String)>>>()
            })
            .await?;
        for row in disabled {
            list.push(AdminTracker {
                tracker: TrackerWithKey::try_from(row)?,
                key_changed: false,
                enabled: false,
            });
        }
        Ok(list)
    }

    /// (Admin) Enable or disable a configured tracker. A disabled tracker
    /// keeps its saved key but isn't advertised to, including after a
    /// restart; enabling it starts advertising again.
    ///
    /// # Errors
    ///
    /// Returns an error if no such tracker is configured, or on a database
    /// failure.
    pub async fn set_tracker_enabled(&self, tracker: &Tracker, enabled: bool) -> Result<()> {
        if !enabled {
            return self.disable_tracker(tracker).await;
        }
        if self.trackers.read().await.iter().any(|t| t == tracker) {
            return Ok(()); // already enabled
        }

        let host = tracker.host.clone();
        let port = tracker.port;
        let row = self
            .sqlite
            .conn(move |conn| {
                conn.query_row(
                    "UPDATE TRACKER SET enabled = true WHERE host = ?1 AND port = ?2 RETURNING host, port, key",
                    params![host, port],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
            })
            .await?;
        let Some(row) = row else {
            bail!(
                "Tracker {}:{} is not configured",
                tracker.host,
                tracker.port
            );
        };
        let tracker = TrackerWithKey::try_from(row)?;
        {
            let mut trackers = self.trackers.write().await;
            if !trackers.iter().any(|t| t == &tracker) {
                trackers.push(tracker.clone());
            }
        }
        if self.serving.load(Ordering::Relaxed) {
            self.spawn_advertiser(tracker);
        }
        Ok(())
    }

    /// (Admin) Add a tracker with a key the admin has already confirmed, then
    /// persist the tracker list. We only advertise to it while its signed server
    /// list verifies with this key.
    ///
    /// # Errors
    ///
    /// Returns an error if the tracker is already configured, or on a database
    /// failure.
    pub async fn add_tracker_with_key(&self, tracker: TrackerWithKey) -> Result<()> {
        {
            let mut trackers = self.trackers.write().await;
            ensure!(
                !trackers.iter().any(|t| t == &tracker),
                "Tracker {} is already configured",
                tracker.as_string()
            );
            trackers.push(tracker.clone());
        }
        self.tracker_key_changed.write().await.remove(&tracker);
        // Start advertising to the new tracker right away if we're running.
        if self.serving.load(Ordering::Relaxed) {
            self.spawn_advertiser(tracker);
        }
        self.persist_trackers().await
    }

    /// (Admin) Add a tracker by host and port, trusting the key it presents
    /// now, then persist the tracker list. Prefer fetching the key with
    /// [`Tracker::as_with_key`], having a person confirm it, and calling
    /// [`Self::add_tracker_with_key`].
    ///
    /// # Errors
    ///
    /// An error might occur if the tracker is unreachable or on a database
    /// failure.
    pub async fn add_tracker_host(&self, host: String, port: u16) -> Result<()> {
        let tracker: Tracker = (host, port).into();
        if self.trackers.read().await.iter().any(|t| t == &tracker) {
            return Ok(());
        }
        // Fetch the tracker's key without holding the trackers lock.
        let tracker = tracker.as_with_key().await?;
        self.add_tracker_with_key(tracker).await
    }

    /// (Admin) Remove a tracker by host and port, then persist the tracker list.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn remove_tracker_host(&self, host: &str, port: u16) -> Result<()> {
        {
            let tracker: Tracker = (host, port).into();
            let mut trackers = self.trackers.write().await;
            trackers.retain(|t| t != &tracker);
            self.tracker_key_changed
                .write()
                .await
                .retain(|t| t != &tracker);
        }
        self.persist_trackers().await?;

        // Saving the list leaves disabled trackers alone, so delete this one
        // in case it's disabled.
        let host = host.to_string();
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "DELETE FROM TRACKER WHERE host = ?1 AND port = ?2",
                    params![host, port],
                )
            })
            .await?;
        Ok(())
    }

    /// Stop advertising to a tracker and mark it disabled in the database,
    /// keeping its row (and saved key) rather than deleting it. Disabled
    /// trackers aren't loaded at startup; enabling the tracker, or adding it
    /// again, turns it back on.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    async fn disable_tracker(&self, tracker: &Tracker) -> Result<()> {
        {
            let mut trackers = self.trackers.write().await;
            trackers.retain(|t| t != tracker);
            self.tracker_key_changed
                .write()
                .await
                .retain(|t| t != tracker);
        }
        let host = tracker.host.clone();
        let port = tracker.port;
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "UPDATE TRACKER SET enabled = false WHERE host = ?1 AND port = ?2",
                    params![host, port],
                )
            })
            .await?;
        Ok(())
    }

    /// Persist the current in-memory tracker list to the database, replacing any
    /// previously stored enabled trackers so removals are reflected. Disabled
    /// trackers are left alone.
    async fn persist_trackers(&self) -> Result<()> {
        // Snapshot the trackers first: the `conn` closure is synchronous and
        // can't await the `RwLock`.
        let rows: Vec<(String, u16, String)> = self
            .trackers
            .read()
            .await
            .iter()
            .map(|tracker| (tracker.host.clone(), tracker.port, tracker.key_as_str()))
            .collect();

        self.sqlite
            .conn(move |conn| {
                conn.execute("DELETE FROM TRACKER WHERE enabled = true", [])?;
                for (host, port, key) in &rows {
                    conn.execute(
                        "INSERT OR REPLACE INTO TRACKER (host, port, key) VALUES (?1, ?2, ?3)",
                        params![host, port, key],
                    )?;
                }
                Ok(())
            })
            .await?;

        Ok(())
    }

    /// Create a new user
    ///
    /// # Errors
    ///
    /// Returns an error if the username already exists or if there's a database error.
    pub async fn create_user(&self, username: String, password: &str) -> Result<u32> {
        let username_clone = username.clone();
        let user_id = self
            .sqlite
            .conn(move |conn| {
                conn.query_one(
                    "SELECT id from USER where username = ?1;",
                    [username_clone],
                    |row| {
                        let id: Option<u32> = row.get(0)?;
                        Ok(id)
                    },
                )
                .optional()
            })
            .await?;

        ensure!(user_id.is_none(), "User already exists");

        let username_clone = username.clone();
        let hashed_password = hash_password(password);
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "INSERT INTO USER(username, password) VALUES(?1, ?2);",
                    [username_clone, hashed_password],
                )
            })
            .await?;

        let user_id = self
            .sqlite
            .conn(move |conn| {
                conn.query_one(
                    "SELECT id from USER where username = ?1;",
                    [username],
                    |row| {
                        let id: u32 = row.get(0)?;
                        Ok(id)
                    },
                )
            })
            .await?;

        Ok(user_id)
    }

    /// Disable a user's account. Re-enabling requires a password reset.
    ///
    /// # Errors
    ///
    /// Invalid username results in an error.
    pub async fn disable_user(&self, username: String) -> Result<()> {
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "UPDATE USER SET PASSWORD = NULL WHERE username = ?1;",
                    [username],
                )
            })
            .await?;
        Ok(())
    }

    /// Add a tracker to the server configuration, fetching its key.
    ///
    /// # Errors
    ///
    /// An error might occur if the tracker is unreachable or on a database
    /// update problem.
    pub async fn add_tracker(&self, ip: IpAddr, port: u16) -> Result<()> {
        self.add_tracker_host(ip.to_string(), port).await
    }

    /// The server's current advertisement for trackers.
    async fn advertisement(&self) -> ServerAdvertisement {
        ServerAdvertisement {
            name: self.server_name(),
            description: self.server_description(),
            version: VERSION.clone(),
            anonymous: self.allow_anonymous.load(Ordering::Relaxed),
            users_connected: u16::try_from(self.connections.read().await.len()).unwrap_or_default(),
            max_users: self.max_connections.load(Ordering::Relaxed),
            started: self.started,
            ip: self.ip,
            port: self.port,
            domain: self.domain.clone(),
            key: self.public_key.clone(),
        }
    }

    /// Whether a tracker is currently configured.
    async fn has_tracker(&self, tracker: &TrackerWithKey) -> bool {
        self.trackers.read().await.iter().any(|t| t == tracker)
    }

    /// The tracker as currently configured, with its saved key; `None` once
    /// it's removed. Read afresh on each connection, since removing a tracker
    /// and adding it again may change its key.
    async fn configured_tracker(&self, tracker: &TrackerWithKey) -> Option<TrackerWithKey> {
        self.trackers
            .read()
            .await
            .iter()
            .find(|t| *t == tracker)
            .cloned()
    }

    /// Wake the advertising tasks so they re-send the current advertisement to
    /// their trackers immediately.
    fn notify_trackers(&self) {
        self.tracker_update.send_modify(|version| {
            *version = version.wrapping_add(1);
        });
    }

    /// Ensure a persistent advertising task is running for every configured
    /// tracker.
    async fn start_tracker_advertising(&self) {
        for tracker in self.trackers.read().await.clone() {
            self.spawn_advertiser(tracker);
        }
    }

    /// Spawn a persistent advertising task for a tracker, unless one is already
    /// running for it.
    fn spawn_advertiser(&self, tracker: TrackerWithKey) {
        let self_clone = self.clone();
        tokio::spawn(async move {
            // Claim the tracker so a concurrent add can't start a second task.
            if !self_clone.advertising.write().await.insert(tracker.clone()) {
                return;
            }
            self_clone.advertise_to_tracker(&tracker).await;
            self_clone.advertising.write().await.remove(&tracker);
        });
    }

    /// Maintain a persistent advertising connection to a single tracker: connect,
    /// send the advertisement, and re-send it whenever our information changes.
    /// Dropping the connection (on shutdown or when the tracker is removed) tells
    /// the tracker we are gone. Reconnects with a short delay after any failure.
    ///
    /// The tracker normally never writes on this connection, so the read side
    /// mostly watches for it going away: end-of-file means it closed (it stopped
    /// or restarted). A tracker host that vanished without closing is caught by
    /// TCP keepalive, which makes the read fail. The one message it may send is
    /// [`TrackerProtocol::TrackerWontListPrivateServer`], from a public tracker
    /// refusing our private address: we then disable the tracker and stop.
    #[allow(clippy::too_many_lines)]
    async fn advertise_to_tracker(&self, tracker: &TrackerWithKey) {
        /// Delay before reconnecting after a connection failure.
        const RECONNECT_DELAY: std::time::Duration = std::time::Duration::from_secs(5);
        /// How often to re-check that this tracker is still configured.
        const LIVENESS_CHECK: std::time::Duration = std::time::Duration::from_secs(10);
        /// Limit on connecting or sending, so an unresponsive tracker can't stall us.
        const IO_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
        /// Delay before trying again after a tracker's list failed to verify:
        /// longer, since it usually takes an admin to resolve.
        const KEY_CHANGED_DELAY: std::time::Duration = std::time::Duration::from_secs(60);

        let mut updates = self.tracker_update.subscribe();
        let name = tracker.as_string();

        while self.serving.load(Ordering::Relaxed) {
            let Some(current) = self.configured_tracker(tracker).await else {
                return; // removed
            };
            // Like SSH: the tracker's signed server list must verify with the
            // saved key before we tell it anything.
            let mut stream =
                match tokio::time::timeout(IO_TIMEOUT, current.connect_verified()).await {
                    Ok(Ok(stream)) => {
                        if self.tracker_key_changed.write().await.remove(&current) {
                            info!("Tracker {name} signs with its saved key again");
                        }
                        stream
                    }
                    Ok(Err(e)) if e.downcast_ref::<TrackerKeyChanged>().is_some() => {
                        error!("{e} Not advertising to it.");
                        self.tracker_key_changed.write().await.insert(current);
                        tokio::time::sleep(KEY_CHANGED_DELAY).await;
                        continue;
                    }
                    Ok(Err(e)) => {
                        error!("Failed to connect to tracker {name}: {e}");
                        tokio::time::sleep(RECONNECT_DELAY).await;
                        continue;
                    }
                    Err(_) => {
                        error!("Timed out connecting to tracker {name}");
                        tokio::time::sleep(RECONNECT_DELAY).await;
                        continue;
                    }
                };
            if let Err(e) = Self::tracker_keepalive(&stream) {
                warn!("Couldn't enable keepalive for tracker {name}: {e}");
            }
            let (mut read, mut write) = stream.split();

            let advert = AdvertiseServer(self.advertisement().await);
            match tokio::time::timeout(IO_TIMEOUT, advert.send(&mut write)).await {
                Ok(Ok(())) => info!("Advertising to tracker {name}"),
                Ok(Err(e)) => {
                    error!("Failed to advertise to tracker {name}: {e}");
                    tokio::time::sleep(RECONNECT_DELAY).await;
                    continue;
                }
                Err(_) => {
                    error!("Timed out advertising to tracker {name}");
                    tokio::time::sleep(RECONNECT_DELAY).await;
                    continue;
                }
            }

            // Read the tracker's messages, skipping any we don't act on. Kept
            // as one future across the `select!` below, since a partially read
            // message would be lost if it were cancelled and restarted.
            let reader = async {
                loop {
                    match TrackerProtocol::receive(&mut read).await {
                        Ok(TrackerProtocol::TrackerWontListPrivateServer) => return Ok(()),
                        Ok(other) => debug!("Ignoring message from tracker {name}: {other:?}"),
                        Err(e) => return Err(e),
                    }
                }
            };
            tokio::pin!(reader);

            // Hold the connection open, re-advertising on every change, until we
            // stop serving, the tracker is removed, or the connection breaks.
            loop {
                tokio::select! {
                    changed = updates.changed() => {
                        if changed.is_err() {
                            return; // state dropped: shutting down
                        }
                        let advert = AdvertiseServer(self.advertisement().await);
                        if !matches!(
                            tokio::time::timeout(IO_TIMEOUT, advert.send(&mut write)).await,
                            Ok(Ok(()))
                        ) {
                            warn!("Lost connection to tracker {name}; reconnecting");
                            break;
                        }
                    }
                    received = &mut reader => {
                        match received {
                            Ok(()) => {
                                error!(
                                    "Tracker {name} is public and won't list a server at a private address ({}); disabling it",
                                    self.url
                                );
                                let host_port: Tracker = (tracker.host.clone(), tracker.port).into();
                                if let Err(e) = self.disable_tracker(&host_port).await {
                                    error!("Failed to disable tracker {name}: {e}");
                                }
                                return;
                            }
                            Err(e)
                                if e.downcast_ref::<std::io::Error>().is_some_and(|e| {
                                    e.kind() == std::io::ErrorKind::UnexpectedEof
                                }) =>
                            {
                                warn!("Tracker {name} closed the connection; reconnecting");
                                break;
                            }
                            Err(e) => {
                                warn!("Lost connection to tracker {name}: {e}; reconnecting");
                                break;
                            }
                        }
                    }
                    () = tokio::time::sleep(LIVENESS_CHECK) => {
                        if !self.serving.load(Ordering::Relaxed)
                            || !self.has_tracker(tracker).await
                        {
                            return;
                        }
                    }
                }
            }

            tokio::time::sleep(RECONNECT_DELAY).await;
        }
    }

    /// Turn on TCP keepalive for a tracker connection, so a tracker whose host
    /// disappeared without closing the connection is noticed in about a minute
    /// rather than never. It also keeps NAT and firewall state for the idle
    /// connection from expiring.
    #[inline]
    fn tracker_keepalive(stream: &TcpStream) -> std::io::Result<()> {
        let keepalive = socket2::TcpKeepalive::new()
            .with_time(std::time::Duration::from_secs(30))
            .with_interval(std::time::Duration::from_secs(10))
            .with_retries(3);
        socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)
    }

    /// Run the server logic, does not return.
    ///
    /// # Errors
    ///
    /// An error returns if there's a network or database problem.
    #[allow(clippy::too_many_lines)]
    #[tracing::instrument]
    pub async fn serve(&self) -> Result<()> {
        // Mark ourselves serving before starting the advertising tasks, which
        // check this flag to decide whether to keep running.
        self.serving.store(true, Ordering::Relaxed);
        self.start_tracker_advertising().await;

        // Periodically re-broadcast the roster so idle times (and idle-based
        // greying) stay current even when nobody is sending anything.
        let sweeper = self.clone();
        tokio::spawn(async move {
            while sweeper.serving.load(Ordering::Relaxed) {
                tokio::time::sleep(std::time::Duration::from_mins(1)).await;
                if !sweeper.connections.read().await.is_empty() {
                    sweeper.broadcast_user_list().await;
                }
            }
        });

        let self_clone = self.clone();

        let disconnect_bytes = ServerMessagesEncrypted::Disconnect.to_vec();
        let listener = bind_tcp(SocketAddr::new(self.ip, self.port))?;
        let relay_handle = self.open_voice_socket(listener.local_addr()?);

        if let Some(mdns) = &self_clone.mdns {
            let service = self_clone.mdns_service_info()?;
            trace!("Registering MDNS service...");
            mdns.register(service)?;
        }
        let accept_handle = tokio::spawn(async move {
            while self_clone.serving.load(Ordering::Relaxed) {
                match listener.accept().await {
                    Ok((mut socket, client)) => {
                        let client_ip = client.ip().to_canonical();
                        let blocked = self_clone
                            .blocked_ips
                            .read()
                            .await
                            .iter()
                            .any(|network| network.contains(client_ip));
                        if blocked {
                            error!("Connection attempt from blocked IP {}", client.ip());
                            if socket.shutdown().await.is_err() {
                                warn!(
                                    "Error trying to shutdown the connection from the blocked IP"
                                );
                            }
                            continue;
                        }

                        let message = match unencrypted::ClientToServer::receive(&mut socket).await
                        {
                            Ok(message) => message,
                            Err(e) => {
                                error!("Failed to receive message: {e}");
                                continue;
                            }
                        };
                        match message {
                            unencrypted::ClientToServer::KeyRequest => {
                                let response = unencrypted::ServerToClient::PublicKey(
                                    self_clone.public_key.clone(),
                                );
                                if let Err(e) = response.send(&mut socket).await {
                                    error!("Failed to send key response: {e}");
                                }
                            }
                            unencrypted::ClientToServer::VersionRequest => {
                                let response =
                                    unencrypted::ServerToClient::Version(VERSION.clone());
                                if let Err(e) = response.send(&mut socket).await {
                                    error!("Failed to send version response: {e}");
                                }
                            }
                            unencrypted::ClientToServer::GoCrypto => {
                                let mut stream = match DefaultEncryptedStream::accept(
                                    socket,
                                    &self_clone.private_key,
                                )
                                .await
                                {
                                    Ok(s) => s,
                                    Err(e) => {
                                        error!("Failed to start encrypted connection: {e}");
                                        continue;
                                    }
                                };
                                match stream.recv().await {
                                    Ok(bytes) => match ServerMessagesEncrypted::from_bytes(&bytes) {
                                        // Describing the server is not joining it:
                                        // no identity key is needed and no roster
                                        // entry is made. The server still only
                                        // describes itself to a caller it would
                                        // admit, so the same credentials rule
                                        // applies as when connecting.
                                        Ok(ServerMessagesEncrypted::ServerInformationQuery(
                                            auth,
                                        )) => {
                                            let admitted = if let Some(auth) = auth {
                                                let uname = auth.username.clone();
                                                self_clone
                                                    .authenticate_user(auth)
                                                    .await
                                                    .map_err(|_| {
                                                        warn!(
                                                            "Authentication failed for: username {uname} from {client}"
                                                        );
                                                        ServerError::AuthenticationFailed
                                                    })
                                                    .map(|_| ())
                                            } else if self_clone
                                                .allow_anonymous
                                                .load(Ordering::Relaxed)
                                            {
                                                Ok(())
                                            } else {
                                                Err(ServerError::AuthenticationRequired)
                                            };
                                            let response = match admitted {
                                                Ok(()) => {
                                                    ClientMessagesEncrypted::ServerInformationResponse(
                                                        self_clone.server_information().await,
                                                    )
                                                }
                                                Err(error) => ClientMessagesEncrypted::Error(error),
                                            };
                                            if let Err(e) = stream.send(&response.to_vec()).await {
                                                error!(
                                                    "Failed to send server info to {client}: {e}"
                                                );
                                            }
                                            // Nothing was registered, so there is
                                            // nothing to tear down: dropping the
                                            // stream ends it.
                                        }
                                        Ok(
                                            ServerMessagesEncrypted::ServerAuthenticationRequest(
                                                AuthRequest {
                                                    display_name,
                                                    timezone: user_local_time,
                                                    avatar,
                                                    profile,
                                                    urls,
                                                    auth,
                                                    kem_key,
                                                },
                                            ),
                                        ) => {
                                            // Joining is what requires an identity
                                            // key: peers derive the direct-message
                                            // and file encryption key from it, so a
                                            // member without one could only be
                                            // written to in the clear.
                                            let Some(client_key) = stream.client_key().cloned()
                                            else {
                                                warn!(
                                                    "Rejecting {client}: no identity key offered"
                                                );
                                                let error_message = ClientMessagesEncrypted::Error(
                                                    ServerError::IdentityKeyRequired,
                                                )
                                                .to_vec();
                                                if let Err(e) = stream.send(&error_message).await {
                                                    error!(
                                                        "Failed to send key rejection to {client}: {e}"
                                                    );
                                                }
                                                self_clone
                                                    .incorrect_logins
                                                    .fetch_add(1, Ordering::Relaxed);
                                                continue;
                                            };

                                            // Drop oversized avatars rather than
                                            // relaying abuse to every peer.
                                            let avatar = avatar.filter(|bytes| {
                                                if bytes.len() > MAX_AVATAR_BYTES {
                                                    warn!(
                                                        "Rejecting {}-byte avatar from {client} (limit {MAX_AVATAR_BYTES})",
                                                        bytes.len()
                                                    );
                                                    false
                                                } else {
                                                    true
                                                }
                                            });
                                            let (user_id, admin) = if let Some(inner_auth) = auth {
                                                let uname = inner_auth.username.clone();
                                                if let Ok((user_id, admin)) =
                                                    self_clone.authenticate_user(inner_auth).await
                                                {
                                                    info!(
                                                        "User {display_name} authenticated: uname: {uname}, uid: {user_id}"
                                                    );
                                                    (Some(user_id), admin)
                                                } else {
                                                    let error_message =
                                                        ClientMessagesEncrypted::Error(
                                                            ServerError::AuthenticationFailed,
                                                        )
                                                        .to_vec();
                                                    warn!(
                                                        "Authentication failed for: username {uname} from {client}"
                                                    );
                                                    if let Err(e) =
                                                        stream.send(&error_message).await
                                                    {
                                                        error!(
                                                            "Failed to send server auth error to {client}: {e}"
                                                        );
                                                    }
                                                    self_clone
                                                        .incorrect_logins
                                                        .fetch_add(1, Ordering::Relaxed);
                                                    continue;
                                                }
                                            } else if self_clone
                                                .allow_anonymous
                                                .load(Ordering::Relaxed)
                                            {
                                                (None, false)
                                            } else {
                                                warn!(
                                                    "Attempted anonymous connection from {client} for display name {display_name}"
                                                );
                                                let error_message = ClientMessagesEncrypted::Error(
                                                    ServerError::AuthenticationRequired,
                                                )
                                                .to_vec();
                                                if let Err(e) = stream.send(&error_message).await {
                                                    error!(
                                                        "Failed to send server auth error to {client}: {e}"
                                                    );
                                                }
                                                self_clone
                                                    .incorrect_logins
                                                    .fetch_add(1, Ordering::Relaxed);
                                                continue;
                                            };

                                            // Enforce the optional concurrent-connection
                                            // limit. Administrators are exempt so a full
                                            // server can still be managed.
                                            if !admin
                                                && let Some(max) = self_clone.max_connections()
                                                && self_clone.connections.read().await.len()
                                                    >= usize::from(max)
                                            {
                                                warn!(
                                                    "Rejecting {client}: server at capacity ({max} connections)"
                                                );
                                                let full = ClientMessagesEncrypted::Error(
                                                    ServerError::AtCapacity,
                                                )
                                                .to_vec();
                                                if let Err(e) = stream.send(&full).await {
                                                    error!(
                                                        "Failed to send capacity rejection to {client}: {e}"
                                                    );
                                                }
                                                continue;
                                            }

                                            // Register the connection BEFORE replying, so any
                                            // client that has received its response is already
                                            // present in the roster (closes a connect race).
                                            let (read_half, write_half) = stream.into_split();
                                            let write = Arc::new(RwLock::new(write_half));
                                            let addr = Arc::new(client);
                                            let id = self_clone
                                                .next_connection_id
                                                .fetch_add(1, Ordering::Relaxed);
                                            let cancel = Arc::new(Notify::new());
                                            let now = Timestamp::now();
                                            let last_active =
                                                Arc::new(AtomicI64::new(now.as_second()));
                                            let color = match user_id {
                                                Some(uid) => self_clone.user_color(uid).await,
                                                None => None,
                                            };
                                            let user = Arc::new(ConnectedUser {
                                                id,
                                                display_name,
                                                admin,
                                                connected_since: SignedDuration::default(),
                                                idle: SignedDuration::default(),
                                                color,
                                                user_id,
                                                identity: UserKey {
                                                    signing: client_key,
                                                    kem: kem_key,
                                                },
                                                timezone: user_local_time,
                                                avatar,
                                            });
                                            let connection = ClientConnection {
                                                connection_id: id,
                                                conn: write.clone(),
                                                user: user.clone(),
                                                addr: addr.clone(),
                                                connected_at: now,
                                                last_active: last_active.clone(),
                                                cancel: cancel.clone(),
                                                profile,
                                                urls,
                                            };
                                            if let Some(uid) = user_id {
                                                info!(
                                                    "{} (uid: {uid}) connected from {addr}",
                                                    user.display_name
                                                );
                                            } else {
                                                info!(
                                                    "{} connected from {addr}",
                                                    user.display_name
                                                );
                                            }
                                            self_clone.connections.write().await.push(connection);
                                            self_clone.total_visits.fetch_add(1, Ordering::Relaxed);

                                            // Reply with the server information and session
                                            // details over the shared write half. On failure,
                                            // drop the just-registered connection.
                                            let server_bytes =
                                                ClientMessagesEncrypted::ServerInformationResponse(
                                                    self_clone.server_information().await,
                                                )
                                                .to_vec();
                                            let session_bytes =
                                                ClientMessagesEncrypted::SessionInfo {
                                                    user_id,
                                                    admin,
                                                }
                                                .to_vec();
                                            // Push the chatrooms this user may see
                                            // so chat is available immediately,
                                            // without the client having to ask.
                                            let chat_bytes =
                                                ClientMessagesEncrypted::ChatRoomsResponse(
                                                    self_clone
                                                        .chatrooms_for_user(user_id, admin)
                                                        .await,
                                                )
                                                .to_vec();
                                            // Likewise push the forum topics this
                                            // user may see, so forums are ready
                                            // without an extra round-trip.
                                            let forum_bytes =
                                                ClientMessagesEncrypted::ForumTopicsResponse(
                                                    self_clone
                                                        .forum_topics_for_user(user_id, admin)
                                                        .await,
                                                )
                                                .to_vec();
                                            // Push the server banner so the client
                                            // can show it once this server is active.
                                            let banner_bytes =
                                                self_clone.banner_response().await.to_vec();
                                            let send_result = {
                                                let mut guard = write.write().await;
                                                let mut result = guard.send(&server_bytes).await;
                                                if result.is_ok() {
                                                    result = guard.send(&session_bytes).await;
                                                }
                                                if result.is_ok() {
                                                    result = guard.send(&chat_bytes).await;
                                                }
                                                if result.is_ok() {
                                                    result = guard.send(&forum_bytes).await;
                                                }
                                                if result.is_ok() {
                                                    result = guard.send(&banner_bytes).await;
                                                }
                                                result
                                            };
                                            if let Err(e) = send_result {
                                                error!("Failed to send handshake to {client}: {e}");
                                                self_clone
                                                    .connections
                                                    .write()
                                                    .await
                                                    .retain(|c| c.addr != addr);
                                                continue;
                                            }

                                            // Service this client on its own task so a slow
                                            // or idle client can't stall the others and a
                                            // disconnect is noticed as soon as it happens.
                                            let client_state = self_clone.clone();
                                            tokio::spawn(async move {
                                                client_state
                                                    .handle_client(
                                                        read_half,
                                                        write,
                                                        addr,
                                                        user,
                                                        cancel,
                                                        last_active,
                                                    )
                                                    .await;
                                            });

                                            // Push the updated roster to every client,
                                            // off the accept path so a slow client can't
                                            // hold up new connections, and refresh the
                                            // user count advertised to trackers.
                                            let broadcaster = self_clone.clone();
                                            tokio::spawn(async move {
                                                broadcaster.broadcast_user_list().await;
                                            });
                                            self_clone.notify_trackers();
                                        }
                                        Ok(_) => {
                                            warn!(
                                                "Unexpected protocol message received when expecting to switch to encrypted communications from {client}"
                                            );
                                            if let Err(e) = stream.send(&disconnect_bytes).await {
                                                error!(
                                                    "Failed to disconnect message to {client}: {e}"
                                                );
                                            }
                                        }
                                        Err(e) => {
                                            error!(
                                                "Error decoding encrypted message from {client}: {e}"
                                            );
                                        }
                                    },
                                    Err(e) => {
                                        error!(
                                            "Error decoding unencrypted message from {client}: {e}"
                                        );
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => {
                        error!("Failed to accept connection: {e}");
                        break;
                    }
                }
            }
        });

        let accepted = accept_handle.await;
        if let Some(relay) = relay_handle {
            relay.abort();
        }
        *self
            .voice_socket
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        accepted?;

        Ok(())
    }

    /// Service a single client on its own task: read messages and respond until
    /// the client disconnects or the socket errors, then drop it from the roster
    /// and notify the remaining clients. The read half is owned here; the write
    /// half is shared so the server can also push roster updates to this client.
    #[allow(clippy::too_many_lines)]
    async fn handle_client(
        &self,
        mut read: EncryptedRead<{ DEFAULT_REKEY_INTERVAL }>,
        write: Arc<RwLock<EncryptedWrite<{ DEFAULT_REKEY_INTERVAL }>>>,
        addr: Arc<SocketAddr>,
        user: Arc<ConnectedUser>,
        cancel: Arc<Notify>,
        last_active: Arc<AtomicI64>,
    ) {
        let keep_alive_bytes = ServerMessagesEncrypted::KeepAlive.to_vec();

        // In-progress upload for this connection, if any.
        let mut upload: Option<Upload> = None;

        loop {
            let message = tokio::select! {
                result = read.recv() => match result {
                    Ok(message) => message,
                    // EOF here is the normal path for a client that drops without
                    // sending `Disconnect`; treat it as an ordinary disconnect.
                    Err(e) => {
                        info!("Connection {addr:?} closed: {e}");
                        break;
                    }
                },
                // An administrator kicked this connection.
                () = cancel.notified() => {
                    info!("Connection {addr:?} kicked");
                    break;
                }
            };

            let message = match ServerMessagesEncrypted::from_bytes(&message) {
                Ok(message) => message,
                Err(e) => {
                    error!("Error decoding message from {addr:?}: {e}");
                    break;
                }
            };

            // Treat anything but the keep-alive heartbeat as user activity, so an
            // idle user's name un-greys as soon as they do something.
            if !matches!(message, ServerMessagesEncrypted::KeepAlive) {
                self.mark_active(&last_active).await;
            }

            match message {
                ServerMessagesEncrypted::KeepAlive => {
                    if let Err(e) = write.write().await.send(&keep_alive_bytes).await {
                        error!("Failed to send keep alive to {addr:?}: {e}");
                    }
                }

                ServerMessagesEncrypted::ServerInformationRequest => {
                    let info = ClientMessagesEncrypted::ServerInformationResponse(
                        self.server_information().await,
                    )
                    .to_vec();
                    if let Err(e) = write.write().await.send(&info).await {
                        error!("Failed to send server info to {addr:?}: {e}");
                    }
                }

                ServerMessagesEncrypted::ListConnectedUsersRequest => {
                    let response = ClientMessagesEncrypted::ListConnectedUsersResponse(
                        self.connected_users().await,
                    )
                    .to_vec();
                    if let Err(e) = write.write().await.send(&response).await {
                        error!("Failed to send connected users to {addr:?}: {e}");
                    }
                }

                ServerMessagesEncrypted::UserDetailsRequest(id) => {
                    // Privileged fields (username, IP) are only filled in for an
                    // administrator connection.
                    let details = self.user_details(id, user.admin).await;
                    let response = ClientMessagesEncrypted::UserDetailsResponse(details).to_vec();
                    if let Err(e) = write.write().await.send(&response).await {
                        error!("Failed to send user details to {addr:?}: {e}");
                    }
                }

                ServerMessagesEncrypted::ChatRoomsRequest => {
                    let rooms = self.chatrooms_for_user(user.user_id, user.admin).await;
                    let response = ClientMessagesEncrypted::ChatRoomsResponse(rooms).to_vec();
                    if let Err(e) = write.write().await.send(&response).await {
                        error!("Failed to send chatroom list to {addr:?}: {e}");
                    }
                }

                ServerMessagesEncrypted::ChatJoin(room) => {
                    self.chat_join(user.id, room, &user).await;
                }

                ServerMessagesEncrypted::ChatLeave(room) => {
                    self.chat_leave(user.id, room, &user.display_name).await;
                }

                ServerMessagesEncrypted::VoiceJoin(room) => {
                    self.voice_join(room, &user).await;
                }

                ServerMessagesEncrypted::VoiceLeave => {
                    self.voice_leave(user.id).await;
                }

                ServerMessagesEncrypted::VoiceKey { to, sealed } => {
                    self.voice_key(user.id, to, sealed).await;
                }

                ServerMessagesEncrypted::ChatSend { room, message } => {
                    self.chat_send(user.id, room, message, &user).await;
                }

                ServerMessagesEncrypted::ChatReact {
                    room,
                    message,
                    emoji,
                    add,
                } => {
                    self.chat_react(user.id, room, message, emoji, add, &user)
                        .await;
                }

                ServerMessagesEncrypted::ChatSetTopic { room, topic } => {
                    self.chat_set_topic(user.id, room, topic, &user).await;
                }

                ServerMessagesEncrypted::ForumTopicsRequest => {
                    let topics = self.forum_topics_for_user(user.user_id, user.admin).await;
                    reply(
                        &write,
                        &addr,
                        &ClientMessagesEncrypted::ForumTopicsResponse(topics),
                    )
                    .await;
                }

                ServerMessagesEncrypted::ForumThreadsRequest { topic } => {
                    if self.can_access_topic(topic, user.user_id, user.admin).await {
                        let threads = self.forum_threads(topic).await;
                        reply(
                            &write,
                            &addr,
                            &ClientMessagesEncrypted::ForumThreadsResponse { topic, threads },
                        )
                        .await;
                    }
                }

                ServerMessagesEncrypted::ForumThreadOpen { thread } => {
                    self.forum_open(user.id, thread, &user).await;
                }

                ServerMessagesEncrypted::ForumThreadClose { thread } => {
                    self.forum_close(user.id, thread).await;
                }

                ServerMessagesEncrypted::ForumNewThread(new) => {
                    let topic = new.topic;
                    if self.can_access_topic(topic, user.user_id, user.admin).await {
                        match self.create_forum_thread(new, &user).await {
                            Ok(info) => self.broadcast_forum_thread(topic, info).await,
                            Err(e) => {
                                reply(
                                    &write,
                                    &addr,
                                    &ClientMessagesEncrypted::Error(ServerError::ActionFailed(
                                        e.to_string(),
                                    )),
                                )
                                .await;
                            }
                        }
                    }
                }

                ServerMessagesEncrypted::ForumNewPost(new) => {
                    let thread = new.thread;
                    if self
                        .can_access_thread(thread, user.user_id, user.admin)
                        .await
                    {
                        match self.create_forum_post(new, &user).await {
                            Ok(post) => {
                                self.broadcast_to_thread(
                                    thread,
                                    &ClientMessagesEncrypted::ForumPostEvent { post },
                                )
                                .await;
                            }
                            Err(e) => {
                                reply(
                                    &write,
                                    &addr,
                                    &ClientMessagesEncrypted::Error(ServerError::ActionFailed(
                                        e.to_string(),
                                    )),
                                )
                                .await;
                            }
                        }
                    }
                }

                ServerMessagesEncrypted::ForumPollVote(vote) => {
                    // The thread has to be reachable before the poll is, so a
                    // gated topic gates its polls without a rule of its own.
                    let thread = self.thread_of_poll(vote.poll).await;
                    let reachable = match thread {
                        Some(thread) => {
                            self.can_access_thread(thread, user.user_id, user.admin)
                                .await
                        }
                        None => false,
                    };
                    if reachable {
                        match self.forum_poll_vote(vote, Voter::of(&user)).await {
                            Ok(thread) => self.broadcast_poll(thread).await,
                            Err(e) => {
                                reply(
                                    &write,
                                    &addr,
                                    &ClientMessagesEncrypted::Error(ServerError::ActionFailed(
                                        e.to_string(),
                                    )),
                                )
                                .await;
                            }
                        }
                    }
                }

                ServerMessagesEncrypted::ForumReact { post, emoji, add } => {
                    // The post's thread has to be reachable before its
                    // reactions are, so a gated topic gates these too.
                    let thread = self.thread_of_post(post).await;
                    let reachable = match thread {
                        Some(thread) => {
                            self.can_access_thread(thread, user.user_id, user.admin)
                                .await
                        }
                        None => false,
                    };
                    if reachable {
                        match self.forum_react(post, emoji, add, &user).await {
                            Ok(thread) => self.broadcast_post_reactions(thread, post).await,
                            Err(e) => {
                                reply(
                                    &write,
                                    &addr,
                                    &ClientMessagesEncrypted::Error(ServerError::ActionFailed(
                                        e.to_string(),
                                    )),
                                )
                                .await;
                            }
                        }
                    }
                }

                ServerMessagesEncrypted::ForumDeletePost { post } => {
                    if user.admin {
                        match self.delete_forum_post(post).await {
                            Ok(thread) => {
                                self.broadcast_to_thread(
                                    thread,
                                    &ClientMessagesEncrypted::ForumPostDeleted { thread, post },
                                )
                                .await;
                            }
                            Err(e) => {
                                reply(
                                    &write,
                                    &addr,
                                    &ClientMessagesEncrypted::Error(ServerError::ActionFailed(
                                        e.to_string(),
                                    )),
                                )
                                .await;
                            }
                        }
                    } else {
                        reply(
                            &write,
                            &addr,
                            &ClientMessagesEncrypted::Error(ServerError::NotAuthorized),
                        )
                        .await;
                    }
                }

                ServerMessagesEncrypted::FileListRequest { path } => {
                    let response = self.file_list(&path, &user).await;
                    reply(&write, &addr, &response).await;
                }

                ServerMessagesEncrypted::FileDownloadRequest { path } => {
                    self.file_download(&path, &user, &write, &addr).await;
                }

                ServerMessagesEncrypted::FileUploadRequest { path, size } => {
                    // Discard any half-finished prior upload.
                    if let Some(previous) = upload.take() {
                        let _ = std::fs::remove_file(&previous.temp_path);
                    }
                    match self.file_upload_begin(&path, size, &user, user.id).await {
                        Ok(started) => {
                            upload = Some(started);
                            reply(&write, &addr, &ClientMessagesEncrypted::FileUploadReady).await;
                        }
                        Err(e) => reply(&write, &addr, &file_error(e.to_string())).await,
                    }
                }

                ServerMessagesEncrypted::FileUploadChunk { data } => {
                    if let Some(active) = upload.as_mut() {
                        active.written += data.len() as u64;
                        let too_big = active.max.is_some_and(|max| active.written > max);
                        let write_failed =
                            !too_big && std::io::Write::write_all(&mut active.file, &data).is_err();
                        if too_big || write_failed {
                            if let Some(aborted) = upload.take() {
                                let _ = std::fs::remove_file(&aborted.temp_path);
                            }
                            let reason = if too_big {
                                "Upload exceeds the size limit"
                            } else {
                                "Failed to write upload"
                            };
                            reply(&write, &addr, &file_error(reason)).await;
                        }
                    }
                }

                ServerMessagesEncrypted::FileUploadEnd => {
                    if let Some(finished) = upload.take() {
                        let response = match finalize_upload(finished) {
                            Ok(()) => ClientMessagesEncrypted::FileUploadComplete,
                            Err(e) => file_error(e.to_string()),
                        };
                        reply(&write, &addr, &response).await;
                    }
                }

                ServerMessagesEncrypted::FileDeleteRequest { path } => {
                    if let Some(err) = self.file_delete(&path, &user).await {
                        reply(&write, &addr, &err).await;
                    }
                }

                ServerMessagesEncrypted::FileMkdirRequest { path } => {
                    if let Some(err) = self.file_mkdir(&path, &user).await {
                        reply(&write, &addr, &err).await;
                    }
                }

                ServerMessagesEncrypted::PairOffer { to, offer } => {
                    let delivery = ClientMessagesEncrypted::PairOffered {
                        from: user.id,
                        offer,
                    };
                    self.send_to_connection(to, &delivery).await;
                }

                ServerMessagesEncrypted::DirectMessage { to, payload } => {
                    // Relay the encrypted message to the recipient
                    let delivery = ClientMessagesEncrypted::DirectMessageReceived {
                        from: user.id,
                        from_display_name: user.display_name.clone(),
                        payload,
                    };
                    self.send_to_connection(to, &delivery).await;
                }

                ServerMessagesEncrypted::DirectFileOffer {
                    to,
                    transfer,
                    size,
                    name,
                    group,
                } => {
                    if let Some(refusal) = self
                        .dm_file_offer(&user, to, transfer, size, name, group)
                        .await
                    {
                        reply(&write, &addr, &refusal).await;
                    }
                }

                ServerMessagesEncrypted::GroupCreate { group, invites } => {
                    if let Some(refusal) = self.group_create(&user, group, invites).await {
                        reply(&write, &addr, &refusal).await;
                    }
                }

                ServerMessagesEncrypted::GroupInvite { group, invites } => {
                    if let Some(refusal) = self.group_invite(&user, group, invites).await {
                        reply(&write, &addr, &refusal).await;
                    }
                }

                ServerMessagesEncrypted::GroupLeave { group } => {
                    self.group_leave(user.id, group).await;
                }

                ServerMessagesEncrypted::GroupMessage { group, payload } => {
                    if let Some(refusal) = self.group_message(user.id, group, payload).await {
                        reply(&write, &addr, &refusal).await;
                    }
                }

                ServerMessagesEncrypted::DirectFileAnswer {
                    to,
                    transfer,
                    accept,
                } => {
                    self.dm_file_answer(user.id, to, transfer, accept).await;
                }

                ServerMessagesEncrypted::DirectFileChunk { to, transfer, data } => {
                    if let Some(refusal) = self.dm_file_chunk(user.id, to, transfer, data).await {
                        reply(&write, &addr, &refusal).await;
                    }
                }

                ServerMessagesEncrypted::DirectFileEnd { to, transfer } => {
                    self.dm_file_end(user.id, to, transfer).await;
                }

                ServerMessagesEncrypted::DirectFileCancel {
                    to,
                    transfer,
                    outgoing,
                } => {
                    self.dm_file_cancel(user.id, to, transfer, outgoing).await;
                }

                ServerMessagesEncrypted::Disconnect => break,

                // Administrative requests: allowed only on an authenticated admin
                // connection. A single gate covers every admin message.
                ServerMessagesEncrypted::AdministrativeRequest(admin_request) => {
                    if user.admin {
                        self.handle_admin(admin_request, &write, &addr).await;
                    } else {
                        warn!("Rejected admin request from non-admin {addr:?}");
                        reply(
                            &write,
                            &addr,
                            &ClientMessagesEncrypted::Error(ServerError::NotAuthorized),
                        )
                        .await;
                    }
                }

                x => {
                    error!("Unexpected message from {addr:?}: {x:?}");
                    break;
                }
            }
        }

        // The client is gone: discard any half-finished upload, then drop it
        // from any chatrooms and the roster, tell everyone else, and refresh the
        // user count advertised to trackers.
        if let Some(pending) = upload {
            let _ = std::fs::remove_file(&pending.temp_path);
        }
        self.voice_leave(user.id).await;
        self.chat_leave_all(user.id, &user.display_name).await;
        self.forum_leave_all(user.id).await;
        self.dm_file_disconnect(user.id).await;
        self.connections.write().await.retain(|c| c.addr != addr);
        self.group_leave_all(user.id).await;
        self.broadcast_user_list().await;
        self.notify_trackers();
    }

    /// Perform an administrative request and reply to the requester. The caller
    /// (`handle_client`) has already confirmed the connection is an admin.
    #[inline]
    #[allow(clippy::too_many_lines)]
    async fn handle_admin(
        &self,
        msg: ServerAdminMessagesEncrypted,
        write: &Arc<RwLock<EncryptedWrite<{ DEFAULT_REKEY_INTERVAL }>>>,
        addr: &SocketAddr,
    ) {
        let ok = ClientAdminMessagesEncrypted::ActionOk;
        let result: Result<ClientAdminMessagesEncrypted> = match msg {
            ServerAdminMessagesEncrypted::SetServerName(name) => {
                self.set_server_name(name).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::SetServerDescription(description) => {
                self.set_server_description(description).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::SetAllowAnonymous(allow) => {
                self.anonymous_clients_enabled(allow).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::ListUsers => self
                .admin_list_users()
                .await
                .map(ClientAdminMessagesEncrypted::UsersResponse),
            ServerAdminMessagesEncrypted::ListGroups => self
                .admin_list_groups()
                .await
                .map(ClientAdminMessagesEncrypted::GroupsResponse),
            ServerAdminMessagesEncrypted::CreateGroup(CreateGroup {
                name,
                description,
                color,
            }) => self
                .create_group(name, description, color)
                .await
                .map(|()| ok),
            ServerAdminMessagesEncrypted::EditGroup(Group {
                id,
                name,
                description,
                color,
            }) => self
                .edit_group(id, name, description, color)
                .await
                .map(|()| ok),
            ServerAdminMessagesEncrypted::DeleteGroup(id) => {
                self.delete_group(id).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::CreateUser(user) => self
                .create_user_admin(user.username, &user.password, user.groups)
                .await
                .map(|()| ok),
            ServerAdminMessagesEncrypted::DeleteUser(uid) => {
                self.delete_user(uid).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::AddUserToGroup(m) => {
                self.add_user_to_group(m.uid, m.gid).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::RemoveUserFromGroup(m) => {
                self.remove_user_from_group(m.uid, m.gid).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::ListTrackers => self
                .admin_list_trackers()
                .await
                .map(ClientAdminMessagesEncrypted::TrackersResponse),
            ServerAdminMessagesEncrypted::FetchTrackerKey(tracker) => tracker
                .as_with_key()
                .await
                .map(ClientAdminMessagesEncrypted::TrackerKeyResponse),
            ServerAdminMessagesEncrypted::AddTracker(tracker) => {
                self.add_tracker_with_key(tracker).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::RemoveTracker(tracker) => self
                .remove_tracker_host(&tracker.host, tracker.port)
                .await
                .map(|()| ok),
            ServerAdminMessagesEncrypted::SetTrackerEnabled { tracker, enabled } => self
                .set_tracker_enabled(&tracker, enabled)
                .await
                .map(|()| ok),
            ServerAdminMessagesEncrypted::KickUser(id) => self.kick_user(id).await.map(|()| ok),
            ServerAdminMessagesEncrypted::SetChatEnabled(enabled) => {
                self.set_chat_enabled(enabled).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::ListChatrooms => self
                .admin_list_chatrooms()
                .await
                .map(ClientAdminMessagesEncrypted::ChatroomsResponse),
            ServerAdminMessagesEncrypted::CreateChatroom { name, groups } => {
                self.create_chatroom(name, groups).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::EditChatroom { id, name, groups } => {
                self.edit_chatroom(id, name, groups).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::DeleteChatroom(id) => {
                self.delete_chatroom(id).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::SetForumsEnabled(enabled) => {
                self.set_forums_enabled(enabled).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::SetVoiceEnabled(enabled) => {
                self.set_voice_enabled(enabled).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::ListForumTopics => self
                .admin_list_forum_topics()
                .await
                .map(ClientAdminMessagesEncrypted::ForumTopicsResponse),
            ServerAdminMessagesEncrypted::CreateForumTopic {
                name,
                description,
                groups,
            } => self
                .create_forum_topic(name, description, groups)
                .await
                .map(|()| ok),
            ServerAdminMessagesEncrypted::EditForumTopic {
                id,
                name,
                description,
                groups,
            } => self
                .edit_forum_topic(id, name, description, groups)
                .await
                .map(|()| ok),
            ServerAdminMessagesEncrypted::DeleteForumTopic(id) => {
                self.delete_forum_topic(id).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::SetServerBanner(banner) => {
                self.set_server_banner(banner).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::GetServerLimits => Ok(
                ClientAdminMessagesEncrypted::ServerLimitsResponse(self.server_limits()),
            ),
            ServerAdminMessagesEncrypted::SetMaxUploadSize(max) => {
                self.set_max_upload_size(max).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::SetMaxConnections(max) => {
                self.set_max_connections(max).await.map(|()| ok)
            }
            ServerAdminMessagesEncrypted::GetShareInfo => Ok(
                ClientAdminMessagesEncrypted::ShareInfoResponse(self.share_info()),
            ),
            ServerAdminMessagesEncrypted::GetFileAcl(path) => self
                .get_file_acl(&path)
                .map(|acl| ClientAdminMessagesEncrypted::FileAclResponse { path, acl }),
            ServerAdminMessagesEncrypted::SetFileAcl { path, acl } => {
                self.set_file_acl(&path, &acl).map(|()| ok)
            }
            // From a logged-in admin, never the console: the client can't claim otherwise.
            ServerAdminMessagesEncrypted::SendBroadcast { topic, timestamp } => self
                .send_broadcast(topic, timestamp, false)
                .await
                .map(|()| ok),
            // Unreachable: the caller only dispatches admin variants here.
            _ => return,
        };

        let response = result.map_or_else(
            |e| {
                warn!("Admin action failed for {addr:?}: {e}");
                ClientMessagesEncrypted::Error(ServerError::ActionFailed(e.to_string()))
            },
            ClientMessagesEncrypted::AdministrativeResponse,
        );
        reply(write, addr, &response).await;
    }

    /// Snapshot of the server's public information for clients.
    #[inline]
    async fn server_information(&self) -> ServerInformation {
        ServerInformation {
            name: self.server_name(),
            description: self.server_description(),
            url: self.url.clone(),
            key: self.public_key.clone(),
            version: VERSION.clone(),
            anonymous: self.allow_anonymous.load(Ordering::Relaxed),
            users_connected: u32::try_from(self.connections.read().await.len()).unwrap_or_default(),
            chat_enabled: self.chat_enabled.load(Ordering::Relaxed),
            forums_enabled: self.forums_enabled.load(Ordering::Relaxed),
            sharing_enabled: self.share_directory.is_some(),
            voice_enabled: self.voice_enabled(),
            voice_allowed: self.voice_allowed(),
        }
    }

    /// Send a message to every connected client. Serialized once, then sent to
    /// all clients concurrently so a slow client cannot delay delivery to the
    /// rest.
    async fn broadcast(&self, message: &ClientMessagesEncrypted) {
        let bytes = Arc::new(message.to_vec());

        // Clone the write-half handles out from under the read lock, then send
        // without holding the connections lock.
        let writers: Vec<_> = self
            .connections
            .read()
            .await
            .iter()
            .map(|c| c.conn.clone())
            .collect();

        let sends = writers.into_iter().map(|writer| {
            let bytes = Arc::clone(&bytes);
            async move {
                if let Err(e) = writer.write().await.send(&bytes).await {
                    error!("Failed to broadcast message: {e}");
                }
            }
        });
        futures::future::join_all(sends).await;
    }

    /// Send the current connected-users list to every connected client so their
    /// rosters update automatically when someone joins or leaves.
    async fn broadcast_user_list(&self) {
        self.broadcast(&ClientMessagesEncrypted::ListConnectedUsersResponse(
            self.connected_users().await,
        ))
        .await;
    }

    /// (Admin) Send a message to every connected user, the sender included, which
    /// their clients show as a pop-up. The administrator's timestamp is relayed as is.
    /// `console` marks a message sent from the server app itself rather than by a
    /// logged-in admin; only the server decides it, never a client's request.
    ///
    /// # Errors
    ///
    /// Returns an error if the message is blank or longer than [`MAX_BROADCAST_LEN`] bytes.
    pub async fn send_broadcast(
        &self,
        message: String,
        timestamp: Timestamp,
        console: bool,
    ) -> Result<()> {
        let message = message.trim();
        ensure!(!message.is_empty(), "Broadcast message is empty");
        ensure!(
            message.len() <= MAX_BROADCAST_LEN,
            "Broadcast message is longer than {MAX_BROADCAST_LEN} bytes"
        );
        info!("Broadcasting an administrator's message to all users");
        self.broadcast(&ClientMessagesEncrypted::Broadcast {
            message: message.to_string(),
            timestamp,
            console,
        })
        .await;
        Ok(())
    }

    /// Push the current server information to every connected client so their
    /// view updates when an admin changes the name or description.
    async fn broadcast_server_info(&self) {
        self.broadcast(&ClientMessagesEncrypted::ServerInformationResponse(
            self.server_information().await,
        ))
        .await;
    }

    // ── Chat ──────────────────────────────────────────────────────────────

    /// Whether chat is enabled on the server.
    #[inline]
    #[must_use]
    pub fn chat_enabled(&self) -> bool {
        self.chat_enabled.load(Ordering::Relaxed)
    }

    /// (Admin) Enable or disable chat. Disabling clears all room membership.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn set_chat_enabled(&self, enabled: bool) -> Result<()> {
        self.sqlite
            .conn(move |conn| {
                conn.execute("UPDATE SERVER_CONFIG SET chat_enabled = ?1;", [enabled])
            })
            .await?;
        self.chat_enabled.store(enabled, Ordering::Relaxed);
        if !enabled {
            self.voice_end(None, "Chat was disabled").await;
            self.chat_members.write().await.clear();
            self.chat_topics.write().await.clear();
        }
        // Tell clients chat is on/off and refresh their accessible-room lists.
        self.broadcast_server_info().await;
        self.broadcast_chatrooms().await;
        Ok(())
    }

    /// (Admin) All chatrooms with their group restrictions.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn admin_list_chatrooms(&self) -> Result<Vec<Chatroom>> {
        let rooms = self
            .sqlite
            .conn(move |conn| {
                let mut stmt = conn.prepare("SELECT id, name FROM CHATROOM ORDER BY id;")?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((row.get::<_, u16>(0)?, row.get::<_, String>(1)?))
                    })?
                    .collect::<async_sqlite::rusqlite::Result<Vec<(u16, String)>>>()?;

                let mut chatrooms = Vec::with_capacity(rows.len());
                for (id, name) in rows {
                    let mut gstmt = conn
                        .prepare("SELECT gid FROM CHATROOM_GROUP WHERE room = ?1 ORDER BY gid;")?;
                    let groups = gstmt
                        .query_map([id], |row| row.get::<_, u32>(0))?
                        .collect::<async_sqlite::rusqlite::Result<Vec<u32>>>()?;
                    chatrooms.push(Chatroom { id, name, groups });
                }
                Ok(chatrooms)
            })
            .await?;
        Ok(rooms)
    }

    /// (Admin) Create a chatroom, restricted to the given group ids (empty means
    /// open to everyone).
    ///
    /// # Errors
    ///
    /// Returns an error if the name is empty or already taken, or on a database
    /// failure.
    pub async fn create_chatroom(&self, name: String, groups: Vec<u32>) -> Result<()> {
        ensure!(!name.trim().is_empty(), "Chatroom name cannot be empty");
        self.sqlite
            .conn(move |conn| {
                conn.execute("INSERT INTO CHATROOM(name) VALUES(?1);", [&name])?;
                let id = conn.last_insert_rowid();
                for gid in &groups {
                    conn.execute(
                        "INSERT OR IGNORE INTO CHATROOM_GROUP(room, gid) VALUES(?1, ?2);",
                        params![id, gid],
                    )?;
                }
                Ok(())
            })
            .await?;
        self.broadcast_chatrooms().await;
        Ok(())
    }

    /// (Admin) Rename a chatroom and replace its group restrictions.
    ///
    /// # Errors
    ///
    /// Returns an error if the name is empty, or on a database failure.
    pub async fn edit_chatroom(&self, id: u16, name: String, groups: Vec<u32>) -> Result<()> {
        ensure!(!name.trim().is_empty(), "Chatroom name cannot be empty");
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "UPDATE CHATROOM SET name = ?1 WHERE id = ?2;",
                    params![name, id],
                )?;
                conn.execute("DELETE FROM CHATROOM_GROUP WHERE room = ?1;", [id])?;
                for gid in &groups {
                    conn.execute(
                        "INSERT OR IGNORE INTO CHATROOM_GROUP(room, gid) VALUES(?1, ?2);",
                        params![id, gid],
                    )?;
                }
                Ok(())
            })
            .await?;
        self.broadcast_chatrooms().await;
        Ok(())
    }

    /// (Admin) Delete a chatroom by id. The default `Public` room (id 0) cannot
    /// be deleted.
    ///
    /// # Errors
    ///
    /// Returns an error when deleting the Public room or on a database failure.
    pub async fn delete_chatroom(&self, id: u16) -> Result<()> {
        ensure!(id != 0, "The Public chatroom cannot be deleted");
        self.sqlite
            .conn(move |conn| {
                conn.execute("DELETE FROM CHATROOM_GROUP WHERE room = ?1;", [id])?;
                conn.execute("DELETE FROM CHATROOM WHERE id = ?1;", [id])
            })
            .await?;
        self.voice_end(Some(id), "The chatroom was deleted").await;
        self.chat_members.write().await.remove(&id);
        self.chat_topics.write().await.remove(&id);
        self.broadcast_chatrooms().await;
        Ok(())
    }

    /// The chatrooms a user may access. Empty when chat is disabled. A room with
    /// no group restriction is open to everyone; otherwise the user must be an
    /// admin or a member of one of the room's groups.
    async fn chatrooms_for_user(&self, user_id: Option<u32>, admin: bool) -> Vec<ChatroomInfo> {
        if !self.chat_enabled.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let uid = user_id.map_or(-1_i64, i64::from);
        let mut gating = self.gating_groups("CHATROOM_GROUP", "room").await;
        let mut rooms = self
            .sqlite
            .conn(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT c.id, c.name FROM CHATROOM c \
                     WHERE NOT EXISTS(SELECT 1 FROM CHATROOM_GROUP cg WHERE cg.room = c.id) \
                        OR ?1 \
                        OR EXISTS(SELECT 1 FROM CHATROOM_GROUP cg \
                                  JOIN USERGROUP ug ON ug.gid = cg.gid \
                                  WHERE cg.room = c.id AND ug.uid = ?2) \
                     ORDER BY c.id;",
                )?;
                stmt.query_map(params![admin, uid], |row| {
                    Ok(ChatroomInfo {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        restricted_to: Vec::new(),
                    })
                })?
                .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()
            })
            .await
            .unwrap_or_default();

        for room in &mut rooms {
            room.restricted_to = gating.remove(&u32::from(room.id)).unwrap_or_default();
        }
        rooms
    }

    /// Whether a user may access a specific chatroom.
    async fn can_access_room(&self, room: u16, user_id: Option<u32>, admin: bool) -> bool {
        if !self.chat_enabled.load(Ordering::Relaxed) {
            return false;
        }
        let uid = user_id.map_or(-1_i64, i64::from);
        let allowed = self
            .sqlite
            .conn(move |conn| {
                conn.query_row(
                    "SELECT (NOT EXISTS(SELECT 1 FROM CHATROOM_GROUP WHERE room = ?1)) \
                     OR ?2 \
                     OR EXISTS(SELECT 1 FROM CHATROOM_GROUP cg \
                               JOIN USERGROUP ug ON ug.gid = cg.gid \
                               WHERE cg.room = ?1 AND ug.uid = ?3) \
                     FROM CHATROOM WHERE id = ?1;",
                    params![room, admin, uid],
                    |row| row.get::<_, bool>(0),
                )
                .optional()
            })
            .await;
        matches!(allowed, Ok(Some(true)))
    }

    /// Send each connected client its own list of accessible chatrooms.
    async fn broadcast_chatrooms(&self) {
        let targets: Vec<_> = self
            .connections
            .read()
            .await
            .iter()
            .map(|c| (c.conn.clone(), c.user.user_id, c.user.admin))
            .collect();
        for (writer, user_id, admin) in targets {
            let rooms = self.chatrooms_for_user(user_id, admin).await;
            let bytes = ClientMessagesEncrypted::ChatRoomsResponse(rooms).to_vec();
            if let Err(e) = writer.write().await.send(&bytes).await {
                error!("Failed to send chatroom list: {e}");
            }
        }
    }

    /// Display names of the members currently in a room.
    async fn room_member_names(&self, room: u16) -> Vec<String> {
        let ids = self
            .chat_members
            .read()
            .await
            .get(&room)
            .cloned()
            .unwrap_or_default();
        self.connections
            .read()
            .await
            .iter()
            .filter(|c| ids.contains(&c.connection_id))
            .map(|c| c.user.display_name.clone())
            .collect()
    }

    /// Send a message to every member of a room, optionally excluding one
    /// connection (e.g. the sender of a join notice).
    async fn broadcast_to_room(
        &self,
        room: u16,
        message: &ClientMessagesEncrypted,
        exclude: Option<u16>,
    ) {
        let ids = self
            .chat_members
            .read()
            .await
            .get(&room)
            .cloned()
            .unwrap_or_default();
        let bytes = message.to_vec();
        let writers: Vec<_> = self
            .connections
            .read()
            .await
            .iter()
            .filter(|c| ids.contains(&c.connection_id) && Some(c.connection_id) != exclude)
            .map(|c| c.conn.clone())
            .collect();
        for writer in writers {
            if let Err(e) = writer.write().await.send(&bytes).await {
                error!("Failed to send chat message: {e}");
            }
        }
    }

    /// Send a single message to a specific connection by id.
    async fn send_to_connection(&self, connection_id: u16, message: &ClientMessagesEncrypted) {
        let writer = self
            .connections
            .read()
            .await
            .iter()
            .find(|c| c.connection_id == connection_id)
            .map(|c| c.conn.clone());
        if let Some(writer) = writer
            && let Err(e) = writer.write().await.send(&message.to_vec()).await
        {
            error!("Failed to send chat message: {e}");
        }
    }

    /// Whether a connection id belongs to a client that is still connected.
    async fn connection_present(&self, connection_id: u16) -> bool {
        self.connections
            .read()
            .await
            .iter()
            .any(|c| c.connection_id == connection_id)
    }

    /// Build the message telling one side that a transfer will not complete.
    #[inline]
    fn dm_file_failure(
        peer: u16,
        transfer: u32,
        outgoing: bool,
        reason: impl Into<String>,
    ) -> ClientMessagesEncrypted {
        ClientMessagesEncrypted::DirectFileFailed {
            peer,
            transfer,
            outgoing,
            reason: reason.into(),
        }
    }

    /// Register a user-to-user file offer and relay it to the recipient. The
    /// file itself is not sent yet: nothing moves until the recipient accepts.
    /// Returns a reply for the offering user when the server refuses to carry
    /// the transfer.
    async fn dm_file_offer(
        &self,
        from: &ConnectedUser,
        to: u16,
        transfer: u32,
        size: u64,
        name: Vec<u8>,
        group: Option<GroupId>,
    ) -> Option<ClientMessagesEncrypted> {
        use conclave_common::server::{MAX_DM_FILE_NAME_BYTES, MAX_DM_FILE_TRANSFERS};

        let refuse = |reason: &str| Some(Self::dm_file_failure(to, transfer, true, reason));

        // A file shared in a group goes to each member as its own transfer, so a
        // sender may have one per member in flight on top of the usual allowance.
        let max_transfers = if let Some(group) = group {
            let both_members = self
                .groups
                .read()
                .await
                .get(&group)
                .is_some_and(|members| members.contains(&from.id) && members.contains(&to));
            if !both_members {
                return refuse("That user is not in this group conversation");
            }
            MAX_DM_FILE_TRANSFERS + MAX_GROUP_MEMBERS
        } else {
            MAX_DM_FILE_TRANSFERS
        };

        if name.is_empty() || name.len() > MAX_DM_FILE_NAME_BYTES {
            return refuse("File name is missing or too long");
        }
        // The same limit as uploads to the server's share: an administrator sets
        // one ceiling for how large a file this server will carry.
        if let Some(max) = self.max_upload_size()
            && size > max
        {
            return refuse(&format!(
                "File is larger than this server's {max}-byte limit"
            ));
        }
        if !self.connection_present(to).await {
            return refuse("That user is no longer connected");
        }

        {
            let mut transfers = self.dm_transfers.write().await;
            if transfers.contains_key(&(from.id, transfer)) {
                return refuse("A transfer with that id is already in progress");
            }
            if transfers
                .keys()
                .filter(|(sender, _)| *sender == from.id)
                .count()
                >= max_transfers
            {
                return refuse("Too many file transfers in progress");
            }
            transfers.insert(
                (from.id, transfer),
                DmTransfer {
                    to,
                    size,
                    accepted: false,
                    relayed: 0,
                    chunks: 0,
                },
            );
        }

        self.send_to_connection(
            to,
            &ClientMessagesEncrypted::DirectFileOffered {
                from: from.id,
                from_display_name: from.display_name.clone(),
                transfer,
                size,
                name,
                group,
            },
        )
        .await;
        None
    }

    // ── Group conversations ───────────────────────────────────────────────

    /// The refusal sent back for a group request.
    #[inline]
    fn group_failure(group: GroupId, reason: impl Into<String>) -> ClientMessagesEncrypted {
        ClientMessagesEncrypted::GroupFailed {
            group,
            reason: reason.into(),
        }
    }

    /// Start a group conversation with `from` as its first member, adding and
    /// handing the key to each invited user. Returns a refusal for `from` if the
    /// group can't be started.
    async fn group_create(
        &self,
        from: &ConnectedUser,
        group: GroupId,
        invites: Vec<GroupKeyDelivery>,
    ) -> Option<ClientMessagesEncrypted> {
        {
            let mut groups = self.groups.write().await;
            if groups.contains_key(&group) {
                return Some(Self::group_failure(
                    group,
                    "That group id is already in use",
                ));
            }
            groups.insert(group, vec![from.id]);
        }
        self.group_add_members(from.id, group, invites).await;
        None
    }

    /// Add users to a group `from` is a member of, handing each the key.
    async fn group_invite(
        &self,
        from: &ConnectedUser,
        group: GroupId,
        invites: Vec<GroupKeyDelivery>,
    ) -> Option<ClientMessagesEncrypted> {
        let is_member = self
            .groups
            .read()
            .await
            .get(&group)
            .is_some_and(|members| members.contains(&from.id));
        if !is_member {
            return Some(Self::group_failure(
                group,
                "You are not in that group conversation",
            ));
        }
        self.group_add_members(from.id, group, invites).await;
        None
    }

    /// Add each invited user who is connected and not already a member, up to
    /// the group's size limit, relay their key, then tell every member the new
    /// membership. Invitations the server can't honour are reported to `from`.
    async fn group_add_members(&self, from: u16, group: GroupId, invites: Vec<GroupKeyDelivery>) {
        let mut delivered = Vec::new();
        let mut refused = Vec::new();
        for invite in invites {
            let present = self.connection_present(invite.to).await;
            let mut groups = self.groups.write().await;
            let Some(members) = groups.get_mut(&group) else {
                return;
            };
            if members.contains(&invite.to) {
                continue;
            }
            if !present {
                refused.push("a user who has since disconnected");
            } else if members.len() >= MAX_GROUP_MEMBERS {
                refused.push("users past the group's size limit");
            } else {
                members.push(invite.to);
                delivered.push(invite);
            }
        }

        for invite in delivered {
            self.send_to_connection(
                invite.to,
                &ClientMessagesEncrypted::GroupInvited {
                    group,
                    from,
                    key: invite.key,
                },
            )
            .await;
        }
        refused.dedup();
        for reason in refused {
            self.send_to_connection(
                from,
                &Self::group_failure(group, format!("Could not add {reason}")),
            )
            .await;
        }
        self.broadcast_group_members(group).await;
    }

    /// Take a user out of a group conversation, telling those left. The group
    /// ends when its last member leaves.
    async fn group_leave(&self, connection_id: u16, group: GroupId) {
        let removed = {
            let mut groups = self.groups.write().await;
            let Some(members) = groups.get_mut(&group) else {
                return;
            };
            let before = members.len();
            members.retain(|&member| member != connection_id);
            let removed = members.len() != before;
            if members.is_empty() {
                groups.remove(&group);
            }
            removed
        };
        if removed {
            self.broadcast_group_members(group).await;
        }
    }

    /// Take a departing connection out of every group conversation it was in.
    async fn group_leave_all(&self, connection_id: u16) {
        let groups: Vec<GroupId> = self
            .groups
            .read()
            .await
            .iter()
            .filter(|(_, members)| members.contains(&connection_id))
            .map(|(group, _)| *group)
            .collect();
        for group in groups {
            self.group_leave(connection_id, group).await;
        }
    }

    /// Relay a sealed message from a member to the group's other members.
    async fn group_message(
        &self,
        from: u16,
        group: GroupId,
        payload: Vec<u8>,
    ) -> Option<ClientMessagesEncrypted> {
        let recipients: Vec<u16> = match self.groups.read().await.get(&group) {
            Some(members) if members.contains(&from) => members
                .iter()
                .copied()
                .filter(|&member| member != from)
                .collect(),
            _ => {
                return Some(Self::group_failure(
                    group,
                    "You are not in that group conversation",
                ));
            }
        };
        let message = ClientMessagesEncrypted::GroupMessageReceived {
            group,
            from,
            payload,
        };
        for member in recipients {
            self.send_to_connection(member, &message).await;
        }
        None
    }

    /// Tell every member of a group who is in it now.
    async fn broadcast_group_members(&self, group: GroupId) {
        let ids = self
            .groups
            .read()
            .await
            .get(&group)
            .cloned()
            .unwrap_or_default();
        let members: Vec<GroupMember> = {
            let connections = self.connections.read().await;
            ids.iter()
                .filter_map(|id| {
                    connections
                        .iter()
                        .find(|c| c.connection_id == *id)
                        .map(|c| GroupMember {
                            id: *id,
                            display_name: c.user.display_name.clone(),
                        })
                })
                .collect()
        };
        let message = ClientMessagesEncrypted::GroupMembers { group, members };
        for id in ids {
            self.send_to_connection(id, &message).await;
        }
    }

    /// Relay a recipient's answer to a file offer. Only the user the offer was
    /// addressed to can answer it; declining ends the transfer here.
    async fn dm_file_answer(&self, responder: u16, offerer: u16, transfer: u32, accept: bool) {
        {
            let mut transfers = self.dm_transfers.write().await;
            // The offer must exist and must be the one addressed to this user.
            match transfers.get_mut(&(offerer, transfer)) {
                Some(pending) if pending.to == responder => {
                    if accept {
                        pending.accepted = true;
                    } else {
                        transfers.remove(&(offerer, transfer));
                    }
                }
                _ => return,
            }
        }
        self.send_to_connection(
            offerer,
            &ClientMessagesEncrypted::DirectFileAnswered {
                from: responder,
                transfer,
                accept,
            },
        )
        .await;
    }

    /// Relay a chunk of an accepted transfer. Returns a reply for the sender if
    /// the chunk does not belong to a live, accepted transfer or overruns the
    /// size that was offered; in that case the transfer is abandoned.
    async fn dm_file_chunk(
        &self,
        from: u16,
        to: u16,
        transfer: u32,
        data: Vec<u8>,
    ) -> Option<ClientMessagesEncrypted> {
        use conclave_common::server::MAX_DM_FILE_CHUNK_BYTES;

        let len = data.len() as u64;
        let reason = {
            let mut transfers = self.dm_transfers.write().await;
            let reason = match transfers.get_mut(&(from, transfer)) {
                None => Some("No such file transfer"),
                Some(pending) if pending.to != to => Some("No such file transfer"),
                Some(pending) if !pending.accepted => Some("That file has not been accepted"),
                Some(_) if data.len() > MAX_DM_FILE_CHUNK_BYTES => Some("Chunk is too large"),
                Some(pending) if !pending.accepts_chunk(len) => {
                    Some("Transfer is larger than the file that was offered")
                }
                Some(pending) => {
                    pending.relayed += len;
                    pending.chunks += 1;
                    None
                }
            };
            // A violation ends the transfer.
            if reason.is_some() {
                transfers.remove(&(from, transfer));
            }
            reason
        };

        if let Some(reason) = reason {
            self.send_to_connection(to, &Self::dm_file_failure(from, transfer, false, reason))
                .await;
            return Some(Self::dm_file_failure(to, transfer, true, reason));
        }

        self.send_to_connection(
            to,
            &ClientMessagesEncrypted::DirectFileChunk {
                from,
                transfer,
                data,
            },
        )
        .await;
        None
    }

    /// Relay the end of a transfer and forget it.
    async fn dm_file_end(&self, from: u16, to: u16, transfer: u32) {
        let known = self
            .dm_transfers
            .write()
            .await
            .remove(&(from, transfer))
            .is_some_and(|pending| pending.to == to);
        if known {
            self.send_to_connection(
                to,
                &ClientMessagesEncrypted::DirectFileEnded { from, transfer },
            )
            .await;
        }
    }

    /// Abandon a transfer at either side's request and tell the other user.
    /// `sending` says whether the canceller is the one sending the file, which
    /// is what tells two transfers with the same id — one in each direction —
    /// apart.
    async fn dm_file_cancel(&self, canceller: u16, peer: u16, transfer: u32, sending: bool) {
        // A transfer is keyed by its sender, so which user that is decides
        // which key to look under and who still needs telling.
        let (key, expected_recipient) = if sending {
            ((canceller, transfer), peer)
        } else {
            ((peer, transfer), canceller)
        };
        let mut transfers = self.dm_transfers.write().await;
        let known = transfers
            .get(&key)
            .is_some_and(|pending| pending.to == expected_recipient);
        if !known {
            return;
        }
        transfers.remove(&key);
        drop(transfers);

        // From the other user's point of view the direction is reversed.
        self.send_to_connection(
            peer,
            &Self::dm_file_failure(canceller, transfer, !sending, "The other user cancelled"),
        )
        .await;
    }

    /// Abandon every transfer involving a departing connection, telling whoever
    /// is left at the other end.
    async fn dm_file_disconnect(&self, connection_id: u16) {
        let dropped: Vec<((u16, u32), u16)> = {
            let mut transfers = self.dm_transfers.write().await;
            let ended: Vec<(u16, u32)> = transfers
                .iter()
                .filter(|((sender, _), pending)| {
                    *sender == connection_id || pending.to == connection_id
                })
                .map(|(key, _)| *key)
                .collect();
            ended
                .into_iter()
                .filter_map(|key| transfers.remove(&key).map(|pending| (key, pending.to)))
                .collect()
        };

        for ((sender, transfer), to) in dropped {
            // Tell whichever end is still here; `outgoing` is from their side.
            let (other, outgoing) = if sender == connection_id {
                (to, false)
            } else {
                (sender, true)
            };
            self.send_to_connection(
                other,
                &Self::dm_file_failure(
                    connection_id,
                    transfer,
                    outgoing,
                    "The other user disconnected",
                ),
            )
            .await;
        }
    }

    /// Handle a user joining a chatroom: register membership, send them the
    /// current member list, and tell the others someone arrived.
    async fn chat_join(&self, connection_id: u16, room: u16, user: &ConnectedUser) {
        if !self.can_access_room(room, user.user_id, user.admin).await {
            return;
        }
        self.chat_members
            .write()
            .await
            .entry(room)
            .or_default()
            .insert(connection_id);

        let users = self.room_member_names(room).await;
        let topic = self.chat_topics.read().await.get(&room).cloned();
        let voice = self.voice_rooms().participants(room);
        self.send_to_connection(
            connection_id,
            &ClientMessagesEncrypted::ChatJoined {
                room,
                users,
                topic,
                voice,
            },
        )
        .await;
        self.broadcast_to_room(
            room,
            &ClientMessagesEncrypted::ChatActivity(ChatEvent::Joined {
                room,
                display_name: user.display_name.clone(),
            }),
            Some(connection_id),
        )
        .await;
    }

    /// Handle a user leaving a chatroom, telling the remaining members.
    async fn chat_leave(&self, connection_id: u16, room: u16, display_name: &str) {
        let was_member = {
            let mut members = self.chat_members.write().await;
            if let Some(set) = members.get_mut(&room) {
                let removed = set.remove(&connection_id);
                if set.is_empty() {
                    members.remove(&room);
                }
                removed
            } else {
                false
            }
        };
        if was_member {
            self.broadcast_to_room(
                room,
                &ClientMessagesEncrypted::ChatActivity(ChatEvent::Left {
                    room,
                    display_name: display_name.to_string(),
                }),
                None,
            )
            .await;
        }
    }

    /// Remove a connection from every chatroom, telling each room's remaining
    /// members. Used when a connection drops.
    async fn chat_leave_all(&self, connection_id: u16, display_name: &str) {
        let left_rooms: Vec<u16> = {
            let mut members = self.chat_members.write().await;
            let mut left = Vec::new();
            members.retain(|room, set| {
                if set.remove(&connection_id) {
                    left.push(*room);
                }
                !set.is_empty()
            });
            left
        };
        for room in left_rooms {
            self.broadcast_to_room(
                room,
                &ClientMessagesEncrypted::ChatActivity(ChatEvent::Left {
                    room,
                    display_name: display_name.to_string(),
                }),
                None,
            )
            .await;
        }
    }

    /// Who is in each room's voice
    fn voice_rooms(&self) -> std::sync::MutexGuard<'_, VoiceRooms> {
        self.voice_rooms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The media socket's write half and port, if voice is available
    fn voice_socket(&self) -> Option<(DefaultListenerWrite, u16)> {
        self.voice_socket
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Whether chatrooms have voice: chat is on, an admin allows voice, and
    /// the media socket is open.
    #[must_use]
    pub fn voice_enabled(&self) -> bool {
        self.chat_enabled() && self.voice_allowed() && self.voice_socket().is_some()
    }

    /// Whether an admin allows voice, whether or not it's available.
    #[inline]
    #[must_use]
    pub fn voice_allowed(&self) -> bool {
        self.voice_allowed.load(Ordering::Relaxed)
    }

    /// (Admin) Allow or forbid voice in chatrooms. Forbidding it ends every
    /// voice session.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn set_voice_enabled(&self, enabled: bool) -> Result<()> {
        self.sqlite
            .conn(move |conn| {
                conn.execute("UPDATE SERVER_CONFIG SET voice_enabled = ?1;", [enabled])
            })
            .await?;
        self.voice_allowed.store(enabled, Ordering::Relaxed);
        if !enabled {
            self.voice_end(None, "Voice was disabled").await;
        }
        // Tell clients so they show or hide their voice controls.
        self.broadcast_server_info().await;
        Ok(())
    }

    /// Open the media (UDP) socket on the same address and port as the TCP listener and start
    /// relaying voice. Without it the server still runs, just without voice, so a failure is
    /// logged rather than returned.
    fn open_voice_socket(&self, addr: SocketAddr) -> Option<tokio::task::JoinHandle<()>> {
        let listener = match bind_udp(addr) {
            Ok(listener) => listener,
            Err(e) => {
                warn!(
                    "Voice is unavailable: can't open UDP port {}: {e}",
                    addr.port()
                );
                return None;
            }
        };
        let port = match listener.local_addr() {
            Ok(local) => local.port(),
            Err(e) => {
                warn!("Voice is unavailable: {e}");
                return None;
            }
        };
        let (read, write) = listener.into_split();
        *self
            .voice_socket
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((write.clone(), port));
        info!("Voice media on UDP port {port}");
        let state = self.clone();
        Some(tokio::spawn(async move {
            state.relay_voice(read, write).await;
        }))
    }

    /// Forward every voice packet to the rest of its sender's room, stamped with the sender's
    /// connection id so it can't be forged.
    async fn relay_voice(&self, mut read: DefaultListenerRead, write: DefaultListenerWrite) {
        loop {
            let (session, mut packet) = match read.recv().await {
                Ok(received) => received,
                Err(e) => {
                    error!("Voice relay stopped: {e}");
                    break;
                }
            };
            let Some((sender, targets)) = self.voice_rooms().route(session) else {
                continue;
            };
            if !VoicePacket::set_sender(&mut packet, sender) {
                continue;
            }
            for target in targets {
                // Fails only for a session that hasn't sent its first packet yet.
                if let Err(e) = write.send(target, &packet).await {
                    trace!("Voice packet not forwarded: {e}");
                }
            }
        }
    }

    /// Send a voice event to everyone in a room, in its text chat or its voice, except one
    /// connection.
    async fn voice_broadcast(&self, room: u16, event: VoiceEvent, exclude: Option<u16>) {
        let mut audience: HashSet<u16> = self
            .chat_members
            .read()
            .await
            .get(&room)
            .cloned()
            .unwrap_or_default();
        audience.extend(self.voice_rooms().connections(room));
        if let Some(exclude) = exclude {
            audience.remove(&exclude);
        }
        let message = ClientMessagesEncrypted::VoiceActivity(event);
        for connection in audience {
            self.send_to_connection(connection, &message).await;
        }
    }

    /// Put a client in a room's voice (leaving any other), and give it a fresh media ticket.
    async fn voice_join(&self, room: u16, user: &ConnectedUser) {
        let refuse = |reason: &str| ClientMessagesEncrypted::VoiceEnded {
            room,
            reason: reason.to_string(),
        };
        if !self.chat_enabled() {
            self.send_to_connection(user.id, &refuse("Chat is disabled on this server"))
                .await;
            return;
        }
        if !self.voice_allowed() {
            self.send_to_connection(user.id, &refuse("Voice is disabled on this server"))
                .await;
            return;
        }
        if !self.can_access_room(room, user.user_id, user.admin).await {
            self.send_to_connection(user.id, &refuse("You can't join this chatroom"))
                .await;
            return;
        }
        let Some((socket, port)) = self.voice_socket() else {
            self.send_to_connection(user.id, &refuse("This server doesn't have voice"))
                .await;
            return;
        };

        let ticket = UdpTicket::generate();
        if let Err(e) = socket.register(&ticket) {
            error!("Failed to register a voice session: {e}");
            self.send_to_connection(user.id, &refuse("The server couldn't start voice"))
                .await;
            return;
        }
        let (previous, participants) = {
            let mut rooms = self.voice_rooms();
            let previous = rooms.join(
                user.id,
                VoiceMember {
                    room,
                    session: ticket.session_id(),
                    display_name: user.display_name.clone(),
                },
            );
            let participants: Vec<_> = rooms
                .participants(room)
                .into_iter()
                .filter(|participant| participant.id != user.id)
                .collect();
            (previous, participants)
        };
        if let Some(previous) = previous {
            let _ = socket.unregister(previous.session);
            self.voice_broadcast(
                previous.room,
                VoiceEvent::Left {
                    room: previous.room,
                    id: user.id,
                },
                Some(user.id),
            )
            .await;
        }

        self.send_to_connection(
            user.id,
            &ClientMessagesEncrypted::VoiceJoined {
                room,
                port,
                ticket,
                participants,
            },
        )
        .await;
        self.voice_broadcast(
            room,
            VoiceEvent::Joined {
                room,
                participant: conclave_common::voice::VoiceParticipant {
                    id: user.id,
                    display_name: user.display_name.clone(),
                },
            },
            Some(user.id),
        )
        .await;
    }

    /// Pass a sealed voice key from one participant to another in the same room's voice. The
    /// server can't read it; it only checks who it's going to.
    async fn voice_key(&self, from: u16, to: u16, sealed: Vec<u8>) {
        if sealed.len() > conclave_common::voice::MAX_SEALED_KEY || from == to {
            return;
        }
        let room = {
            let rooms = self.voice_rooms();
            match (rooms.room_of(from), rooms.room_of(to)) {
                (Some(room), Some(theirs)) if room == theirs => room,
                _ => return,
            }
        };
        self.send_to_connection(
            to,
            &ClientMessagesEncrypted::VoiceKey { from, room, sealed },
        )
        .await;
    }

    /// Take a client out of voice, if it's in a room's, and tell the room.
    async fn voice_leave(&self, connection_id: u16) {
        let Some(member) = self.voice_rooms().leave(connection_id) else {
            return;
        };
        if let Some((socket, _)) = self.voice_socket() {
            let _ = socket.unregister(member.session);
        }
        self.voice_broadcast(
            member.room,
            VoiceEvent::Left {
                room: member.room,
                id: connection_id,
            },
            None,
        )
        .await;
    }

    /// Take everyone out of a room's voice (or every room's), telling them why.
    async fn voice_end(&self, room: Option<u16>, reason: &str) {
        let removed = self.voice_rooms().clear(room);
        let socket = self.voice_socket();
        for (connection, member) in removed {
            if let Some((socket, _)) = &socket {
                let _ = socket.unregister(member.session);
            }
            self.send_to_connection(
                connection,
                &ClientMessagesEncrypted::VoiceEnded {
                    room: member.room,
                    reason: reason.to_string(),
                },
            )
            .await;
        }
    }

    /// Broadcast a chat message from a member to the whole room. Ignored if the
    /// sender isn't a member of the room or the message is blank.
    async fn chat_send(
        &self,
        connection_id: u16,
        room: u16,
        message: String,
        user: &ConnectedUser,
    ) {
        let is_member = self
            .chat_members
            .read()
            .await
            .get(&room)
            .is_some_and(|set| set.contains(&connection_id));
        if !is_member || message.trim().is_empty() {
            return;
        }
        self.broadcast_to_room(
            room,
            &ClientMessagesEncrypted::ChatActivity(ChatEvent::Message {
                room,
                id: self.next_chat_message_id.fetch_add(1, Ordering::Relaxed),
                display_name: user.display_name.clone(),
                message,
                at: Timestamp::now(),
            }),
            None,
        )
        .await;
    }

    /// Relay a reaction to a chat message to the whole room, the sender
    /// included so every client counts the same way.
    ///
    /// Nothing is kept: chat has no history, so the server has no message to
    /// hang a tally on and each client adds up the reactions to the messages it
    /// saw. A client that was not there has nothing to add them to, which is
    /// already true of the messages themselves.
    async fn chat_react(
        &self,
        connection_id: u16,
        room: u16,
        message: u32,
        emoji: String,
        add: bool,
        user: &ConnectedUser,
    ) {
        let is_member = self
            .chat_members
            .read()
            .await
            .get(&room)
            .is_some_and(|set| set.contains(&connection_id));
        if !is_member {
            return;
        }
        let Ok(emoji) = normalize_emoji(&emoji) else {
            return;
        };
        self.broadcast_to_room(
            room,
            &ClientMessagesEncrypted::ChatActivity(ChatEvent::Reaction {
                room,
                message,
                emoji,
                user: connection_id,
                display_name: user.display_name.clone(),
                added: add,
            }),
            None,
        )
        .await;
    }

    /// Set (or, with empty text, clear) a room's topic and tell the members.
    /// Ignored if the sender isn't a member of the room. The topic is kept in
    /// memory only: it survives the room emptying but is lost on restart.
    async fn chat_set_topic(
        &self,
        connection_id: u16,
        room: u16,
        topic: String,
        user: &ConnectedUser,
    ) {
        let is_member = self
            .chat_members
            .read()
            .await
            .get(&room)
            .is_some_and(|set| set.contains(&connection_id));
        if !is_member {
            return;
        }

        let topic = topic.trim().to_string();
        {
            let mut topics = self.chat_topics.write().await;
            if topic.is_empty() {
                topics.remove(&room);
            } else {
                topics.insert(
                    room,
                    ChatTopic {
                        text: topic.clone(),
                        set_by: user.display_name.clone(),
                    },
                );
            }
        }

        self.broadcast_to_room(
            room,
            &ClientMessagesEncrypted::ChatActivity(ChatEvent::Topic {
                room,
                display_name: user.display_name.clone(),
                topic,
            }),
            None,
        )
        .await;
    }

    // ── Forums ────────────────────────────────────────────────────────────

    /// Whether forums are enabled on the server.
    #[inline]
    #[must_use]
    pub fn forums_enabled(&self) -> bool {
        self.forums_enabled.load(Ordering::Relaxed)
    }

    /// (Admin) Enable or disable forums. Disabling clears thread subscriptions.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn set_forums_enabled(&self, enabled: bool) -> Result<()> {
        self.sqlite
            .conn(move |conn| {
                conn.execute("UPDATE SERVER_CONFIG SET forums_enabled = ?1;", [enabled])
            })
            .await?;
        self.forums_enabled.store(enabled, Ordering::Relaxed);
        if !enabled {
            self.forum_viewers.write().await.clear();
        }
        self.broadcast_server_info().await;
        self.broadcast_forum_topics().await;
        Ok(())
    }

    /// (Admin) All forum topics with their group restrictions.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn admin_list_forum_topics(&self) -> Result<Vec<AdminForumTopic>> {
        let topics = self
            .sqlite
            .conn(move |conn| {
                let mut stmt =
                    conn.prepare("SELECT id, name, description FROM FORUM_TOPIC ORDER BY id;")?;
                let rows = stmt
                    .query_map([], |row| {
                        Ok((
                            row.get::<_, u32>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                        ))
                    })?
                    .collect::<async_sqlite::rusqlite::Result<Vec<(u32, String, String)>>>()?;

                let mut topics = Vec::with_capacity(rows.len());
                for (id, name, description) in rows {
                    let mut gstmt = conn.prepare(
                        "SELECT gid FROM FORUM_TOPIC_GROUP WHERE topic = ?1 ORDER BY gid;",
                    )?;
                    let groups = gstmt
                        .query_map([id], |row| row.get::<_, u32>(0))?
                        .collect::<async_sqlite::rusqlite::Result<Vec<u32>>>()?;
                    topics.push(AdminForumTopic {
                        id,
                        name,
                        description,
                        groups,
                    });
                }
                Ok(topics)
            })
            .await?;
        Ok(topics)
    }

    /// (Admin) Create a forum topic, restricted to the given group ids (empty
    /// means open to everyone).
    ///
    /// # Errors
    ///
    /// Returns an error if the name is empty or already taken, or on a database
    /// failure.
    pub async fn create_forum_topic(
        &self,
        name: String,
        description: String,
        groups: Vec<u32>,
    ) -> Result<()> {
        ensure!(!name.trim().is_empty(), "Topic name cannot be empty");
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "INSERT INTO FORUM_TOPIC(name, description) VALUES(?1, ?2);",
                    params![name, description],
                )?;
                let id = conn.last_insert_rowid();
                for gid in &groups {
                    conn.execute(
                        "INSERT OR IGNORE INTO FORUM_TOPIC_GROUP(topic, gid) VALUES(?1, ?2);",
                        params![id, gid],
                    )?;
                }
                Ok(())
            })
            .await?;
        self.broadcast_forum_topics().await;
        Ok(())
    }

    /// (Admin) Rename a forum topic, update its description, and replace its
    /// group restrictions.
    ///
    /// # Errors
    ///
    /// Returns an error if the name is empty, or on a database failure.
    pub async fn edit_forum_topic(
        &self,
        id: u32,
        name: String,
        description: String,
        groups: Vec<u32>,
    ) -> Result<()> {
        ensure!(!name.trim().is_empty(), "Topic name cannot be empty");
        self.sqlite
            .conn(move |conn| {
                conn.execute(
                    "UPDATE FORUM_TOPIC SET name = ?1, description = ?2 WHERE id = ?3;",
                    params![name, description, id],
                )?;
                conn.execute("DELETE FROM FORUM_TOPIC_GROUP WHERE topic = ?1;", [id])?;
                for gid in &groups {
                    conn.execute(
                        "INSERT OR IGNORE INTO FORUM_TOPIC_GROUP(topic, gid) VALUES(?1, ?2);",
                        params![id, gid],
                    )?;
                }
                Ok(())
            })
            .await?;
        self.broadcast_forum_topics().await;
        Ok(())
    }

    /// (Admin) Delete a forum topic and all its threads and posts.
    ///
    /// # Errors
    ///
    /// Returns an error on a database failure.
    pub async fn delete_forum_topic(&self, id: u32) -> Result<()> {
        self.sqlite
            .conn(move |conn| {
                // Foreign keys are per-connection in SQLite and the pool does
                // not turn them on, so the cascades are spelled out here.
                conn.execute(
                    "DELETE FROM FORUM_POLL_VOTER WHERE poll IN \
                     (SELECT pl.id FROM FORUM_POLL pl JOIN FORUM_THREAD th ON th.id = pl.thread \
                      WHERE th.topic = ?1);",
                    [id],
                )?;
                conn.execute(
                    "DELETE FROM FORUM_POLL_OPTION WHERE poll IN \
                     (SELECT pl.id FROM FORUM_POLL pl JOIN FORUM_THREAD th ON th.id = pl.thread \
                      WHERE th.topic = ?1);",
                    [id],
                )?;
                conn.execute(
                    "DELETE FROM FORUM_POLL WHERE thread IN \
                     (SELECT id FROM FORUM_THREAD WHERE topic = ?1);",
                    [id],
                )?;
                conn.execute(
                    "DELETE FROM FORUM_POST_REACTION WHERE post IN \
                     (SELECT p.id FROM FORUM_POST p JOIN FORUM_THREAD th ON th.id = p.thread \
                      WHERE th.topic = ?1);",
                    [id],
                )?;
                conn.execute(
                    "DELETE FROM FORUM_POST WHERE thread IN \
                     (SELECT id FROM FORUM_THREAD WHERE topic = ?1);",
                    [id],
                )?;
                conn.execute("DELETE FROM FORUM_THREAD WHERE topic = ?1;", [id])?;
                conn.execute("DELETE FROM FORUM_TOPIC_GROUP WHERE topic = ?1;", [id])?;
                conn.execute("DELETE FROM FORUM_TOPIC WHERE id = ?1;", [id])
            })
            .await?;
        self.broadcast_forum_topics().await;
        Ok(())
    }

    /// The groups gating each row of a `<thing>_GROUP` join table, keyed by the
    /// thing's id, so a listing can say who a restricted room or topic is
    /// visible to. `table` and `column` are literals from the callers below,
    /// never anything a client supplies.
    async fn gating_groups(
        &self,
        table: &'static str,
        column: &'static str,
    ) -> HashMap<u32, Vec<GroupTag>> {
        let rows: Vec<(u32, String, Option<i64>)> = self
            .sqlite
            .conn(move |conn| {
                let mut stmt = conn.prepare(&format!(
                    "SELECT xg.{column}, g.name, g.color FROM {table} xg \
                     JOIN GRP g ON g.id = xg.gid ORDER BY xg.{column}, g.name;"
                ))?;
                stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
                    .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()
            })
            .await
            .unwrap_or_default();

        let mut gating: HashMap<u32, Vec<GroupTag>> = HashMap::new();
        for (id, name, color) in rows {
            gating.entry(id).or_default().push(GroupTag {
                name,
                color: color.map(color_from_db),
            });
        }
        gating
    }

    /// The forum topics a user may access. Empty when forums are disabled. A
    /// topic with no group restriction is open to everyone; otherwise the user
    /// must be an admin or a member of one of the topic's groups.
    async fn forum_topics_for_user(&self, user_id: Option<u32>, admin: bool) -> Vec<ForumTopic> {
        if !self.forums_enabled.load(Ordering::Relaxed) {
            return Vec::new();
        }
        let uid = user_id.map_or(-1_i64, i64::from);
        let mut gating = self.gating_groups("FORUM_TOPIC_GROUP", "topic").await;
        let mut topics = self
            .sqlite
            .conn(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT t.id, t.name, t.description FROM FORUM_TOPIC t \
                     WHERE NOT EXISTS(SELECT 1 FROM FORUM_TOPIC_GROUP tg WHERE tg.topic = t.id) \
                        OR ?1 \
                        OR EXISTS(SELECT 1 FROM FORUM_TOPIC_GROUP tg \
                                  JOIN USERGROUP ug ON ug.gid = tg.gid \
                                  WHERE tg.topic = t.id AND ug.uid = ?2) \
                     ORDER BY t.id;",
                )?;
                stmt.query_map(params![admin, uid], |row| {
                    Ok(ForumTopic {
                        id: row.get(0)?,
                        name: row.get(1)?,
                        description: row.get(2)?,
                        restricted_to: Vec::new(),
                    })
                })?
                .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()
            })
            .await
            .unwrap_or_default();

        for topic in &mut topics {
            topic.restricted_to = gating.remove(&topic.id).unwrap_or_default();
        }
        topics
    }

    /// Whether a user may access a specific forum topic.
    async fn can_access_topic(&self, topic: u32, user_id: Option<u32>, admin: bool) -> bool {
        if !self.forums_enabled.load(Ordering::Relaxed) {
            return false;
        }
        let uid = user_id.map_or(-1_i64, i64::from);
        let allowed = self
            .sqlite
            .conn(move |conn| {
                conn.query_row(
                    "SELECT (NOT EXISTS(SELECT 1 FROM FORUM_TOPIC_GROUP WHERE topic = ?1)) \
                     OR ?2 \
                     OR EXISTS(SELECT 1 FROM FORUM_TOPIC_GROUP tg \
                               JOIN USERGROUP ug ON ug.gid = tg.gid \
                               WHERE tg.topic = ?1 AND ug.uid = ?3) \
                     FROM FORUM_TOPIC WHERE id = ?1;",
                    params![topic, admin, uid],
                    |row| row.get::<_, bool>(0),
                )
                .optional()
            })
            .await;
        matches!(allowed, Ok(Some(true)))
    }

    /// The topic a thread belongs to, if it exists.
    async fn topic_of_thread(&self, thread: u32) -> Option<u32> {
        self.sqlite
            .conn(move |conn| {
                conn.query_row(
                    "SELECT topic FROM FORUM_THREAD WHERE id = ?1;",
                    [thread],
                    |row| row.get::<_, u32>(0),
                )
                .optional()
            })
            .await
            .ok()
            .flatten()
    }

    /// Whether a user may access the thread's topic.
    async fn can_access_thread(&self, thread: u32, user_id: Option<u32>, admin: bool) -> bool {
        match self.topic_of_thread(thread).await {
            Some(topic) => self.can_access_topic(topic, user_id, admin).await,
            None => false,
        }
    }

    /// Send each connected client its own list of accessible forum topics.
    async fn broadcast_forum_topics(&self) {
        let targets: Vec<_> = self
            .connections
            .read()
            .await
            .iter()
            .map(|c| (c.conn.clone(), c.user.user_id, c.user.admin))
            .collect();
        for (writer, user_id, admin) in targets {
            let topics = self.forum_topics_for_user(user_id, admin).await;
            let bytes = ClientMessagesEncrypted::ForumTopicsResponse(topics).to_vec();
            if let Err(e) = writer.write().await.send(&bytes).await {
                error!("Failed to send forum topics: {e}");
            }
        }
    }

    /// The threads within a topic, most-recently-active first.
    async fn forum_threads(&self, topic: u32) -> Vec<ForumThreadInfo> {
        self.sqlite
            .conn(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT th.id, th.topic, th.subject, th.author_name, th.created_at, \
                            COALESCE(MAX(p.created_at), th.created_at) AS last_activity, \
                            COUNT(CASE WHEN p.reply_to IS NOT NULL THEN 1 END) AS reply_count, \
                            EXISTS(SELECT 1 FROM FORUM_POLL pl WHERE pl.thread = th.id) AS has_poll \
                     FROM FORUM_THREAD th LEFT JOIN FORUM_POST p ON p.thread = th.id \
                     WHERE th.topic = ?1 GROUP BY th.id ORDER BY last_activity DESC;",
                )?;
                stmt.query_map([topic], |row| {
                    Ok(ForumThreadInfo {
                        id: row.get(0)?,
                        topic: row.get(1)?,
                        subject: row.get(2)?,
                        author_name: row.get(3)?,
                        created_at: row.get::<_, DbTimestamp>(4)?.0,
                        last_activity: row.get::<_, DbTimestamp>(5)?.0,
                        reply_count: row.get(6)?,
                        has_poll: row.get(7)?,
                    })
                })?
                .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()
            })
            .await
            .unwrap_or_default()
    }

    /// A single thread's summary (for pushing after creation).
    async fn forum_thread_info(&self, thread: u32) -> Option<ForumThreadInfo> {
        self.sqlite
            .conn(move |conn| {
                conn.query_row(
                    "SELECT th.id, th.topic, th.subject, th.author_name, th.created_at, \
                            COALESCE(MAX(p.created_at), th.created_at) AS last_activity, \
                            COUNT(CASE WHEN p.reply_to IS NOT NULL THEN 1 END) AS reply_count, \
                            EXISTS(SELECT 1 FROM FORUM_POLL pl WHERE pl.thread = th.id) AS has_poll \
                     FROM FORUM_THREAD th LEFT JOIN FORUM_POST p ON p.thread = th.id \
                     WHERE th.id = ?1 GROUP BY th.id;",
                    [thread],
                    |row| {
                        Ok(ForumThreadInfo {
                            id: row.get(0)?,
                            topic: row.get(1)?,
                            subject: row.get(2)?,
                            author_name: row.get(3)?,
                            created_at: row.get::<_, DbTimestamp>(4)?.0,
                            last_activity: row.get::<_, DbTimestamp>(5)?.0,
                            reply_count: row.get(6)?,
                            has_poll: row.get(7)?,
                        })
                    },
                )
                .optional()
            })
            .await
            .ok()
            .flatten()
    }

    /// All posts within a thread, in creation order.
    async fn forum_posts(&self, thread: u32, viewer: UserHash) -> Vec<ForumPost> {
        let key = viewer.to_vec();
        self.sqlite
            .conn(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT id, thread, reply_to, author_user, author_name, body, is_markdown, \
                            public_key, signature, created_at \
                     FROM FORUM_POST WHERE thread = ?1 ORDER BY id;",
                )?;
                let mut posts = stmt
                    .query_map([thread], row_to_forum_post)?
                    .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()?;

                // One query for the thread's reactions rather than one per
                // post, then handed out to the posts they belong to.
                let mut stmt = conn.prepare(
                    "SELECT r.post, r.emoji, r.reactor_name, r.reactor = ?2 \
                     FROM FORUM_POST_REACTION r JOIN FORUM_POST p ON p.id = r.post \
                     WHERE p.thread = ?1 ORDER BY r.post, r.reacted_at, r.rowid;",
                )?;
                let rows = stmt
                    .query_map(params![thread, key], |row| {
                        Ok((
                            row.get::<_, u32>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, bool>(3)?,
                        ))
                    })?
                    .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()?;

                let mut by_post: HashMap<u32, Vec<(String, String, bool)>> = HashMap::new();
                for (post, emoji, who, mine) in rows {
                    // A cell that is not one emoji was not written by this
                    // server.
                    if let Some(emoji) = stored_emoji(&emoji) {
                        by_post.entry(post).or_default().push((emoji, who, mine));
                    }
                }
                for post in &mut posts {
                    if let Some(rows) = by_post.remove(&post.id) {
                        post.reactions = tally_reactions(rows);
                    }
                }
                Ok(posts)
            })
            .await
            .unwrap_or_default()
    }

    /// One post's reactions, as one viewer sees them.
    async fn post_reactions(&self, post: u32, viewer: UserHash) -> Vec<ReactionTally> {
        let key = viewer.to_vec();
        self.sqlite
            .conn(move |conn| {
                let mut stmt = conn.prepare(
                    "SELECT emoji, reactor_name, reactor = ?2 FROM FORUM_POST_REACTION \
                     WHERE post = ?1 ORDER BY reacted_at, rowid;",
                )?;
                let rows = stmt
                    .query_map(params![post, key], |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, bool>(2)?,
                        ))
                    })?
                    .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()?;
                Ok(tally_reactions(rows.into_iter().filter_map(
                    |(emoji, who, mine)| Some((stored_emoji(&emoji)?, who, mine)),
                )))
            })
            .await
            .unwrap_or_default()
    }

    /// Put an emoji on a post, or take it back. Returns the thread the post
    /// belongs to.
    ///
    /// The reactor is named by their identity key, like a voter, so anonymous
    /// users react once too — but unlike a vote, the name is kept alongside it
    /// and shown: a reaction is a public gesture.
    ///
    /// # Errors
    ///
    /// Returns an error if the emoji is not an emoji, if the post does not
    /// exist, if the post already carries as many distinct emoji as it may, or
    /// on a database failure.
    async fn forum_react(
        &self,
        post: u32,
        emoji: String,
        add: bool,
        user: &ConnectedUser,
    ) -> Result<u32> {
        let emoji = normalize_emoji(&emoji)?;

        let thread: u32 = self
            .sqlite
            .conn(move |conn| {
                conn.query_row(
                    "SELECT thread FROM FORUM_POST WHERE id = ?1;",
                    [post],
                    |r| r.get(0),
                )
            })
            .await?;

        let reactor = user.identity.key_hash().to_vec();
        let reactor_name = user.display_name.clone();
        let reactor_user = user.user_id;
        self.sqlite
            .conn_mut(move |conn| {
                let tx = conn.transaction()?;
                if add {
                    // The cap counts emoji already on the post, so joining one
                    // that is already there is never turned away.
                    let distinct: u32 = tx.query_row(
                        "SELECT COUNT(DISTINCT emoji) FROM FORUM_POST_REACTION \
                         WHERE post = ?1 AND emoji <> ?2;",
                        params![post, emoji],
                        |r| r.get(0),
                    )?;
                    if distinct as usize >= MAX_REACTIONS_PER_ITEM {
                        tx.rollback()?;
                        return Ok(false);
                    }
                    tx.execute(
                        "INSERT OR REPLACE INTO FORUM_POST_REACTION(post, emoji, reactor, \
                                                       reactor_name, reactor_user) \
                         VALUES(?1, ?2, ?3, ?4, ?5);",
                        params![post, emoji, reactor, reactor_name, reactor_user],
                    )?;
                } else {
                    tx.execute(
                        "DELETE FROM FORUM_POST_REACTION \
                         WHERE post = ?1 AND emoji = ?2 AND reactor = ?3;",
                        params![post, emoji, reactor],
                    )?;
                }
                tx.commit()?;
                Ok(true)
            })
            .await?
            .then_some(thread)
            .ok_or_else(|| {
                anyhow!("This post already has {MAX_REACTIONS_PER_ITEM} different reactions")
            })
    }

    /// Push a post's reactions to everyone with its thread open, rendered once
    /// per viewer: whether a reaction is the reader's own differs from reader
    /// to reader, so there is no one message to broadcast.
    async fn broadcast_post_reactions(&self, thread: u32, post: u32) {
        let ids = self
            .forum_viewers
            .read()
            .await
            .get(&thread)
            .cloned()
            .unwrap_or_default();
        let targets: Vec<_> = self
            .connections
            .read()
            .await
            .iter()
            .filter(|c| ids.contains(&c.connection_id))
            .map(|c| (c.conn.clone(), c.user.identity.key_hash()))
            .collect();
        for (writer, key) in targets {
            let reactions = self.post_reactions(post, key).await;
            let bytes = ClientMessagesEncrypted::ForumPostReactions {
                thread,
                post,
                reactions,
            }
            .to_vec();
            if let Err(e) = writer.write().await.send(&bytes).await {
                error!("Failed to send post reactions: {e}");
            }
        }
    }

    /// Create a new thread with its opening post. Returns the thread summary.
    ///
    /// # Errors
    ///
    /// Returns an error if the subject or body is empty, or on a database failure.
    async fn create_forum_thread(
        &self,
        new: NewForumThread,
        user: &ConnectedUser,
    ) -> Result<ForumThreadInfo> {
        ensure!(
            !new.subject.trim().is_empty(),
            "Thread subject cannot be empty"
        );
        ensure!(!new.body.trim().is_empty(), "Post body cannot be empty");
        if let Some(poll) = &new.poll {
            // Checked before anything is written: a thread that was asked to
            // carry a poll should not appear without one.
            poll.validate()?;
        }

        let topic = new.topic;
        let author_user = user.user_id;
        let author_name = user.display_name.clone();
        let author_key = user.identity.key_hash().to_vec();
        let subject = new.subject;
        let body = new.body;
        let markdown = new.markdown;
        let poll = new.poll;
        let (public_key, signature) = split_signature(new.signature.as_ref());

        let thread_id = self
            .sqlite
            .conn(move |conn| {
                conn.execute(
                    "INSERT INTO FORUM_THREAD(topic, subject, author_user, author_name) \
                     VALUES(?1, ?2, ?3, ?4);",
                    params![topic, subject, author_user, author_name],
                )?;
                let thread_id = conn.last_insert_rowid();
                conn.execute(
                    "INSERT INTO FORUM_POST(thread, reply_to, author_user, author_name, body, \
                                            is_markdown, public_key, signature) \
                     VALUES(?1, NULL, ?2, ?3, ?4, ?5, ?6, ?7);",
                    params![
                        thread_id,
                        author_user,
                        author_name,
                        body,
                        markdown,
                        public_key,
                        signature
                    ],
                )?;
                if let Some(poll) = poll {
                    insert_poll(conn, thread_id, &poll, author_user, &author_key)?;
                }
                Ok(thread_id)
            })
            .await?;

        let thread_id = u32::try_from(thread_id).unwrap_or_default();
        self.forum_thread_info(thread_id)
            .await
            .ok_or_else(|| anyhow!("Created thread {thread_id} vanished"))
    }

    /// Create a reply within a thread. Returns the stored post.
    ///
    /// # Errors
    ///
    /// Returns an error if the body is empty or on a database failure.
    async fn create_forum_post(
        &self,
        new: NewForumPost,
        user: &ConnectedUser,
    ) -> Result<ForumPost> {
        ensure!(!new.body.trim().is_empty(), "Post body cannot be empty");

        let thread = new.thread;
        let reply_to = new.reply_to;
        let author_user = user.user_id;
        let author_name = user.display_name.clone();
        let body = new.body;
        let markdown = new.markdown;
        let (public_key, signature) = split_signature(new.signature.as_ref());

        let post_id = self
            .sqlite
            .conn(move |conn| {
                conn.execute(
                    "INSERT INTO FORUM_POST(thread, reply_to, author_user, author_name, body, \
                                            is_markdown, public_key, signature) \
                     VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8);",
                    params![
                        thread,
                        reply_to,
                        author_user,
                        author_name,
                        body,
                        markdown,
                        public_key,
                        signature
                    ],
                )?;
                Ok(conn.last_insert_rowid())
            })
            .await?;

        let post_id = u32::try_from(post_id).unwrap_or_default();
        self.sqlite
            .conn(move |conn| {
                conn.query_row(
                    "SELECT id, thread, reply_to, author_user, author_name, body, is_markdown, \
                            public_key, signature, created_at FROM FORUM_POST WHERE id = ?1;",
                    [post_id],
                    row_to_forum_post,
                )
            })
            .await
            .map_err(Into::into)
    }

    /// Delete a post. Promotes any replies to the deleted post's parent so the
    /// tree stays connected. Returns the thread the post belonged to.
    ///
    /// # Errors
    ///
    /// Returns an error if the post does not exist or on a database failure.
    async fn delete_forum_post(&self, post: u32) -> Result<u32> {
        self.sqlite
            .conn(move |conn| {
                let thread: u32 = conn.query_row(
                    "SELECT thread FROM FORUM_POST WHERE id = ?1;",
                    [post],
                    |r| r.get(0),
                )?;
                conn.execute(
                    "UPDATE FORUM_POST SET reply_to = \
                        (SELECT reply_to FROM FORUM_POST WHERE id = ?1) WHERE reply_to = ?1;",
                    [post],
                )?;
                conn.execute("DELETE FROM FORUM_POST_REACTION WHERE post = ?1;", [post])?;
                conn.execute("DELETE FROM FORUM_POST WHERE id = ?1;", [post])?;
                Ok(thread)
            })
            .await
            .map_err(Into::into)
    }

    /// Subscribe a connection to a thread's live posts and send it the current
    /// posts. Ignored if the user cannot access the thread.
    async fn forum_open(&self, connection_id: u16, thread: u32, user: &ConnectedUser) {
        if !self
            .can_access_thread(thread, user.user_id, user.admin)
            .await
        {
            return;
        }
        self.forum_viewers
            .write()
            .await
            .entry(thread)
            .or_default()
            .insert(connection_id);
        let posts = self.forum_posts(thread, user.identity.key_hash()).await;
        let poll = self.poll_for_viewer(thread, Voter::of(user)).await;
        self.send_to_connection(
            connection_id,
            &ClientMessagesEncrypted::ForumThreadResponse {
                thread,
                posts,
                poll,
            },
        )
        .await;
    }

    /// Unsubscribe a connection from a thread's live posts.
    async fn forum_close(&self, connection_id: u16, thread: u32) {
        let mut viewers = self.forum_viewers.write().await;
        if let Some(set) = viewers.get_mut(&thread) {
            set.remove(&connection_id);
            if set.is_empty() {
                viewers.remove(&thread);
            }
        }
    }

    /// Remove a connection from every thread subscription (on disconnect).
    async fn forum_leave_all(&self, connection_id: u16) {
        self.forum_viewers.write().await.retain(|_, set| {
            set.remove(&connection_id);
            !set.is_empty()
        });
    }

    /// Send a message to every connection currently viewing a thread.
    async fn broadcast_to_thread(&self, thread: u32, message: &ClientMessagesEncrypted) {
        let ids = self
            .forum_viewers
            .read()
            .await
            .get(&thread)
            .cloned()
            .unwrap_or_default();
        let bytes = message.to_vec();
        let writers: Vec<_> = self
            .connections
            .read()
            .await
            .iter()
            .filter(|c| ids.contains(&c.connection_id))
            .map(|c| c.conn.clone())
            .collect();
        for writer in writers {
            if let Err(e) = writer.write().await.send(&bytes).await {
                error!("Failed to send forum post: {e}");
            }
        }
    }

    /// Push a newly-created thread to everyone who may see its topic.
    async fn broadcast_forum_thread(&self, topic: u32, thread: ForumThreadInfo) {
        let targets: Vec<_> = self
            .connections
            .read()
            .await
            .iter()
            .map(|c| (c.conn.clone(), c.user.user_id, c.user.admin))
            .collect();
        let bytes = ClientMessagesEncrypted::ForumThreadEvent { topic, thread }.to_vec();
        for (writer, user_id, admin) in targets {
            if self.can_access_topic(topic, user_id, admin).await
                && let Err(e) = writer.write().await.send(&bytes).await
            {
                error!("Failed to send forum thread event: {e}");
            }
        }
    }

    // ── Polls ─────────────────────────────────────────────────────────────

    /// A thread's poll as one viewer may see it, or `None` when the thread has
    /// no poll.
    ///
    /// The tally rides along only when that viewer is entitled to it: its
    /// creator always, everybody once voting has closed, and everybody sooner
    /// when the creator chose to make the results public. A viewer who is not
    /// entitled receives options with no counts at all rather than counts a
    /// client is trusted to hide.
    ///
    /// What never rides along, for anyone, is who voted for what: the database
    /// does not record it, so there is nothing here to leave out.
    async fn poll_for_viewer(&self, thread: u32, viewer: Voter) -> Option<Poll> {
        let now = Timestamp::now();
        self.sqlite
            .conn(move |conn| {
                let Some((
                    id,
                    question,
                    multiple_choice,
                    public_results,
                    author_user,
                    author_key,
                    closes_at,
                )) = conn
                    .query_row(
                        "SELECT id, question, multiple_choice, public_results, author_user, \
                                author_key, closes_at FROM FORUM_POLL WHERE thread = ?1;",
                        [thread],
                        |row| {
                            Ok((
                                row.get::<_, u32>(0)?,
                                row.get::<_, String>(1)?,
                                row.get::<_, bool>(2)?,
                                row.get::<_, bool>(3)?,
                                row.get::<_, Option<u32>>(4)?,
                                row.get::<_, Vec<u8>>(5)?,
                                row.get::<_, DbTimestamp>(6)?.0,
                            ))
                        },
                    )
                    .optional()?
                else {
                    return Ok(None);
                };

                // The author sees the running tally before anybody else does,
                // and by account where there is one, so their own poll reads
                // the same from whichever machine they open it on.
                let is_author = match (&viewer, author_user) {
                    (Voter::Account(id), Some(author)) => *id == author,
                    (Voter::Anonymous(key), _) => key.as_slice() == author_key,
                    (Voter::Account(_), None) => false,
                };
                let results_visible = public_results || now >= closes_at || is_author;

                // Each identity is matched only against its own column: an
                // anonymous viewer passes no account, and must not match the
                // NULL account of every other anonymous voter.
                let (viewer_user, viewer_key) = viewer.columns();
                let has_voted = conn.query_row(
                    "SELECT EXISTS(SELECT 1 FROM FORUM_POLL_VOTER WHERE poll = ?1 \
                     AND ((?2 IS NOT NULL AND voter_user = ?2) \
                       OR (?3 IS NOT NULL AND voter_key = ?3)));",
                    params![id, viewer_user, viewer_key],
                    |row| row.get::<_, bool>(0),
                )?;

                let mut stmt = conn.prepare(
                    "SELECT id, text, votes FROM FORUM_POLL_OPTION WHERE poll = ?1 \
                     ORDER BY position, id;",
                )?;
                let options = stmt
                    .query_map([id], |row| {
                        let votes: u32 = row.get(2)?;
                        Ok(PollOption {
                            id: row.get(0)?,
                            text: row.get(1)?,
                            votes: results_visible.then_some(votes),
                        })
                    })?
                    .collect::<async_sqlite::rusqlite::Result<Vec<_>>>()?;

                let total_voters: u32 = conn.query_row(
                    "SELECT COUNT(*) FROM FORUM_POLL_VOTER WHERE poll = ?1;",
                    [id],
                    |row| row.get(0),
                )?;

                Ok(Some(Poll {
                    id,
                    question,
                    options,
                    multiple_choice,
                    closes_at,
                    public_results,
                    total_voters: results_visible.then_some(total_voters),
                    voted: has_voted,
                }))
            })
            .await
            .ok()
            .flatten()
    }

    /// The thread a post belongs to, if the post exists.
    async fn thread_of_post(&self, post: u32) -> Option<u32> {
        self.sqlite
            .conn(move |conn| {
                conn.query_row(
                    "SELECT thread FROM FORUM_POST WHERE id = ?1;",
                    [post],
                    |row| row.get::<_, u32>(0),
                )
                .optional()
            })
            .await
            .ok()
            .flatten()
    }

    /// The thread a poll belongs to, if the poll exists.
    async fn thread_of_poll(&self, poll: u32) -> Option<u32> {
        self.sqlite
            .conn(move |conn| {
                conn.query_row(
                    "SELECT thread FROM FORUM_POLL WHERE id = ?1;",
                    [poll],
                    |row| row.get::<_, u32>(0),
                )
                .optional()
            })
            .await
            .ok()
            .flatten()
    }

    /// Record one ballot. Returns the thread the poll belongs to.
    ///
    /// The voter is named by their identity key rather than their account, so
    /// an anonymous user votes once too, and the row that says they voted holds
    /// nothing about what they chose: the tally moves as counters on the
    /// options. That is also why a ballot cannot be recast — there is no record
    /// of what a second one would have to undo.
    ///
    /// # Errors
    ///
    /// Returns an error if the poll has closed, if the ballot does not match
    /// the poll's terms, if this voter has already voted, or on a database
    /// failure.
    async fn forum_poll_vote(&self, vote: PollVote, voter: Voter) -> Result<u32> {
        let poll = vote.poll;
        let mut options = vote.options;
        let picked = options.len();
        options.sort_unstable();
        options.dedup();
        ensure!(!options.is_empty(), "Pick an option before voting");
        ensure!(options.len() == picked, "The same option was picked twice");

        let (thread, multiple_choice, closes_at, valid): (u32, bool, Timestamp, Vec<u32>) = {
            let chosen = options.clone();
            self.sqlite
                .conn(move |conn| {
                    let (thread, multiple_choice, closes_at) = conn.query_row(
                        "SELECT thread, multiple_choice, closes_at FROM FORUM_POLL WHERE id = ?1;",
                        [poll],
                        |row| {
                            Ok((
                                row.get::<_, u32>(0)?,
                                row.get::<_, bool>(1)?,
                                row.get::<_, DbTimestamp>(2)?.0,
                            ))
                        },
                    )?;
                    let mut stmt =
                        conn.prepare("SELECT id FROM FORUM_POLL_OPTION WHERE poll = ?1;")?;
                    let known = stmt
                        .query_map([poll], |row| row.get::<_, u32>(0))?
                        .collect::<async_sqlite::rusqlite::Result<Vec<u32>>>()?;
                    let valid = chosen.into_iter().filter(|o| known.contains(o)).collect();
                    Ok((thread, multiple_choice, closes_at, valid))
                })
                .await?
        };

        ensure!(Timestamp::now() < closes_at, "This poll has closed");
        ensure!(
            valid.len() == options.len(),
            "That option does not belong to this poll"
        );
        ensure!(
            multiple_choice || options.len() == 1,
            "This poll takes a single choice"
        );

        let cast = self
            .sqlite
            .conn_mut(move |conn| {
                let tx = conn.transaction()?;
                // The voter roll is the gate: an identity already on it has
                // voted, and the tally below is left untouched. Which identity
                // that is — account or key — the roll's own unique indexes
                // decide, so this does not have to ask first.
                let (voter_user, voter_key) = voter.columns();
                let first_ballot = tx.execute(
                    "INSERT OR IGNORE INTO FORUM_POLL_VOTER(poll, voter_user, voter_key) \
                     VALUES(?1, ?2, ?3);",
                    params![poll, voter_user, voter_key],
                )? == 1;
                if !first_ballot {
                    tx.rollback()?;
                    return Ok(false);
                }
                for option in &options {
                    tx.execute(
                        "UPDATE FORUM_POLL_OPTION SET votes = votes + 1 \
                         WHERE id = ?1 AND poll = ?2;",
                        params![option, poll],
                    )?;
                }
                tx.commit()?;
                Ok(true)
            })
            .await?;
        ensure!(cast, "You have already voted in this poll");

        Ok(thread)
    }

    /// Push a thread's poll to everyone with the thread open, rendered once per
    /// viewer: whether someone has voted, and whether they may see the tally,
    /// differ from viewer to viewer, so there is no one message to broadcast.
    async fn broadcast_poll(&self, thread: u32) {
        let ids = self
            .forum_viewers
            .read()
            .await
            .get(&thread)
            .cloned()
            .unwrap_or_default();
        let targets: Vec<_> = self
            .connections
            .read()
            .await
            .iter()
            .filter(|c| ids.contains(&c.connection_id))
            .map(|c| (c.conn.clone(), Voter::of(&c.user)))
            .collect();
        for (writer, voter) in targets {
            let Some(poll) = self.poll_for_viewer(thread, voter).await else {
                continue;
            };
            let bytes = ClientMessagesEncrypted::ForumPollUpdate { thread, poll }.to_vec();
            if let Err(e) = writer.write().await.send(&bytes).await {
                error!("Failed to send poll update: {e}");
            }
        }
    }

    // ── Banner ──────────────────────────────────────────────────────────────

    /// The server's current banner image (a PNG), if one is set.
    #[inline]
    pub async fn banner(&self) -> Option<Vec<u8>> {
        self.banner.read().await.clone()
    }

    /// The current banner push message.
    #[inline]
    async fn banner_response(&self) -> ClientMessagesEncrypted {
        ClientMessagesEncrypted::ServerBannerResponse(self.banner().await)
    }

    /// (Admin) Set or clear the server banner, then push it to every connected
    /// client. Banners larger than [`MAX_BANNER_BYTES`] are rejected.
    ///
    /// # Errors
    ///
    /// Returns an error if the banner exceeds the size cap, or on a database
    /// failure.
    #[inline]
    pub async fn set_server_banner(&self, banner: Option<Vec<u8>>) -> Result<()> {
        if let Some(bytes) = &banner {
            ensure!(
                bytes.len() <= MAX_BANNER_BYTES,
                "Banner is too large ({} bytes; limit {MAX_BANNER_BYTES})",
                bytes.len()
            );
        }
        let stored = banner.clone();
        self.sqlite
            .conn(move |conn| {
                conn.execute("UPDATE SERVER_CONFIG SET banner = ?1;", params![stored])
            })
            .await?;
        *self.banner.write().await = banner;
        self.broadcast(&self.banner_response().await).await;
        Ok(())
    }

    /// Get a list of connected users
    pub async fn connected_users(&self) -> Vec<ConnectedUser> {
        let now = Timestamp::now();
        let now_ts = now.as_second();
        self.connections
            .read()
            .await
            .iter()
            .map(|conn| {
                let mut user = (*conn.user).clone();
                user.connected_since = now - conn.connected_at;
                let idle_secs = (now_ts - conn.last_active.load(Ordering::Relaxed)).max(0);
                user.idle = SignedDuration::from_secs(idle_secs);
                user
            })
            .collect()
    }

    /// Record user activity on a connection. If the user had been idle past the
    /// timeout, refresh the roster so their name un-greys promptly.
    async fn mark_active(&self, last_active: &AtomicI64) {
        let now = Timestamp::now().as_second();
        let previous = last_active.swap(now, Ordering::Relaxed);
        if now - previous >= IDLE_TIMEOUT_MINUTES.as_secs() {
            self.broadcast_user_list().await;
        }
    }

    /// Extra, on-demand details about a connected user by connection id. The
    /// `requester_admin` flag decides whether the privileged fields (login name
    /// and IP address) are included.
    async fn user_details(&self, connection_id: u16, requester_admin: bool) -> Option<UserDetails> {
        let (user_id, ip, profile, urls) = {
            let connections = self.connections.read().await;
            let conn = connections
                .iter()
                .find(|c| c.connection_id == connection_id)?;
            (
                conn.user.user_id,
                conn.addr.ip(),
                conn.profile.clone(),
                conn.urls.clone(),
            )
        };

        // Group membership is visible to any connected user.
        let groups = match user_id {
            Some(uid) => self.user_groups(uid).await.unwrap_or_default(),
            None => Vec::new(),
        };

        let (username, ip) = if requester_admin {
            let username = match user_id {
                Some(uid) => self.username_by_id(uid).await.unwrap_or_default(),
                None => None,
            };
            (username, Some(ip.to_string()))
        } else {
            (None, None)
        };

        Some(UserDetails {
            connection_id,
            groups,
            username,
            ip,
            profile,
            urls,
        })
    }

    /// The login name for a user id, if it exists.
    async fn username_by_id(&self, uid: u32) -> Result<Option<String>> {
        let uid = i64::from(uid);
        let username = self
            .sqlite
            .conn(move |conn| {
                conn.query_row("SELECT username FROM USER WHERE id = ?1;", [uid], |row| {
                    row.get::<_, String>(0)
                })
                .optional()
            })
            .await?;
        Ok(username)
    }

    /// (Admin) Kick a connected user by connection id. The connection is dropped
    /// from the roster immediately (as if the user had never connected), the
    /// client is told the connection is closing, and its read loop is cancelled
    /// so the socket is torn down.
    ///
    /// # Errors
    ///
    /// Returns an error if no connected user has that id.
    async fn kick_user(&self, connection_id: u16) -> Result<()> {
        // Remove from the roster up front so the kick takes effect immediately,
        // regardless of when the client's read loop notices.
        let target = {
            let mut connections = self.connections.write().await;
            let Some(pos) = connections
                .iter()
                .position(|c| c.connection_id == connection_id)
            else {
                return Err(anyhow!("No connected user with id {connection_id}"));
            };
            connections.remove(pos)
        };

        // Tell the client the connection is closing and stop its read loop; the
        // per-client task then drops the read half and the write half is dropped
        // once `target` and that task both release it, closing the socket.
        let disconnect = ClientMessagesEncrypted::Disconnect.to_vec();
        let _ = target.conn.write().await.send(&disconnect).await;
        target.cancel.notify_one();

        // Update everyone else and the trackers now that they're gone.
        self.broadcast_user_list().await;
        self.notify_trackers();
        Ok(())
    }

    /// The Multicast DNS advertisement for this server. It only carries addresses the server
    /// listens on, as a client connects to whichever one it picks. The server takes one address
    /// family (see [`bind_tcp`]), so:
    ///
    /// - bound to every address of its family (`0.0.0.0` or `::`): each address of that family
    ///   the machine has, kept up to date as they change, except loopback. Only this machine
    ///   could use a loopback address, and a client here that heard the server over loopback
    ///   first would only learn that address, rather than the one to bookmark or share;
    /// - bound to one address: just that one, on its own interface. For a loopback address only
    ///   this machine can see the advertisement.
    fn mdns_service_info(&self) -> mdns_sd::Result<ServiceInfo> {
        use base64::Engine;
        use mdns_sd::{IfKind, IfPredicate};

        // A name of our own rather than the machine's, which the system's responder owns.
        // Derived from the key, so it stays the same across restarts and differs between servers
        // on one machine.
        let host_name = format!("conclave-{}.local.", &self.public_key.fingerprint()[..12]);
        let key_encoded =
            base64::engine::general_purpose::STANDARD.encode(self.public_key.key_hash());
        let server_name = self.server_name();
        let properties = [
            (conclave_common::MDNS_VERSION, VERSION.to_string()),
            (conclave_common::MDNS_DESCRIPTION, self.server_description()),
            (conclave_common::MDNS_KEY_HASH, key_encoded),
            (
                conclave_common::MDNS_ANONYMOUS,
                self.anonymous_clients_allowed().to_string(),
            ),
        ];

        let mut service = ServiceInfo::new(
            conclave_common::MDNS_NAME,
            &server_name,
            &host_name,
            if self.ip.is_unspecified() {
                &[][..]
            } else {
                std::slice::from_ref(&self.ip)
            },
            self.port,
            &properties[..],
        )?;
        match self.ip {
            bound if bound.is_unspecified() => {
                service = service.enable_addr_auto();
                service.set_interfaces(vec![IfKind::Predicate(IfPredicate::new(move |intf| {
                    advertised_on(bound, intf.ip(), intf.is_loopback())
                }))]);
            }
            ip => {
                if ip.is_loopback() {
                    warn!(
                        "Bound to {ip}, so only this machine can see the Multicast DNS advertisement"
                    );
                }
                service.set_interfaces(vec![IfKind::Addr(ip)]);
            }
        }

        Ok(service)
    }
}

/// Whether a server bound to every address of a family (`bound` is `0.0.0.0` or `::`) is
/// advertised on an interface with `address`: one of its family, and not loopback (see
/// `State::mdns_service_info`).
fn advertised_on(bound: IpAddr, address: IpAddr, loopback: bool) -> bool {
    address.is_ipv4() == bound.is_ipv4() && !loopback
}

/// A socket for `addr`, taking only the family of `addr`. IPv6 sockets are IPv6 only on every
/// system, where otherwise Linux and macOS would take IPv4 on `::` too while Windows wouldn't:
/// a server takes one family, and advertises that (see `State::mdns_service_info`).
fn new_socket(addr: SocketAddr, ty: socket2::Type) -> std::io::Result<socket2::Socket> {
    let protocol = if ty == socket2::Type::STREAM {
        socket2::Protocol::TCP
    } else {
        socket2::Protocol::UDP
    };
    let socket = socket2::Socket::new(socket2::Domain::for_address(addr), ty, Some(protocol))?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    // As `tokio::net::TcpListener::bind` does, so a restart doesn't wait out old connections.
    #[cfg(unix)]
    if ty == socket2::Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    Ok(socket)
}

/// The server's TCP listener (see [`new_socket`])
fn bind_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    let socket = new_socket(addr, socket2::Type::STREAM)?;
    socket.listen(1024)?;
    TcpListener::from_std(socket.into())
}

/// The voice socket, taking the same family as the TCP listener (see [`new_socket`])
fn bind_udp(addr: SocketAddr) -> std::io::Result<DefaultDatagramListener> {
    let socket = new_socket(addr, socket2::Type::DGRAM)?;
    Ok(DefaultDatagramListener::from_socket(
        tokio::net::UdpSocket::from_std(socket.into())?,
    ))
}

/// Local admin requests over IPC (see [`ipc`]).
#[cfg(unix)]
impl State {
    /// Path of the local IPC socket, in the same directory as the database.
    #[must_use]
    pub fn ipc_socket_path(&self) -> PathBuf {
        ipc::socket_path(&self.config_directory)
    }

    /// Start answering local admin requests (such as `conclave-server admin
    /// broadcast`) on [`Self::ipc_socket_path`]. Does nothing if already started.
    ///
    /// Call [`Self::stop_ipc`] on shutdown so the socket file is removed.
    ///
    /// # Errors
    ///
    /// Returns an error if the socket can't be created, such as when another
    /// server is already using it.
    pub fn start_ipc(&self) -> Result<()> {
        let mut task = self
            .ipc_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if task.is_some() {
            return Ok(());
        }
        let listener = ipc::IpcListener::bind(self.clone(), self.ipc_socket_path())?;
        *task = Some(tokio::spawn(async move {
            if let Err(e) = listener.run().await {
                error!("IPC listener stopped: {e}");
            }
        }));
        Ok(())
    }

    /// Stop the IPC listener and wait until it's gone, so its socket file has
    /// been removed before the process exits.
    pub async fn stop_ipc(&self) {
        let task = self
            .ipc_task
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
            let _ = task.await;
        }
    }
}

/// In-memory tail of the most recent log output, shown in the GUI log window.
#[cfg(feature = "gui")]
static LOG_BUFFER: std::sync::LazyLock<std::sync::Mutex<Vec<u8>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(Vec::new()));

/// A `tracing` writer that appends formatted log lines to [`LOG_BUFFER`], keeping
/// only the most recent output so memory stays bounded.
#[cfg(feature = "gui")]
#[derive(Clone)]
struct LogBufferWriter;

#[cfg(feature = "gui")]
impl std::io::Write for LogBufferWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        /// Keep at most this many bytes of recent log output.
        const CAP: usize = 64 * 1024;

        let mut guard = LOG_BUFFER
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.extend_from_slice(buf);
        if guard.len() > CAP {
            // Drop whole lines from the front so the window never shows a
            // truncated first line.
            let over = guard.len() - CAP;
            let cut = guard[over..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(guard.len(), |i| over + i + 1);
            guard.drain(..cut);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(feature = "gui")]
impl tracing_subscriber::fmt::MakeWriter<'_> for LogBufferWriter {
    type Writer = LogBufferWriter;

    fn make_writer(&self) -> Self::Writer {
        self.clone()
    }
}

/// Initialize tracing for GUI mode so log output goes both to stdout and to the
/// in-app log window (via `LOG_BUFFER`).
#[cfg(feature = "gui")]
pub fn init_gui_tracing() {
    use tracing_subscriber::prelude::*;

    let _ = tracing_subscriber::registry()
        .with(tracing_subscriber::fmt::layer())
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(LogBufferWriter),
        )
        .try_init();
}

#[cfg(feature = "gui")]
impl State {
    /// The menu bar: what the server can be asked to do, as opposed to what the
    /// main window reports.
    fn menu_bar(&mut self, ui: &mut eframe::egui::Ui) {
        eframe::egui::Panel::top("server_menu_bar").show(ui, |ui| {
            eframe::egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button("File", |ui| {
                    ui.checkbox(&mut self.log, "Log window");
                    if ui.button("Version").clicked() {
                        self.show_version = true;
                    }
                    ui.separator();
                    let quit = eframe::egui::Button::new("Quit")
                        .shortcut_text(ui.ctx().format_shortcut(&QUIT));
                    if ui.add(quit).clicked() {
                        ui.send_viewport_cmd(ViewportCommand::Close);
                    }
                });
                ui.menu_button("Admin", |ui| {
                    // Regenerating is only offered in the GUI: a GUI server has
                    // nowhere to type a password of one's own, where the command
                    // line has `admin reset-admin-password` to prompt for one.
                    // The submenu is the confirmation — regenerating stops the
                    // current password working.
                    ui.menu_button("Reset admin password…", |ui| {
                        ui.label("The current password stops working.");
                        if ui.button("Generate a new password").clicked() {
                            self.regenerate_admin_password_for_gui();
                        }
                    });
                    if ui.button("Broadcast…").clicked() {
                        self.show_broadcast = true;
                    }
                    ui.separator();

                    let mut anonymous = self.anonymous_clients_allowed();
                    if ui
                        .checkbox(&mut anonymous, "Allow anonymous users")
                        .changed()
                    {
                        let state = self.clone();
                        tokio::spawn(async move {
                            match state.anonymous_clients_enabled(anonymous).await {
                                Ok(()) => info!(
                                    "Anonymous users {}",
                                    if anonymous { "allowed" } else { "disallowed" }
                                ),
                                Err(e) => error!("Failed to change anonymous access: {e}"),
                            }
                        });
                    }
                });
            });
        });
    }

    /// Generate a new admin password and hand it to the window that shows one,
    /// or remember why it could not be changed.
    fn regenerate_admin_password_for_gui(&mut self) {
        match futures::executor::block_on(self.regenerate_admin_password()) {
            Ok(password) => {
                // Shown by the same window the first-run password uses, which
                // reappears because nothing has acknowledged this one yet.
                self.password = Some(Arc::new(RwLock::new(password)));
                self.password_acknowledged.store(false, Ordering::Relaxed);
                self.password_error = None;
                info!("Admin password regenerated");
            }
            Err(e) => {
                error!("Failed to regenerate the admin password: {e}");
                self.password_error = Some(e.to_string());
            }
        }
    }

    /// What this server is running, for an administrator who cannot ask the
    /// binary on the command line because the GUI is all they have.
    fn version_window(&self, ui: &mut eframe::egui::Ui) {
        if !self.show_version {
            return;
        }

        let closed = self.version_closed.clone();
        ui.show_viewport_deferred(
            ViewportId::from_hash_of("conclave_server_version"),
            ViewportBuilder::default()
                .with_title("About Conclave Server")
                .with_inner_size([300.0, 150.0])
                .with_resizable(false),
            move |context, _class| {
                quit_shortcut(context);
                close_window_shortcut(context);
                if context.input(|i| i.viewport().close_requested()) {
                    closed.store(true, Ordering::Relaxed);
                    context.request_repaint_of(ViewportId::ROOT);
                    context.send_viewport_cmd(ViewportCommand::Close);
                }
                eframe::egui::CentralPanel::default().show(context, |inner_ui| {
                    inner_ui.vertical_centered(|inner_ui| {
                        inner_ui.add_space(16.0);
                        inner_ui.heading("Conclave Server");
                        inner_ui.add_space(8.0);
                        inner_ui.label(format!("Version {}", conclave_common::VERSION_STRING));
                        inner_ui.label(format!("Built {}", conclave_common::BUILD_DATE));
                    });
                });
            },
        );
    }

    /// A window to write a message and send it to every connected user, who each
    /// see it as a pop-up. Sending closes it.
    fn broadcast_window(&self, ui: &mut eframe::egui::Ui) {
        if !self.show_broadcast {
            return;
        }

        let closed = self.broadcast_closed.clone();
        let state = self.clone();
        ui.show_viewport_deferred(
            ViewportId::from_hash_of("conclave_server_broadcast"),
            ViewportBuilder::default()
                .with_title("Broadcast")
                .with_inner_size([400.0, 220.0])
                .with_resizable(true),
            move |context, _class| {
                quit_shortcut(context);
                close_window_shortcut(context);
                if context.input(|i| i.viewport().close_requested()) {
                    closed.store(true, Ordering::Relaxed);
                    context.request_repaint_of(ViewportId::ROOT);
                    context.send_viewport_cmd(ViewportCommand::Close);
                    return;
                }

                // Kept while the window is closed, so a half-written message survives.
                let draft_id = eframe::egui::Id::unique("conclave_server_broadcast_draft");
                let mut draft: String = context.data(|d| d.get_temp(draft_id).unwrap_or_default());
                let mut sent = false;

                eframe::egui::Panel::bottom("conclave_server_broadcast_send").show(
                    context,
                    |inner_ui| {
                        inner_ui.add_space(4.0);
                        let message = draft.trim().to_string();
                        let sendable = !message.is_empty() && message.len() <= MAX_BROADCAST_LEN;
                        inner_ui.horizontal(|inner_ui| {
                            inner_ui.label(
                                eframe::egui::RichText::new(format!(
                                    "{} / {MAX_BROADCAST_LEN}",
                                    draft.len()
                                ))
                                .weak()
                                .small(),
                            );
                            inner_ui.with_layout(
                                eframe::egui::Layout::right_to_left(eframe::egui::Align::Center),
                                |inner_ui| {
                                    if inner_ui
                                        .add_enabled(sendable, eframe::egui::Button::new("Send"))
                                        .clicked()
                                    {
                                        let state = state.clone();
                                        tokio::spawn(async move {
                                            if let Err(e) = state
                                                .send_broadcast(message, Timestamp::now(), true)
                                                .await
                                            {
                                                error!("Failed to send the broadcast: {e}");
                                            }
                                        });
                                        sent = true;
                                    }
                                },
                            );
                        });
                        inner_ui.add_space(4.0);
                    },
                );
                eframe::egui::CentralPanel::default().show(context, |inner_ui| {
                    inner_ui.label("Shown as a pop-up to every user connected right now.");
                    inner_ui.add_space(4.0);
                    inner_ui.add_sized(
                        inner_ui.available_size(),
                        eframe::egui::TextEdit::multiline(&mut draft)
                            .char_limit(MAX_BROADCAST_LEN)
                            .hint_text("e.g. The server restarts in 10 minutes"),
                    );
                });

                if sent {
                    draft.clear();
                    closed.store(true, Ordering::Relaxed);
                    context.request_repaint_of(ViewportId::ROOT);
                }
                context.data_mut(|d| d.insert_temp(draft_id, draft));
            },
        );
    }

    /// The one window that ever shows an admin password, whether it is the one
    /// generated on first run or a later replacement. It stays up until the
    /// administrator confirms having read it, and the password is zeroized as
    /// soon as they do.
    fn admin_password_window(&self, ui: &mut eframe::egui::Ui) {
        use zeroize::Zeroize;

        let Some(password) = &self.password else {
            return;
        };
        if self.password_acknowledged.load(Ordering::Relaxed) {
            return;
        }

        let text_buff = password.clone();
        let acknowledged = self.password_acknowledged.clone();
        ui.show_viewport_deferred(
            ViewportId::from_hash_of("conclave_server_admin_password"),
            ViewportBuilder::default()
                .with_title("Conclave Server Admin Password")
                .with_resizable(false)
                .with_close_button(false)
                .with_inner_size([320.0, 100.0]),
            move |context, _class| {
                let text_buff_str = futures::executor::block_on(text_buff.read()).clone();
                eframe::egui::CentralPanel::default().show(context, |inner_ui| {
                    inner_ui.label(
                        "Below is the admin password for this server. Take note, as it \
                         will not appear again.",
                    );
                    inner_ui.text_edit_singleline(&mut text_buff_str.as_str());

                    if inner_ui.button("Confirm").clicked() {
                        acknowledged.store(true, Ordering::Relaxed);
                        futures::executor::block_on(text_buff.write()).zeroize();
                    }
                });
            },
        );
    }
}

#[cfg(feature = "gui")]
impl eframe::App for State {
    fn ui(&mut self, ui: &mut eframe::egui::Ui, _frame: &mut eframe::Frame) {
        quit_shortcut(ui.ctx());
        ui.request_repaint();

        // A closed window is reopened by the menu, not left thinking it is open.
        if self.version_closed.swap(false, Ordering::Relaxed) {
            self.show_version = false;
        }
        if self.broadcast_closed.swap(false, Ordering::Relaxed) {
            self.show_broadcast = false;
        }
        if self.log_closed.swap(false, Ordering::Relaxed) {
            self.log = false;
        }

        self.menu_bar(ui);

        let connections = futures::executor::block_on(self.connections.read()).len();
        eframe::egui::CentralPanel::default().show(ui, |ui| {
            ui.label(format!(
                "Total connections: {}",
                self.total_visits.load(Ordering::Relaxed)
            ));
            ui.label(format!("Current clients: {connections}"));
            ui.label(format!(
                "Incorrect logins: {}",
                self.incorrect_logins.load(Ordering::Relaxed)
            ));
            ui.add_space(4.0);
            ui.separator();
            eframe::egui::widgets::global_theme_preference_buttons(ui);

            if let Some(error) = &self.password_error {
                // The window is narrow, so the whole reason may not fit: it is
                // in the log either way.
                ui.colored_label(
                    eframe::egui::Color32::from_rgb(0xcc, 0x33, 0x33),
                    "Password unchanged — see the log.",
                )
                .on_hover_text(error);
            }
        });

        self.admin_password_window(ui);
        self.version_window(ui);
        self.broadcast_window(ui);

        if self.log {
            let closed = self.log_closed.clone();
            ui.show_viewport_deferred(
                ViewportId::from_hash_of("conclave_server_log"),
                ViewportBuilder::default()
                    .with_title("Conclave Server Log")
                    .with_resizable(true)
                    .with_clamp_size_to_monitor_size(true)
                    .with_close_button(true)
                    .with_inner_size([480.0, 320.0]),
                move |context, _class| {
                    quit_shortcut(context);
                    close_window_shortcut(context);
                    if context.input(|i| i.viewport().close_requested()) {
                        closed.store(true, Ordering::Relaxed);
                        context.request_repaint_of(ViewportId::ROOT);
                        context.send_viewport_cmd(ViewportCommand::Close);
                        return;
                    }
                    eframe::egui::CentralPanel::default().show(context, |inner_ui| {
                        let log = {
                            let guard = LOG_BUFFER
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            String::from_utf8_lossy(&guard).into_owned()
                        };
                        eframe::egui::ScrollArea::vertical()
                            .auto_shrink([false, false])
                            .stick_to_bottom(true)
                            .show(inner_ui, |inner_ui| {
                                inner_ui.add(
                                    eframe::egui::TextEdit::multiline(&mut log.as_str())
                                        .desired_width(f32::INFINITY)
                                        .font(eframe::egui::TextStyle::Monospace),
                                );
                            });
                    });
                    // Repaint periodically so new log lines appear live.
                    context.request_repaint_after(std::time::Duration::from_millis(500));
                },
            );
        }
    }
}

/// Send a single encrypted message to a client over its write half.
#[inline]
/// Build a file-operation error reply carrying a human-readable reason.
fn file_error(reason: impl Into<String>) -> ClientMessagesEncrypted {
    ClientMessagesEncrypted::Error(ServerError::ActionFailed(reason.into()))
}

/// In-progress upload for a single client connection: bytes are written to a
/// reserved temp file and renamed into place on completion.
struct Upload {
    /// Temp file receiving the bytes.
    temp_path: PathBuf,
    /// Destination the temp file is renamed to on success.
    final_path: PathBuf,
    /// Open handle to the temp file.
    file: std::fs::File,
    /// Bytes written so far.
    written: u64,
    /// Optional maximum size, enforced as bytes arrive.
    max: Option<u64>,
}

/// A user-to-user file transfer the server is relaying. The server never sees
/// the file (the chunks are end-to-end ciphertext); it tracks only enough to
/// refuse a sender that streams without consent or beyond what it offered.
struct DmTransfer {
    /// Recipient's connection id.
    to: u16,

    /// Plaintext size the sender offered, in bytes.
    size: u64,

    /// Whether the recipient has accepted. No chunk is relayed before this.
    accepted: bool,

    /// Chunk bytes relayed so far, as they arrive (so, encrypted).
    relayed: u64,

    /// Chunks relayed so far. Each carries the end-to-end encryption's
    /// per-payload overhead on top of its plaintext, which `relayed` is allowed.
    chunks: u64,
}

impl DmTransfer {
    /// Whether one more chunk of `len` bytes still fits inside the offer. The
    /// bytes counted are ciphertext, so each chunk is allowed the end-to-end
    /// encryption's overhead above the plaintext total that was offered.
    fn accepts_chunk(&self, len: u64) -> bool {
        let allowance = self
            .size
            .saturating_add((self.chunks + 1).saturating_mul(conclave_common::dm::OVERHEAD as u64));
        self.relayed.saturating_add(len) <= allowance
    }
}

/// Finalize an upload: flush, ensure the destination is still free, then rename.
fn finalize_upload(mut upload: Upload) -> Result<()> {
    use std::io::Write;
    upload.file.flush()?;
    drop(upload.file); // close before renaming
    if std::fs::symlink_metadata(&upload.final_path).is_ok() {
        let _ = std::fs::remove_file(&upload.temp_path);
        return Err(anyhow!("A file with that name already exists"));
    }
    std::fs::rename(&upload.temp_path, &upload.final_path)?;
    Ok(())
}

async fn reply(
    write: &Arc<RwLock<EncryptedWrite<{ DEFAULT_REKEY_INTERVAL }>>>,
    addr: &SocketAddr,
    msg: &ClientMessagesEncrypted,
) {
    if let Err(e) = write.write().await.send(&msg.to_vec()).await {
        error!("Failed to send response to {addr:?}: {e}");
    }
}

/// Pack an RGB colour into the `0xRRGGBB` integer stored in the database.
#[inline]
fn color_to_db([r, g, b]: [u8; 3]) -> i64 {
    (i64::from(r) << 16) | (i64::from(g) << 8) | i64::from(b)
}

/// Encode a server key for `SERVER_CONFIG.key`: the hex of its 32-byte seed
fn encode_server_key(key: &MlDsaPrivateKey) -> Zeroizing<String> {
    Zeroizing::new(hex::encode(key.to_seed()))
}

/// Decode `SERVER_CONFIG.key`
fn decode_server_key(stored: &str) -> Result<MlDsaPrivateKey> {
    let bytes = Zeroizing::new(hex::decode(stored)?);
    let seed = MlDsaSeed::try_from(bytes.as_slice()).map_err(|_| {
        anyhow!(
            "Invalid server key length: {} bytes instead of {ML_DSA_SEED_BYTES}",
            bytes.len()
        )
    })?;
    Ok(MlDsaPrivateKey::from_seed(&seed))
}

/// What the server knows a user by in its records, such as who reacted to a post: the hash of
/// their public keys ([`UserKey::key_hash`])
type UserHash = [u8; KEY_HASH_BYTES];

/// Split an optional forum signature into its stored `(public_key, signature)`
/// blob columns.
#[inline]
fn split_signature(signature: Option<&ForumSignature>) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    match signature {
        Some(sig) => (
            Some(sig.public_key.as_bytes().to_vec()),
            Some(sig.signature.clone()),
        ),
        None => (None, None),
    }
}

/// How the voter roll and the early-results check know one person from another:
/// by their account when they have one, by their identity key when they do not.
///
/// An account is the better identity where there is one — it is one person
/// however many machines they sign in from, whereas a key is one client install
/// — but an anonymous user has no account, and still gets exactly one vote.
///
/// An enum rather than a pair of options, so "an account or a key, never both
/// and never neither" is what the type says rather than something a constructor
/// has to remember. The table says the same thing with a `CHECK`.
#[derive(Clone, Debug)]
enum Voter {
    /// An authenticated voter, known by the account they signed in to.
    Account(u32),

    /// A voter with no account, known by their client's identity key because
    /// there is nothing else to know them by.
    Anonymous(UserHash),
}

impl Voter {
    /// The identity this connection votes under: its account if it
    /// authenticated, otherwise its identity key.
    fn of(user: &ConnectedUser) -> Self {
        match user.user_id {
            Some(id) => Self::Account(id),
            None => Self::Anonymous(user.identity.key_hash()),
        }
    }

    /// This identity as the voter roll's two columns, of which exactly one is
    /// ever filled — the shape the table's `CHECK` constraint insists on.
    fn columns(&self) -> (Option<u32>, Option<Vec<u8>>) {
        match self {
            Self::Account(id) => (Some(*id), None),
            Self::Anonymous(key) => (None, Some(key.to_vec())),
        }
    }
}

/// The emoji a `FORUM_POST_REACTION.emoji` cell holds, or `None` if the cell
/// holds anything other than one emoji. The column is text so the table reads
/// plainly in a database browser, and a row that is not one emoji was not
/// written by this server.
fn stored_emoji(cell: &str) -> Option<String> {
    normalize_emoji(cell).ok()
}

/// Write a poll and its options for a thread being created. Runs inside the
/// same statement batch as the thread and its opening post, so a thread asked
/// to carry a poll never turns up without one.
fn insert_poll(
    conn: &Connection,
    thread: i64,
    poll: &NewPoll,
    author_user: Option<u32>,
    author_key: &[u8],
) -> async_sqlite::rusqlite::Result<()> {
    let closes_at = poll.duration.closes_after(Timestamp::now());
    conn.execute(
        "INSERT INTO FORUM_POLL(thread, question, multiple_choice, public_results, \
                                author_user, author_key, closes_at) \
         VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7);",
        params![
            thread,
            poll.question.trim(),
            poll.multiple_choices,
            poll.public_results,
            author_user,
            author_key,
            DbTimestamp(closes_at)
        ],
    )?;
    let poll_id = conn.last_insert_rowid();
    for (position, text) in poll.trimmed_options().iter().enumerate() {
        conn.execute(
            "INSERT INTO FORUM_POLL_OPTION(poll, position, text) VALUES(?1, ?2, ?3);",
            params![poll_id, i64::try_from(position).unwrap_or_default(), text],
        )?;
    }
    Ok(())
}

/// Build a [`ForumPost`] from a `FORUM_POST` row selected as
/// `(id, thread, reply_to, author_user, author_name, body, is_markdown, public_key, signature, created_at)`.
fn row_to_forum_post(
    row: &async_sqlite::rusqlite::Row<'_>,
) -> async_sqlite::rusqlite::Result<ForumPost> {
    let public_key: Option<Vec<u8>> = row.get(7)?;
    let signature: Option<Vec<u8>> = row.get(8)?;
    let signature = match (public_key, signature) {
        (Some(key_bytes), Some(sig)) => {
            IdentityKey::from_bytes(&key_bytes)
                .ok()
                .map(|public_key| ForumSignature {
                    public_key,
                    signature: sig,
                })
        }
        _ => None,
    };
    Ok(ForumPost {
        id: row.get(0)?,
        thread: row.get(1)?,
        reply_to: row.get(2)?,
        author_user: row.get(3)?,
        author_name: row.get(4)?,
        body: row.get(5)?,
        markdown: row.get(6)?,
        created_at: row.get::<_, DbTimestamp>(9)?.0,
        signature,
        // Filled in afterwards: what a reaction looks like depends on who is
        // reading it, and a row does not know that.
        reactions: Vec::new(),
    })
}

/// Unpack a database `0xRRGGBB` integer into RGB bytes.
#[inline]
fn color_from_db(value: i64) -> [u8; 3] {
    [
        u8::try_from((value >> 16) & 0xFF).unwrap_or(0),
        u8::try_from((value >> 8) & 0xFF).unwrap_or(0),
        u8::try_from(value & 0xFF).unwrap_or(0),
    ]
}

/// Argon hash for storing passwords.
#[inline]
#[track_caller]
fn hash_password(password: &str) -> String {
    Argon2::default()
        .hash_password(password.as_bytes())
        .unwrap()
        .to_string()
}

#[cfg(test)]
mod tests {
    // Introduced in Rust 1.99, this Clippy lint as a ridiculous check insisting that checks for
    // emptiness now have to compare a container with an empty version. However, then Rust/Clippy
    // goes back and forth whether type hints are required. So let's just not deal with this nonsense!
    // https://rust-lang.github.io/rust-clippy/rust-1.99.0/index.html#assert_is_empty
    #![allow(clippy::assert_is_empty)]

    use crate::{ServerConfig, advertised_on, bind_tcp, bind_udp};
    use conclave_common::net::tcp::random_keypair;
    use conclave_common::tracker::TrackerProtocol::AdvertiseServer;
    use conclave_common::tracker::{ServerAdvertisement, TrackerProtocol};

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::time::Duration;

    use jiff::Timestamp;
    use tokio::net::TcpStream;

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn advertise() {
        const PORT: u16 = 8080;

        conclave_common::init_tracing();

        let version = env!("CARGO_PKG_VERSION").parse().unwrap();
        let keys = conclave_tracker::Keys::default();
        let tracker_key = keys.public_key().clone();
        let state = conclave_tracker::State::new(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            PORT,
            false,
            keys,
            Vec::new(),
        );
        let (_server_signing, server_verifying) = random_keypair();

        let state_clone = state.clone();
        let tracker = tokio::spawn(async move {
            state_clone.serve().await.expect("Failed to start tracker");
        });
        assert!(!tracker.is_finished());
        tokio::time::sleep(Duration::from_secs(1)).await;

        {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{PORT}"))
                .await
                .unwrap();

            TrackerProtocol::GetServers.send(&mut stream).await.unwrap();
            let response = TrackerProtocol::receive(&mut stream).await.unwrap();
            match response {
                TrackerProtocol::ServersList(servers) => {
                    assert!(servers.servers.is_empty());
                }
                _ => panic!("Unexpected response type"),
            }

            // The key the tracker hands out has to survive the round trip over the wire, and
            // has to be the one its listings are signed with.
            TrackerProtocol::KeyRequest.send(&mut stream).await.unwrap();
            match TrackerProtocol::receive(&mut stream).await.unwrap() {
                TrackerProtocol::TrackerKey(key) => assert_eq!(key, tracker_key),
                _ => panic!("Unexpected response type"),
            }
        }

        // Advertise over a persistent connection. The server is listed for as
        // long as this connection stays open.
        let mut advertiser = TcpStream::connect(format!("127.0.0.1:{PORT}"))
            .await
            .unwrap();
        AdvertiseServer(ServerAdvertisement {
            name: "Testing".to_string(),
            description: "Testing".to_string(),
            version,
            anonymous: false,
            users_connected: 0,
            max_users: u16::MAX,
            started: Timestamp::now(),
            ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            port: 1,
            domain: None,
            key: (&server_verifying).into(),
        })
        .send(&mut advertiser)
        .await
        .unwrap();

        // Give the tracker a moment to register the advertiser.
        tokio::time::sleep(Duration::from_millis(300)).await;

        {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{PORT}"))
                .await
                .unwrap();

            TrackerProtocol::GetServers.send(&mut stream).await.unwrap();

            let resp = TrackerProtocol::receive(&mut stream).await.unwrap();
            match resp {
                TrackerProtocol::ServersList(servers) => {
                    assert_eq!(servers.servers.len(), 1);
                    assert_eq!(servers.servers[0].name, "Testing");
                    assert!(!servers.signature_bytes().is_empty());
                    assert!(servers.verify(&tracker_key));
                }
                _ => panic!("Unexpected response type"),
            }
        }
        assert_eq!(state.servers().servers.len(), 1);

        // Closing the advertiser's connection removes the server immediately.
        drop(advertiser);
        tokio::time::sleep(Duration::from_millis(10)).await;

        {
            let mut stream = TcpStream::connect(format!("127.0.0.1:{PORT}"))
                .await
                .unwrap();

            TrackerProtocol::GetServers.send(&mut stream).await.unwrap();
            let resp = TrackerProtocol::receive(&mut stream).await.unwrap();
            match resp {
                TrackerProtocol::ServersList(servers) => {
                    assert!(servers.servers.is_empty());
                }
                _ => panic!("Unexpected response type"),
            }
        }
        assert!(state.servers().servers.is_empty());

        tracker.abort();
    }

    // Convert from properties key/value pairs to DNS TXT record content
    // Lightly adapted from https://github.com/keepsimple1/mdns-sd/blob/d5f906028c45b15e1ce8ee9edd4b05a51c35fb3a/src/service_info.rs#L895
    fn encode_txt<'a>(properties: impl Iterator<Item = &'a mdns_sd::TxtProperty>) -> Vec<u8> {
        let mut bytes = Vec::new();
        for prop in properties {
            let mut s = prop.key().as_bytes().to_vec();
            if let Some(v) = &prop.val() {
                s.extend(b"=");
                s.extend(*v);
            }

            // Property that exceed the length are truncated
            let sz: u8 = s.len().try_into().unwrap_or_else(|_| {
                panic!(
                    "Property {} is too long, greater than 255 bytes",
                    prop.key()
                );
            });

            // TXT uses (Length,Value) format for each property,
            // i.e. the first byte is the length.
            bytes.push(sz);
            bytes.extend(s);
        }
        if bytes.is_empty() {
            bytes.push(0);
        }
        bytes
    }

    /// Test admin password changing
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn regenerated_admin_password_replaces_the_old_one() {
        let tempdir = tempfile::TempDir::with_prefix("conclave_testing").unwrap();
        let server_db = tempdir
            .path()
            .join(format!("testing_server_{}.db", uuid::Uuid::new_v4()));

        let (state, first) = crate::State::new(
            "Testing Server".into(),
            "Description".into(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            None,
            1011,
            false,
            server_db,
        )
        .unwrap();

        let as_admin = |password: &str| {
            state.authenticate_user(("admin".to_string(), password.to_string()).into())
        };
        let (_, admin) = as_admin(&first).await.unwrap();
        assert!(admin);

        let second = state.regenerate_admin_password().await.unwrap();
        assert_ne!(second.as_str(), first.as_str());
        assert!(as_admin(&second).await.is_ok());
        assert!(
            as_admin(&first).await.is_err(),
            "the old password still authenticates"
        );
    }

    /// A public tracker refuses a server at a private address: the server
    /// disables the tracker, keeping it in the database, and stops advertising.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_public_tracker_refusing_a_private_server_is_disabled() {
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let free_port = || {
            std::net::TcpListener::bind((localhost, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let (server_port, tracker_port) = (free_port(), free_port());

        let tracker = conclave_tracker::State::new(
            localhost,
            tracker_port,
            true,
            conclave_tracker::Keys::default(),
            Vec::new(),
        );
        let tracker_clone = tracker.clone();
        let tracker_process = tokio::spawn(async move { tracker_clone.serve().await.unwrap() });
        tokio::time::sleep(Duration::from_millis(300)).await;

        let tempdir = tempfile::TempDir::with_prefix("conclave_testing").unwrap();
        let server_db = tempdir.path().join("server.db");
        let (state, _) = crate::State::new(
            "Private Server".into(),
            "Description".into(),
            localhost,
            None,
            server_port,
            false,
            server_db.clone(),
        )
        .unwrap();
        state.add_tracker(localhost, tracker_port).await.unwrap();
        let state_clone = state.clone();
        let server_process = tokio::spawn(async move { state_clone.serve().await.unwrap() });

        let mut disabled = false;
        for _ in 0..100 {
            if state.list_trackers().await.is_empty() {
                disabled = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(disabled, "the refusing tracker was never disabled");
        assert!(tracker.servers().servers.is_empty());

        let rows: Vec<(u16, bool)> = state
            .sqlite
            .conn(|conn| {
                conn.prepare("SELECT port, enabled FROM TRACKER")?
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
                    .collect()
            })
            .await
            .unwrap();
        assert_eq!(rows, vec![(tracker_port, false)]);

        server_process.abort();
        tracker_process.abort();

        // Not loaded again on restart, but still shown to the admin.
        let reloaded = crate::State::load(localhost, server_port, false, &server_db).unwrap();
        assert!(reloaded.list_trackers().await.is_empty());
        let listed = reloaded.admin_list_trackers().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].tracker.port, tracker_port);
        assert!(!listed[0].enabled);

        // The admin can turn it back on, and off again.
        let host_port: conclave_common::tracker::Tracker = (localhost, tracker_port).into();
        reloaded
            .set_tracker_enabled(&host_port, true)
            .await
            .unwrap();
        assert_eq!(reloaded.list_trackers().await.len(), 1);
        assert!(reloaded.admin_list_trackers().await.unwrap()[0].enabled);
        reloaded
            .set_tracker_enabled(&host_port, false)
            .await
            .unwrap();
        assert!(reloaded.list_trackers().await.is_empty());
        assert!(!reloaded.admin_list_trackers().await.unwrap()[0].enabled);

        // Enabling a tracker that was never added is an error.
        let unknown: conclave_common::tracker::Tracker = (localhost, 1).into();
        assert!(reloaded.set_tracker_enabled(&unknown, true).await.is_err());

        // Removing a disabled tracker deletes it.
        reloaded
            .remove_tracker_host(&localhost.to_string(), tracker_port)
            .await
            .unwrap();
        assert!(reloaded.admin_list_trackers().await.unwrap().is_empty());
    }

    /// The blocked list applies to a server started from an existing database, not only a new one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn blocked_ips_are_refused_after_restart() {
        use conclave_common::server::unencrypted::{ClientToServer, ServerToClient};

        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);
        // Two free ports: aborting `serve` leaves its spawned accept loop holding the first.
        let free_port = || {
            std::net::TcpListener::bind((localhost, 0))
                .unwrap()
                .local_addr()
                .unwrap()
                .port()
        };
        let (allowed_port, blocked_port) = (free_port(), free_port());

        let tempdir = tempfile::TempDir::with_prefix("conclave_testing").unwrap();
        let server_db = tempdir
            .path()
            .join(format!("testing_server_{}.db", uuid::Uuid::new_v4()));
        drop(
            crate::State::new(
                "Testing Server".into(),
                "Description".into(),
                localhost,
                None,
                allowed_port,
                false,
                &server_db,
            )
            .unwrap(),
        );

        let version_reply = |port: u16| async move {
            let mut stream = TcpStream::connect((localhost, port)).await.unwrap();
            ClientToServer::VersionRequest
                .send(&mut stream)
                .await
                .ok()?;
            match ServerToClient::receive(&mut stream).await.ok()? {
                ServerToClient::Version(version) => Some(version),
                ServerToClient::PublicKey(_) => None,
            }
        };

        // A list that doesn't cover the client lets it in...
        let state = crate::State::load(localhost, allowed_port, false, &server_db)
            .unwrap()
            .with_blocked_ips(vec!["10.0.0.0/8".parse().unwrap()]);
        let server = tokio::spawn(async move { state.serve().await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            version_reply(allowed_port).await.is_some(),
            "unblocked client refused"
        );
        server.abort();

        // ...and one that does turns it away before it gets an answer.
        let state = crate::State::load(localhost, blocked_port, false, &server_db)
            .unwrap()
            .with_blocked_ips(vec!["127.0.0.0/8".parse().unwrap()]);
        let server = tokio::spawn(async move { state.serve().await });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(
            version_reply(blocked_port).await.is_none(),
            "blocked client answered"
        );
        server.abort();
    }

    #[test]
    fn mdns_advertisement() {
        conclave_common::init_tracing();

        let tempdir = tempfile::TempDir::with_prefix("conclave_testing").unwrap();
        let server_db = tempdir
            .path()
            .join(format!("testing_server_{}.db", uuid::Uuid::new_v4()));

        let (state, _) = crate::State::new(
            "Testing Server 123".into(),
            "Testing Description my super cool Conclave server!!!!!!!!!!".into(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            Some("myserver.example.com".into()),
            1010,
            true,
            server_db,
        )
        .unwrap();

        let service_info = state.mdns_service_info().unwrap();
        let properties = service_info.get_properties();

        let mut properties_total = 0;
        for property in properties.iter() {
            println!("{property} size:{}", property.to_string().len());
            assert!(!property.to_string().is_empty());
            assert!(property.to_string().len() < 255);
            properties_total += property.to_string().len();
        }
        println!("Total properties size: {properties_total}");

        let dns_record = encode_txt(properties.iter());
        println!("DNS record size: {}", dns_record.len());
        assert!(dns_record.len() < 512);
    }

    /// The advertisement only carries addresses the server listens on.
    #[test]
    fn mdns_advertises_what_the_server_is_bound_to() {
        let tempdir = tempfile::TempDir::with_prefix("conclave_testing").unwrap();
        let advertisement = |ip: IpAddr| {
            let server_db = tempdir
                .path()
                .join(format!("testing_server_{}.db", uuid::Uuid::new_v4()));
            let (state, _) = crate::State::new(
                "Name".into(),
                "Description".into(),
                ip,
                None,
                1010,
                false,
                server_db,
            )
            .unwrap();
            state.mdns_service_info().unwrap()
        };
        // Every address of a family: filled in from the interfaces of that family when registered.
        let v4 = advertisement(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
        assert!(v4.is_addr_auto());
        assert!(v4.get_addresses().is_empty());
        assert!(v4.get_hostname().starts_with("conclave-"));
        assert!(v4.get_hostname().ends_with(".local."));

        assert!(advertisement(IpAddr::V6(Ipv6Addr::UNSPECIFIED)).is_addr_auto());

        // Which interfaces those come from: the server's family, but not loopback.
        let any_v4 = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let any_v6 = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
        let lan_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let lan_v6: IpAddr = "2001:db8::10".parse().unwrap();
        assert!(advertised_on(any_v4, lan_v4, false));
        assert!(!advertised_on(any_v4, lan_v6, false));
        assert!(!advertised_on(any_v4, Ipv4Addr::LOCALHOST.into(), true));
        assert!(advertised_on(any_v6, lan_v6, false));
        assert!(!advertised_on(any_v6, lan_v4, false));
        assert!(!advertised_on(any_v6, Ipv6Addr::LOCALHOST.into(), true));

        // One address: just that one.
        let lan = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10));
        let one = advertisement(lan);
        assert!(!one.is_addr_auto());
        assert_eq!(one.get_addresses().iter().collect::<Vec<_>>(), [&lan]);

        let local = advertisement(IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert!(!local.is_addr_auto());
        assert_eq!(
            local.get_addresses().iter().collect::<Vec<_>>(),
            [&IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
    }

    /// A server takes one address family, the same on every system: `::` doesn't take IPv4, and
    /// `0.0.0.0` doesn't take IPv6.
    #[tokio::test]
    async fn listeners_take_only_their_own_family() {
        let connects = |addr: SocketAddr| async move { TcpStream::connect(addr).await.is_ok() };

        let v6 = bind_tcp((Ipv6Addr::UNSPECIFIED, 0).into()).unwrap();
        let port = v6.local_addr().unwrap().port();
        assert!(connects((Ipv6Addr::LOCALHOST, port).into()).await);
        assert!(!connects((Ipv4Addr::LOCALHOST, port).into()).await);

        let v4 = bind_tcp((Ipv4Addr::UNSPECIFIED, 0).into()).unwrap();
        let port = v4.local_addr().unwrap().port();
        assert!(connects((Ipv4Addr::LOCALHOST, port).into()).await);
        assert!(!connects((Ipv6Addr::LOCALHOST, port).into()).await);

        let voice = bind_udp((Ipv6Addr::UNSPECIFIED, 0).into()).unwrap();
        assert!(voice.local_addr().unwrap().is_ipv6());
    }

    /// The server keeps its ML-DSA key across restarts.
    #[test]
    fn server_key_survives_restart() {
        let tempdir = tempfile::TempDir::with_prefix("conclave_testing").unwrap();
        let server_db = tempdir
            .path()
            .join(format!("testing_server_{}.db", uuid::Uuid::new_v4()));
        let localhost = IpAddr::V4(Ipv4Addr::LOCALHOST);

        let (state, _) = crate::State::new(
            "Testing Server".into(),
            "Description".into(),
            localhost,
            None,
            1012,
            false,
            &server_db,
        )
        .unwrap();
        let first = state.public_key.clone();
        drop(state);

        let reloaded = crate::State::load(localhost, 1012, false, &server_db).unwrap();
        assert_eq!(reloaded.public_key, first);

        assert!(crate::decode_server_key("abcd").is_err());
    }

    #[test]
    fn test_example() {
        const EXAMPLE: &str = include_str!("../server.toml");
        let _example: ServerConfig =
            toml::from_str(EXAMPLE).expect("Example config file failed to parse");
    }
}
