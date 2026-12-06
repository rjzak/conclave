// SPDX-License-Identifier: Apache-2.0

//! A local Unix socket through which a second `conclave-server` process (the
//! `admin` subcommand) asks the running server to perform admin actions, such as
//! sending a broadcast, without logging in over the network.
//!
//! The socket sits next to the database (`conclave.sock`). Access is controlled
//! by the operating system: the socket is mode `0600`, and each connecting
//! process must run as the same user as the server, or as root.
//!
//! Each connection carries one request and one response, each framed as a
//! big-endian `u32` length followed by postcard bytes.

use crate::State;

use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use jiff::Timestamp;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tracing::{error, info, warn};

/// Largest frame either side accepts. Requests are small, so this only stops a
/// confused peer from making us allocate a lot.
const MAX_FRAME: u32 = 64 * 1024;

/// How long a peer has to send its request or read the response.
const IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Request to a server via IPC
#[derive(Debug, Deserialize, Serialize)]
pub enum IpcRequest {
    /// Send a broadcast to connected users
    SendBroadcast(String),

    /// Request the number of users currently connected
    GetNumberOfConnectedUsers,

    /// Disallow anonymous connections
    DisableAnonymous,

    /// Allow anonymous connections
    EnableAnonymous,

    /// List trackers in use
    ListTrackers,
}

/// Response from a server as an IPC message
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum IpcResponse {
    /// Confirmation that the broadcast request was received and a broadcast was sent
    BroadcastSent,

    /// Number of connected users
    ConnectedUsers(usize),

    /// Trackers used by the server
    TrackersList(Vec<String>),

    /// Indicating that a request which didn't request information has been completed
    OtherActionCompleted,

    /// An error message
    Error(String),
}

/// Longest socket path the OS accepts, in bytes (`sun_path` less its NUL).
#[cfg(any(target_os = "linux", target_os = "android"))]
const MAX_SOCKET_PATH: usize = 107;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
const MAX_SOCKET_PATH: usize = 103;

/// Explain an over-long socket path instead of the OS's cryptic error.
fn check_path_length(path: &Path) -> Result<()> {
    let len = path.as_os_str().len();
    ensure!(
        len <= MAX_SOCKET_PATH,
        "The IPC socket path {} is {len} bytes, but Unix sockets allow at most \
         {MAX_SOCKET_PATH}; move the database to a shorter path",
        path.display()
    );
    Ok(())
}

/// File name of the IPC socket within the server's config directory.
const SOCKET_NAME: &str = "conclave.sock";

/// The IPC socket path for a server whose database is in `config_directory`.
#[must_use]
pub fn socket_path<P: AsRef<Path>>(config_directory: P) -> PathBuf {
    config_directory.as_ref().join(SOCKET_NAME)
}

/// Listens on the local socket and performs requests against the server.
///
/// It owns a clone of the [`State`] (cheap: its fields are shared) because it
/// runs in its own task. Dropping it removes the socket file.
pub struct IpcListener {
    state: State,
    listener: UnixListener,
    path: PathBuf,
    /// The user the server runs as; only it (and root) may send requests.
    owner: u32,
}

impl IpcListener {
    /// Create the socket at `path`.
    ///
    /// A socket left behind by a server that crashed is replaced.
    ///
    /// # Errors
    ///
    /// Returns an error if another server is already listening at `path`, if
    /// `path` exists and isn't a socket, or if the socket can't be created
    /// (for example, the path is too long for a Unix socket).
    pub fn bind(state: State, path: PathBuf) -> Result<Self> {
        check_path_length(&path)?;
        if let Ok(meta) = std::fs::symlink_metadata(&path) {
            ensure!(
                meta.file_type().is_socket(),
                "{} exists and is not a socket",
                path.display()
            );
            if std::os::unix::net::UnixStream::connect(&path).is_ok() {
                bail!("Another server is already running at {}", path.display());
            }
            warn!("Removing stale IPC socket {}", path.display());
            std::fs::remove_file(&path)?;
        }

        let listener = UnixListener::bind(&path)
            .with_context(|| format!("Failed to create IPC socket {}", path.display()))?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
        let owner = std::fs::metadata(&path)?.uid();
        info!("Listening for local admin requests on {}", path.display());
        Ok(Self {
            state,
            listener,
            path,
            owner,
        })
    }

    /// Accept and handle requests until the listener fails.
    ///
    /// # Errors
    ///
    /// Returns an error if accepting a connection fails.
    pub async fn run(self) -> Result<()> {
        loop {
            let (stream, _) = self.listener.accept().await?;
            let uid = match stream.peer_cred() {
                Ok(cred) => cred.uid(),
                // Usually a process that already hung up, such as another server
                // checking whether this one is alive (see `bind`).
                Err(_) => continue,
            };
            if uid != self.owner && uid != 0 {
                warn!("IPC: refused a request from user id {uid}");
                continue;
            }
            let state = self.state.clone();
            tokio::spawn(async move {
                if let Err(e) = handle(&state, stream).await {
                    error!("IPC request failed: {e}");
                }
            });
        }
    }
}

impl Drop for IpcListener {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

async fn handle(state: &State, mut stream: UnixStream) -> Result<()> {
    let request: IpcRequest = tokio::time::timeout(IO_TIMEOUT, read_frame(&mut stream)).await??;
    let response = match request {
        IpcRequest::SendBroadcast(message) => {
            match state.send_broadcast(message, Timestamp::now(), true).await {
                Ok(()) => IpcResponse::BroadcastSent,
                Err(e) => IpcResponse::Error(e.to_string()),
            }
        }
        IpcRequest::GetNumberOfConnectedUsers => {
            IpcResponse::ConnectedUsers(state.connections.read().await.len())
        }
        IpcRequest::ListTrackers => {
            let trackers = state
                .list_trackers()
                .await
                .iter()
                .map(|t| format!("{}:{}", t.host, t.port))
                .collect();
            IpcResponse::TrackersList(trackers)
        }
        IpcRequest::DisableAnonymous => {
            if let Err(e) = state.anonymous_clients_enabled(false).await {
                IpcResponse::Error(e.to_string())
            } else {
                IpcResponse::OtherActionCompleted
            }
        }
        IpcRequest::EnableAnonymous => {
            if let Err(e) = state.anonymous_clients_enabled(true).await {
                IpcResponse::Error(e.to_string())
            } else {
                IpcResponse::OtherActionCompleted
            }
        }
    };
    tokio::time::timeout(IO_TIMEOUT, write_frame(&mut stream, &response)).await??;
    Ok(())
}

/// That which sends the message: the client side, used by the `admin` subcommand.
pub struct LocalInstanceIpcSender {
    stream: UnixStream,
}

impl LocalInstanceIpcSender {
    /// Connect to the server listening at `path`.
    ///
    /// # Errors
    ///
    /// Returns an error if no server is listening there, or we lack permission.
    pub async fn connect(path: &Path) -> Result<Self> {
        check_path_length(path)?;
        let stream = UnixStream::connect(path).await.with_context(|| {
            format!(
                "Couldn't reach a running server at {} (is it running, and are you its user?)",
                path.display()
            )
        })?;
        Ok(Self { stream })
    }

    /// Send one request and wait for the server's response.
    ///
    /// # Errors
    ///
    /// Returns an error if the connection fails or the server closes it without answering.
    pub async fn request(mut self, request: &IpcRequest) -> Result<IpcResponse> {
        tokio::time::timeout(IO_TIMEOUT, async {
            write_frame(&mut self.stream, request).await?;
            read_frame(&mut self.stream).await
        })
        .await?
    }
}

async fn write_frame<W: AsyncWrite + Unpin, T: Serialize>(writer: &mut W, value: &T) -> Result<()> {
    let bytes = postcard::to_allocvec(value)?;
    let len = u32::try_from(bytes.len())?;
    ensure!(len <= MAX_FRAME, "IPC message too large");
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

async fn read_frame<R: AsyncRead + Unpin, T: DeserializeOwned>(reader: &mut R) -> Result<T> {
    let len = reader.read_u32().await?;
    ensure!(len <= MAX_FRAME, "IPC message too large");
    let mut bytes = vec![0; len as usize];
    reader.read_exact(&mut bytes).await?;
    Ok(postcard::from_bytes(&bytes)?)
}
