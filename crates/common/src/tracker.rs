// SPDX-License-Identifier: Apache-2.0

use crate::pqc::{
    EncodedMlDsaPublicKey, EncodedMlDsaSignature, MlDsaPrivateKey, MlDsaPublicKey, MlDsaSignature,
    Signer, Verifier,
};

use std::hash::{Hash, Hasher};
use std::net::IpAddr;

use anyhow::{anyhow, bail};
use base64::Engine;
use ed25519_dalek::VerifyingKey;
use jiff::{SignedDuration, Timestamp};
use semver::Version;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// Tracker information
#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub struct Tracker {
    /// Tracker host (domain or IP)
    pub host: String,

    /// Tracker port
    pub port: u16,
}

impl Tracker {
    /// Query the tracker for its key, returning the version of the tracker data with the key
    ///
    /// # Errors
    ///
    /// Network errors may result
    pub async fn as_with_key(&self) -> anyhow::Result<TrackerWithKey> {
        let mut stream = TcpStream::connect(format!("{}:{}", self.host, self.port)).await?;

        TrackerProtocol::KeyRequest.send(&mut stream).await?;

        let TrackerProtocol::TrackerKey(tracker_key) =
            TrackerProtocol::receive(&mut stream).await?
        else {
            bail!(
                "Unexpected response from tracker {}:{}",
                self.host,
                self.port
            );
        };

        Ok(TrackerWithKey {
            host: self.host.clone(),
            port: self.port,
            key: tracker_key,
        })
    }

    /// String representation of the tracker, useful for making connections or displaying
    #[inline]
    #[must_use]
    pub fn as_string(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

impl From<(String, u16)> for Tracker {
    fn from((host, port): (String, u16)) -> Self {
        Self { host, port }
    }
}

impl From<(&str, u16)> for Tracker {
    fn from((host, port): (&str, u16)) -> Self {
        Self {
            host: host.to_string(),
            port,
        }
    }
}

impl From<(IpAddr, u16)> for Tracker {
    fn from((ip, port): (IpAddr, u16)) -> Self {
        Self {
            host: ip.to_string(),
            port,
        }
    }
}

/// Tracker listing entry
#[derive(Clone, Deserialize, Serialize)]
pub struct TrackerWithKey {
    /// Tracker host (domain or IP)
    pub host: String,

    /// Port of the tracker
    pub port: u16,

    /// Tracker's public key
    #[serde(
        serialize_with = "crate::serde::serialize_mldsa_public_key",
        deserialize_with = "crate::serde::deserialize_mldsa_public_key"
    )]
    pub key: MlDsaPublicKey,
}

impl TrackerWithKey {
    /// Returns the public key in its encoded form
    #[inline]
    #[must_use]
    pub fn key_bytes(&self) -> EncodedMlDsaPublicKey {
        self.key.encode()
    }

    /// Returns the public key as a base64 string
    #[inline]
    #[must_use]
    pub fn key_as_str(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.key_bytes())
    }

    /// String representation of the tracker's address, useful for making
    /// connections or displaying.
    #[inline]
    #[must_use]
    pub fn as_string(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

impl std::fmt::Debug for TrackerWithKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackerWithKey")
            .field("server", &self.host)
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl From<(String, u16, String)> for TrackerWithKey {
    /// # Panics
    ///
    /// This will panic if the key isn't proper base64 of if the decoded bytes aren't a valid public key.
    fn from((host, port, key): (String, u16, String)) -> Self {
        let key = match base64::engine::general_purpose::STANDARD.decode(key) {
            Ok(key) => key,
            Err(e) => panic!("Failed to decode base64 key for tracker {host}:{port}: {e}"),
        };
        let key = match EncodedMlDsaPublicKey::try_from(key.as_slice()) {
            Ok(key) => MlDsaPublicKey::decode(&key),
            Err(e) => panic!("Failed to public key bytes for tracker {host}:{port}: {e}"),
        };
        Self { host, port, key }
    }
}

impl PartialEq<Tracker> for TrackerWithKey {
    fn eq(&self, other: &Tracker) -> bool {
        self.host == other.host && self.port == other.port
    }
}

impl PartialEq<TrackerWithKey> for Tracker {
    fn eq(&self, other: &TrackerWithKey) -> bool {
        self.host == other.host && self.port == other.port
    }
}

impl Eq for TrackerWithKey {}

impl PartialEq for TrackerWithKey {
    fn eq(&self, other: &Self) -> bool {
        self.host == other.host && self.port == other.port
    }
}

impl std::hash::Hash for TrackerWithKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.host.hash(state);
        self.port.hash(state);
    }
}

/// Tracker advertisement
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct Advertise {
    /// Name of the server
    pub name: String,

    /// Description of the server
    pub description: String,

    /// Version of Conclave running the server
    pub version: Version,

    /// Whether the server allows guest users
    pub anonymous: bool,

    /// Number of users currently connected to the server
    pub users_connected: u16,

    /// Maximum number of users allowed on the server
    pub max_users: u16,

    /// When the server started so the client may calculate uptime.
    #[serde(with = "jiff::fmt::serde::timestamp::second::required")]
    pub started: Timestamp,

    /// URL of the server as advertised using the unencrypted port so the client can get
    /// the server's public key and has a chance to verify it.
    pub url: String,

    /// Server's public key
    pub key: VerifyingKey,
}

impl Advertise {
    /// How long the server has been running, as of now. Clamped at zero, since
    /// a clock difference between the server and the reader can otherwise put
    /// the start time in the future.
    #[inline]
    #[must_use]
    pub fn uptime(&self) -> SignedDuration {
        (Timestamp::now() - self.started).max(SignedDuration::ZERO)
    }

    /// Serialize with Postcard.
    ///
    /// # Panics
    ///
    /// A panic should be impossible.
    #[inline]
    #[must_use]
    #[track_caller]
    pub fn to_vec(&self) -> Vec<u8> {
        postcard::to_stdvec(&self).expect("`Advertise` failed to serialize")
    }

    /// Deserialize with Postcard.
    ///
    /// # Errors
    ///
    /// Postcard error is the data isn't valid or complete.
    #[inline]
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, postcard::Error> {
        postcard::from_bytes(bytes)
    }

    /// Serialize a list of servers with Postcard.
    ///
    /// # Panics
    ///
    /// A panic should be impossible.
    #[inline]
    #[must_use]
    #[track_caller]
    pub fn servers_to_vec(servers: &[Advertise]) -> Vec<u8> {
        postcard::to_stdvec(servers).expect("`Advertise` failed to serialize")
    }
}

impl Hash for Advertise {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // Only some fields should be considered for hashing, so that small changes do trigger
        // a replacement in the tracker's hashmap
        self.name.hash(state);
        self.version.hash(state);
        self.url.hash(state);
        self.key.hash(state);
    }
}

/// Signed list of servers known to the tracker
#[derive(Clone, Deserialize, Serialize)]
pub struct SignedServerList {
    /// List of servers known to the tracker
    pub servers: Vec<Advertise>,

    /// Tracker version
    pub version: Version,

    /// Tracker's detached signature over the list
    #[serde(
        serialize_with = "crate::serde::serialize_mldsa_signature",
        deserialize_with = "crate::serde::deserialize_mldsa_signature"
    )]
    pub signature: MlDsaSignature,
}

impl SignedServerList {
    /// Create a signed server list
    #[inline]
    #[must_use]
    pub fn new(servers: Vec<Advertise>, version: Version, private_key: &MlDsaPrivateKey) -> Self {
        let signature = private_key.sign(&Self::signed_bytes(&servers, &version));

        Self {
            servers,
            version,
            signature,
        }
    }

    /// Get the raw signature bytes
    #[inline]
    #[must_use]
    pub fn signature_bytes(&self) -> EncodedMlDsaSignature {
        self.signature.encode()
    }

    /// Verify the server list given the public key
    #[inline]
    #[must_use]
    pub fn verify(&self, public_key: &MlDsaPublicKey) -> bool {
        public_key
            .verify(
                &Self::signed_bytes(&self.servers, &self.version),
                &self.signature,
            )
            .is_ok()
    }

    /// The bytes covered by the signature: the server listing followed by the tracker version.
    fn signed_bytes(servers: &[Advertise], version: &Version) -> Vec<u8> {
        let mut bytes = Advertise::servers_to_vec(servers);
        bytes.extend(version.to_string().as_bytes());
        bytes
    }
}

impl std::fmt::Debug for SignedServerList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedServerList")
            .field("servers", &self.servers)
            .field("version", &self.version)
            .field("signature", &self.signature_bytes())
            .finish()
    }
}

/// Tracker protocol messages
#[allow(clippy::large_enum_variant)]
#[derive(Deserialize, Serialize)]
pub enum TrackerProtocol {
    /// When the client wants to get a list of servers once.
    GetServers,

    /// When the client wants a continuously updated list of servers: the tracker
    /// replies with the current [`SignedServerList`] immediately and then pushes
    /// a new one every time the set of advertised servers changes, for as long as
    /// the connection stays open.
    Subscribe,

    /// When the client wants to get a tracker's public key
    KeyRequest,

    /// When the server wishes to advertise itself
    AdvertiseServer(Advertise),

    /// List of servers response
    ServersList(SignedServerList),

    /// Tracker's public key
    TrackerKey(
        #[serde(
            serialize_with = "crate::serde::serialize_mldsa_public_key_bytes",
            deserialize_with = "crate::serde::deserialize_mldsa_public_key_bytes"
        )]
        MlDsaPublicKey,
    ),
}

impl std::fmt::Debug for TrackerProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TrackerProtocol::GetServers => f.write_str("TrackerProtocol::GetServers"),
            TrackerProtocol::Subscribe => f.write_str("TrackerProtocol::Subscribe"),
            TrackerProtocol::KeyRequest => f.write_str("TrackerProtocol::KeyRequest"),
            TrackerProtocol::AdvertiseServer(server) => f
                .debug_struct("TrackerProtocol::AdvertiseServer")
                .field("server", server)
                .finish(),
            TrackerProtocol::ServersList(list) => f
                .debug_struct("TrackerProtocol::ServersList")
                .field("list", list)
                .finish(),
            TrackerProtocol::TrackerKey(key) => f
                .debug_struct("TrackerProtocol::TrackerKey")
                .field("key", &hex::encode(key.encode()))
                .finish(),
        }
    }
}

impl TrackerProtocol {
    /// Send the message over a stream (or a write half of one).
    ///
    /// # Errors
    ///
    /// Networking errors are possible
    #[inline]
    pub async fn send<W: AsyncWrite + Unpin>(&self, stream: &mut W) -> anyhow::Result<()> {
        let bytes = postcard::to_stdvec(&self)?;
        stream.write_u32(u32::try_from(bytes.len())?).await?;
        stream.write_all(&bytes).await?;
        stream.flush().await?;

        Ok(())
    }

    /// Receive a message from a stream (or a read half of one).
    ///
    /// # Errors
    ///
    /// Networking errors are possible
    #[inline]
    pub async fn receive<R: AsyncRead + Unpin>(stream: &mut R) -> anyhow::Result<Self> {
        let len = stream.read_u32().await?;
        let mut bytes = vec![0u8; len as usize];
        stream.read_exact(&mut bytes).await?;

        postcard::from_bytes(&bytes).map_err(|e| anyhow!("Failed to deserialize message: {e}"))
    }
}
