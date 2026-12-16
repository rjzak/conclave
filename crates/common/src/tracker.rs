// SPDX-License-Identifier: Apache-2.0

use crate::crypto::identity::IdentityKey;
use crate::crypto::pqc::{
    EncodedMlDsaSignature, MlDsaPrivateKey, MlDsaSignature, Signer, Verifier,
};

use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};

use anyhow::{anyhow, bail};
use base64::Engine;
use jiff::{SignedDuration, Timestamp};
use semver::Version;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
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
    /// Query the tracker for its key, returning the version of the tracker data with the key.
    ///
    /// This is the first-contact step: the key it returns should be shown to a person
    /// to confirm before it's saved, as SSH does with a new host key. After that, the
    /// saved key is checked against the tracker's signed server lists.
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
    pub key: IdentityKey,
}

/// A tracker's signed server list failed to verify with the key saved for it:
/// its key has changed, or something is impersonating it. Like SSH, we refuse
/// to use it; if the change is expected, remove the tracker and add it again to
/// accept the new key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerKeyChanged {
    /// The tracker's address, `host:port`.
    pub tracker: String,
}

impl std::fmt::Display for TrackerKeyChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "The key of tracker {} has changed, so it may be an impostor. If the change is \
             expected, remove the tracker and add it again.",
            self.tracker
        )
    }
}

impl std::error::Error for TrackerKeyChanged {}

impl TrackerWithKey {
    /// Connect to the tracker and check that it signs with the saved key, by
    /// verifying a [`TrackerProtocol::GetServers`] reply, before anything else
    /// is sent. The returned stream is ready for [`TrackerProtocol::Subscribe`]
    /// or [`TrackerProtocol::AdvertiseServer`].
    ///
    /// # Errors
    ///
    /// Network errors may result. If the signature doesn't verify, the error is
    /// a [`TrackerKeyChanged`] (find it with `downcast_ref`).
    pub async fn connect_verified(&self) -> anyhow::Result<TcpStream> {
        let mut stream = TcpStream::connect(self.as_string()).await?;
        self.get_servers(&mut stream).await?;
        Ok(stream)
    }

    /// Ask for the tracker's server list on `stream` and verify its signature
    /// with the saved key.
    ///
    /// # Errors
    ///
    /// Network errors may result. If the signature doesn't verify, the error is
    /// a [`TrackerKeyChanged`].
    pub async fn get_servers<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
    ) -> anyhow::Result<SignedServerList> {
        TrackerProtocol::GetServers.send(stream).await?;
        let TrackerProtocol::ServersList(list) = TrackerProtocol::receive(stream).await? else {
            bail!("Unexpected response from tracker {}", self.as_string());
        };
        self.check(list)
    }

    /// Verify a server list from this tracker with the saved key.
    ///
    /// # Errors
    ///
    /// A [`TrackerKeyChanged`] if the signature doesn't verify.
    pub fn check(&self, list: SignedServerList) -> anyhow::Result<SignedServerList> {
        if list.verify(&self.key) {
            Ok(list)
        } else {
            Err(TrackerKeyChanged {
                tracker: self.as_string(),
            }
            .into())
        }
    }

    /// SHA-256 fingerprint of the key, in hex, for people to compare. This doesn't mean SHA-256
    /// is used as part of the security implementation, it's to have a shorter hash for humans to
    /// look at.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        hex::encode(Sha256::digest(self.key.as_bytes()))
    }

    /// Returns the public key as a base64 string
    #[inline]
    #[must_use]
    pub fn key_as_str(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(self.key.as_bytes())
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

/// A tracker as stored: host, port, and the key from [`TrackerWithKey::key_as_str`]
impl TryFrom<(String, u16, String)> for TrackerWithKey {
    type Error = anyhow::Error;

    fn try_from((host, port, key): (String, u16, String)) -> anyhow::Result<Self> {
        let key = base64::engine::general_purpose::STANDARD
            .decode(key)
            .map_err(|e| anyhow!("Failed to decode the key of tracker {host}:{port}: {e}"))?;
        let key = IdentityKey::from_bytes(&key)
            .map_err(|e| anyhow!("Invalid key for tracker {host}:{port}: {e}"))?;
        Ok(Self { host, port, key })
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
    pub key: crate::server::ServerKey,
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

/// What a server sends a tracker to advertise itself. Unlike [`Advertise`],
/// which the tracker builds from it for clients, the address is split into its
/// parts so the tracker can check them, such as a public tracker refusing a
/// server at a private address.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct ServerAdvertisement {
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

    /// IP address the server listens on. Unspecified (`0.0.0.0` or `::`) when
    /// it listens on every interface.
    pub ip: IpAddr,

    /// Port the server listens on, the unencrypted one, so the client can get
    /// the server's public key and has a chance to verify it.
    pub port: u16,

    /// Domain name clients should use instead of the IP address, if any.
    pub domain: Option<String>,

    /// Server's public key
    pub key: crate::server::ServerKey,
}

impl ServerAdvertisement {
    /// The address clients reach the server at: the listening IP, or the
    /// address the server connected to the tracker from when it listens on
    /// every interface.
    #[inline]
    #[must_use]
    pub fn effective_ip(&self, peer: IpAddr) -> IpAddr {
        if self.ip.is_unspecified() {
            peer
        } else {
            self.ip
        }
    }

    /// Whether only clients on the server's own network could reach it. With
    /// a domain, clients use the domain, so only names that are local by
    /// definition count; without one, the IP address must be globally
    /// routable.
    #[must_use]
    pub fn is_private(&self, peer: IpAddr) -> bool {
        match &self.domain {
            Some(domain) => {
                let domain = domain.trim_end_matches('.').to_ascii_lowercase();
                domain == "localhost"
                    || [".localhost", ".local", ".lan", ".home.arpa", ".internal"]
                        .iter()
                        .any(|suffix| domain.ends_with(suffix))
                    || domain
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| !is_global(ip))
            }
            None => !is_global(self.effective_ip(peer)),
        }
    }

    /// The listing clients receive, with the address joined into a URL.
    #[must_use]
    pub fn to_advertise(&self, peer: IpAddr) -> Advertise {
        let url = match &self.domain {
            Some(domain) => format!("{}{domain}:{}", crate::URL_PROTOCOL, self.port),
            None => format!(
                "{}{}",
                crate::URL_PROTOCOL,
                SocketAddr::new(self.effective_ip(peer), self.port)
            ),
        };
        Advertise {
            name: self.name.clone(),
            description: self.description.clone(),
            version: self.version.clone(),
            anonymous: self.anonymous,
            users_connected: self.users_connected,
            max_users: self.max_users,
            started: self.started,
            url,
            key: self.key.clone(),
        }
    }
}

/// Whether an address is reachable from the internet at large. A stand-in for
/// the unstable [`IpAddr::is_global`].
#[must_use]
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_broadcast()
                || ip.is_documentation()
                || ip.is_multicast()
                || a == 0 // "this network"
                || (a == 100 && (64..128).contains(&b)) // shared (carrier-grade NAT)
                || (a == 192 && b == 0 && ip.octets()[2] == 0) // IETF protocol assignments
                || (a == 198 && (b == 18 || b == 19)) // benchmarking
                || a >= 240) // reserved
        }
        IpAddr::V6(ip) => {
            if let Some(v4) = ip.to_ipv4_mapped() {
                return is_global(IpAddr::V4(v4));
            }
            let first = ip.segments()[0];
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unique_local()
                || ip.is_unicast_link_local()
                || (first == 0x2001 && ip.segments()[1] == 0x0db8)) // documentation
        }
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
        serialize_with = "crate::crypto::serde::serialize_mldsa_signature",
        deserialize_with = "crate::crypto::serde::deserialize_mldsa_signature"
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
    pub fn verify(&self, public_key: &IdentityKey) -> bool {
        public_key
            .verifying_key()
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
#[derive(Debug, Deserialize, Serialize)]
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
    AdvertiseServer(ServerAdvertisement),

    /// List of servers response
    ServersList(SignedServerList),

    /// Tracker's public key
    TrackerKey(IdentityKey),

    /// Tracker's response when it won't list a private server when it's for public clients
    TrackerWontListPrivateServer,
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

#[cfg(test)]
mod tests {
    use super::{SignedServerList, TrackerKeyChanged, TrackerProtocol, TrackerWithKey};
    use crate::crypto::identity::IdentityKey;
    use crate::crypto::pqc::{Generate, Keypair, MlDsaPrivateKey};

    use semver::Version;

    fn tracker(key: &MlDsaPrivateKey) -> TrackerWithKey {
        TrackerWithKey {
            host: "tracker.example".into(),
            port: 9321,
            key: IdentityKey::from(&key.verifying_key()),
        }
    }

    /// A tracker answering `GetServers` over an in-memory pipe, the way the real
    /// tracker does.
    async fn answer_one(key: MlDsaPrivateKey, mut stream: tokio::io::DuplexStream) {
        let TrackerProtocol::GetServers = TrackerProtocol::receive(&mut stream).await.unwrap()
        else {
            panic!("expected GetServers");
        };
        let list = SignedServerList::new(Vec::new(), Version::new(0, 0, 1), &key);
        TrackerProtocol::ServersList(list)
            .send(&mut stream)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_list_signed_with_another_key_means_the_key_changed() {
        let real = MlDsaPrivateKey::generate();
        let impostor = MlDsaPrivateKey::generate();

        let (mut ours, theirs) = tokio::io::duplex(16 * 1024);
        let answering = tokio::spawn(answer_one(real.clone(), theirs));
        assert!(tracker(&real).get_servers(&mut ours).await.is_ok());
        answering.await.unwrap();

        let (mut ours, theirs) = tokio::io::duplex(16 * 1024);
        let answering = tokio::spawn(answer_one(impostor, theirs));
        let error = tracker(&real).get_servers(&mut ours).await.unwrap_err();
        assert_eq!(
            error.downcast_ref::<TrackerKeyChanged>(),
            Some(&TrackerKeyChanged {
                tracker: "tracker.example:9321".into()
            })
        );
        answering.await.unwrap();
    }

    /// The server keeps its trackers as `(host, port, key)` rows, and gets the same tracker back,
    /// or an error rather than a panic for a key that doesn't decode.
    #[test]
    fn a_stored_tracker_round_trips() {
        let saved = tracker(&MlDsaPrivateKey::generate());
        let row = (saved.host.clone(), saved.port, saved.key_as_str());
        let loaded = TrackerWithKey::try_from(row).unwrap();
        assert_eq!(loaded.key, saved.key);
        assert_eq!(loaded.as_string(), "tracker.example:9321");

        assert!(TrackerWithKey::try_from(("t".into(), 1, "not base64!".into())).is_err());
        assert!(TrackerWithKey::try_from(("t".into(), 1, "AAAA".into())).is_err());
    }

    fn advertisement(ip: &str, domain: Option<&str>) -> super::ServerAdvertisement {
        let (_, key) = crate::net::tcp::random_keypair();
        super::ServerAdvertisement {
            name: "Server".into(),
            description: String::new(),
            version: Version::new(0, 0, 1),
            anonymous: false,
            users_connected: 0,
            max_users: 10,
            started: jiff::Timestamp::now(),
            ip: ip.parse().unwrap(),
            port: 9000,
            domain: domain.map(Into::into),
            key: (&key).into(),
        }
    }

    #[test]
    fn private_addresses_are_not_global() {
        for ip in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.10",
            "192.168.200.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "::1",
            "::",
            "fd00::1",
            "fe80::1",
            "::ffff:192.168.1.1",
        ] {
            assert!(!super::is_global(ip.parse().unwrap()), "{ip} is global");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "100.128.0.1", "2606:4700::1111"] {
            assert!(super::is_global(ip.parse().unwrap()), "{ip} isn't global");
        }
    }

    #[test]
    fn a_server_is_private_by_its_domain_or_else_its_address() {
        let public_peer = "203.0.113.9".parse().unwrap();
        let private_peer = "192.168.1.5".parse().unwrap();

        assert!(advertisement("192.168.1.5", None).is_private(public_peer));
        assert!(!advertisement("8.8.8.8", None).is_private(private_peer));
        // Listening on every interface: the address it connected from decides.
        assert!(advertisement("0.0.0.0", None).is_private(private_peer));
        assert!(!advertisement("0.0.0.0", None).is_private("8.8.4.4".parse().unwrap()));
        assert!(advertisement("::", None).is_private("fd00::5".parse().unwrap()));
        assert!(!advertisement("::", None).is_private("2606:4700::1111".parse().unwrap()));
        // Clients use the domain, wherever the server listens.
        assert!(!advertisement("10.0.0.2", Some("chat.example.com")).is_private(private_peer));
        assert!(advertisement("8.8.8.8", Some("localhost")).is_private(public_peer));
        assert!(advertisement("8.8.8.8", Some("server.local")).is_private(public_peer));
        assert!(advertisement("8.8.8.8", Some("10.0.0.2")).is_private(public_peer));
    }

    #[test]
    fn the_listing_joins_the_address_into_a_url() {
        let peer = "8.8.4.4".parse().unwrap();
        let url = |ip, domain| advertisement(ip, domain).to_advertise(peer).url;
        assert_eq!(url("8.8.8.8", None), "conclave://8.8.8.8:9000");
        assert_eq!(url("0.0.0.0", None), "conclave://8.8.4.4:9000");
        let v6_peer = "2606:4700::1111".parse().unwrap();
        assert_eq!(
            advertisement("::", None).to_advertise(v6_peer).url,
            "conclave://[2606:4700::1111]:9000"
        );
        assert_eq!(
            url("2606:4700::1111", None),
            "conclave://[2606:4700::1111]:9000"
        );
        assert_eq!(
            url("10.0.0.2", Some("chat.example.com")),
            "conclave://chat.example.com:9000"
        );
    }
}
