// SPDX-License-Identifier: Apache-2.0

//! Encrypted datagrams for real-time media.
//!
//! Voice and video shouldn't use TCP [`EncryptedStream`](crate::net::EncryptedStream) as one lost
//! segment stalls every packet behind it. This module carries media over UDP instead,
//! encrypted much like the stream is, but without a handshake of its own. The trust comes from
//! the TCP session that already exists:
//!
//! 1. The server creates a [`UdpTicket`] (a random session ID and secret) when a client joins a
//!    call, registers it with its [`DatagramListener`], and sends it to the client over the
//!    already-authenticated, encrypted TCP stream.
//! 2. The client hands the ticket to [`EncryptedDatagram::connect`].
//!
//! Only the two ends of that TCP session ever see the secret, so a packet that decrypts came from
//! one of them. Issue a fresh ticket per call join, so keys from one call never work in another.
//!
//! Each packet is `version || session id || counter || ciphertext+tag`, with the header as
//! associated data. Differences from the TCP stream, all forced by UDP losing and reordering
//! packets:
//!
//! - The nonce is the packet counter rather than random, and it travels in the header. A replay
//!   window drops duplicates and packets too old to matter.
//! - Rekeying follows the same HKDF ratchet, but the key generation (epoch) is worked out from
//!   the counter, so a receiver that missed packets can catch up, and the previous epoch's key is
//!   kept for a little while for late arrivals.
//! - Packets that fail to parse or decrypt are dropped silently. Returning an error would let
//!   anyone who can send a UDP packet tear down the receive loop. Only socket errors are returned.
//! - The server learns (and follows) a client's address from its newest authenticated packet, so
//!   a client changing networks mid-call keeps working, and the server never answers
//!   unauthenticated traffic.
//!
//! The server can't send to a client until it has heard from it, so [`EncryptedDatagram::connect`]
//! sends a keepalive straight away. Clients should keep calling
//! [`EncryptedDatagram::keepalive`] every 15–25 seconds when not otherwise sending, so home
//! routers keep the NAT mapping open. Keepalives are never returned from `recv`.

use super::{DEFAULT_REKEY_INTERVAL, VERSION};

use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anyhow::{Result, anyhow, bail};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use tokio::net::{ToSocketAddrs, UdpSocket};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Length of a [`SessionId`] in bytes
const SESSION_ID_LEN: usize = 8;

/// Length of the cleartext (but authenticated) header: version, session ID, counter
pub const HEADER_LEN: usize = 1 + SESSION_ID_LEN + 8;

/// Length of the Poly1305 authentication tag
const TAG_LEN: usize = 16;

/// Bytes added to every payload: the header and the authentication tag
pub const OVERHEAD: usize = HEADER_LEN + TAG_LEN;

/// Largest packet sent or accepted. 1200 bytes fits inside the path MTU of practically every
/// network (QUIC makes the same assumption), so packets are never IP-fragmented.
pub const MAX_PACKET_SIZE: usize = 1200;

/// Largest payload one packet can carry
pub const MAX_PAYLOAD_SIZE: usize = MAX_PACKET_SIZE - OVERHEAD;

/// HKDF info for the client → server key
const CLIENT_TO_SERVER_INFO: &[u8] = b"conclave-udp-client-to-server";

/// HKDF info for the server → client key
const SERVER_TO_CLIENT_INFO: &[u8] = b"conclave-udp-server-to-client";

/// HKDF info for rekeying
const REKEY_INFO: &[u8] = b"conclave-udp-rekey";

/// How many epochs a receiver will ratchet forward in one go. Bounds the work a forged packet with
/// a huge counter can cause before it fails authentication.
const MAX_EPOCH_SKIP: u64 = 64;

/// How far behind the newest packet a packet may arrive and still be accepted, in packets
const REPLAY_WINDOW: u64 = u128::BITS as u64;

/// Identifies one client's media session to the server. Sent in the clear in every packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SessionId([u8; SESSION_ID_LEN]);

impl SessionId {
    /// The raw bytes of the session ID
    #[inline]
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; SESSION_ID_LEN] {
        &self.0
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Everything both ends need to set up an encrypted datagram session. The server generates it,
/// registers it with [`DatagramListener::register`], and sends it to the client over the
/// encrypted TCP stream, never any other way.
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct UdpTicket {
    #[zeroize(skip)]
    session: SessionId,
    secret: [u8; 32],
}

impl UdpTicket {
    /// Create a new ticket with a random session ID and secret
    #[must_use]
    pub fn generate() -> Self {
        Self {
            session: SessionId(Generate::generate()),
            secret: Generate::generate(),
        }
    }

    /// The session this ticket is for
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session
    }

    /// Derive the key for one direction, salted with the session ID
    fn key(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha384>::new(Some(&self.session.0), &self.secret);
        let mut key = Zeroizing::new([0u8; 32]);
        hk.expand(info, key.as_mut()).unwrap();
        key
    }
}

impl std::fmt::Debug for UdpTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpTicket")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

/// Advance a key one epoch
fn ratchet(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha384>::new(None, key);
    let mut new_key = Zeroizing::new([0u8; 32]);
    hk.expand(REKEY_INFO, new_key.as_mut()).unwrap();
    new_key
}

/// The 96-bit nonce for a packet counter. Unique per key because each direction has its own key
/// and the counter never repeats.
fn nonce(counter: u64) -> Nonce {
    let mut bytes = [0u8; 12];
    bytes[4..].copy_from_slice(&counter.to_be_bytes());
    bytes.into()
}

/// The parsed cleartext header of a packet
struct Header {
    session: SessionId,
    counter: u64,
}

impl Header {
    fn encode(session: SessionId, counter: u64) -> [u8; HEADER_LEN] {
        let mut header = [0u8; HEADER_LEN];
        header[0] = VERSION;
        header[1..=SESSION_ID_LEN].copy_from_slice(&session.0);
        header[1 + SESSION_ID_LEN..].copy_from_slice(&counter.to_be_bytes());
        header
    }

    /// Parse a packet's header, or `None` if the packet can't be one of ours
    fn parse(packet: &[u8]) -> Option<Self> {
        if packet.len() < OVERHEAD || packet.len() > MAX_PACKET_SIZE || packet[0] != VERSION {
            return None;
        }
        let session = SessionId(packet[1..=SESSION_ID_LEN].try_into().ok()?);
        let counter = u64::from_be_bytes(packet[1 + SESSION_ID_LEN..HEADER_LEN].try_into().ok()?);
        Some(Self { session, counter })
    }
}

/// Sending-direction crypto state.
#[derive(ZeroizeOnDrop)]
struct SendCrypto<const REKEY_INTERVAL: u16> {
    /// ChaCha20-Poly1305 cipher for the current epoch
    cipher: ChaCha20Poly1305,

    /// Copy of the key bytes used for rekeying
    key: [u8; 32],

    /// Key generation; always `counter / REKEY_INTERVAL` once a packet is sealed
    epoch: u64,

    /// Counter of the next packet, also its nonce
    counter: u64,
}

impl<const REKEY_INTERVAL: u16> SendCrypto<REKEY_INTERVAL> {
    fn new(key: &[u8; 32]) -> Self {
        const { assert!(REKEY_INTERVAL > 0, "the rekey interval must be at least 1") };
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            key: *key,
            epoch: 0,
            counter: 0,
        }
    }

    /// Encrypt a payload into a complete packet
    fn seal(&mut self, session: SessionId, data: &[u8]) -> Result<Vec<u8>> {
        if data.len() > MAX_PAYLOAD_SIZE {
            bail!(
                "Datagram payload of {} bytes exceeds the maximum of {MAX_PAYLOAD_SIZE}",
                data.len()
            );
        }
        let counter = self.counter;
        if counter == u64::MAX {
            bail!("Datagram counter exhausted");
        }

        let epoch = counter / u64::from(REKEY_INTERVAL);
        if epoch != self.epoch {
            while self.epoch < epoch {
                self.key = *ratchet(&self.key);
                self.epoch += 1;
            }
            self.cipher = ChaCha20Poly1305::new((&self.key).into());
        }

        let header = Header::encode(session, counter);
        let encrypted = self
            .cipher
            .encrypt(
                &nonce(counter),
                Payload {
                    msg: data,
                    aad: &header,
                },
            )
            .map_err(|e| anyhow!("Encryption failed: {e}"))?;

        let mut packet = Vec::with_capacity(HEADER_LEN + encrypted.len());
        packet.extend_from_slice(&header);
        packet.extend_from_slice(&encrypted);

        self.counter += 1;
        Ok(packet)
    }
}

/// Which recent packet counters have been seen, to drop duplicates and replays
#[derive(Default)]
struct ReplayWindow {
    /// One past the highest counter accepted; 0 when nothing has been accepted
    next: u64,

    /// Bit `i` set means counter `next - 1 - i` was accepted
    seen: u128,
}

impl ReplayWindow {
    /// Whether a packet with this counter could still be accepted
    fn check(&self, counter: u64) -> bool {
        if counter >= self.next {
            return true;
        }
        let age = self.next - 1 - counter;
        age < REPLAY_WINDOW && self.seen & (1 << age) == 0
    }

    /// Record an authenticated packet. Returns whether it is the newest seen so far.
    fn commit(&mut self, counter: u64) -> bool {
        if counter >= self.next {
            let shift = counter + 1 - self.next;
            self.seen = u32::try_from(shift)
                .ok()
                .and_then(|shift| self.seen.checked_shl(shift))
                .unwrap_or(0)
                | 1;
            self.next = counter + 1;
            true
        } else {
            self.seen |= 1 << (self.next - 1 - counter);
            false
        }
    }
}

/// Receiving-direction crypto state.
#[derive(ZeroizeOnDrop)]
struct RecvCrypto<const REKEY_INTERVAL: u16> {
    /// ChaCha20-Poly1305 cipher for the current epoch
    cipher: ChaCha20Poly1305,

    /// Copy of the key bytes used for rekeying
    key: [u8; 32],

    /// Key generation of `cipher`
    epoch: u64,

    /// Cipher for the epoch before `epoch`, for packets that arrive late across a rekey
    #[zeroize(skip)]
    previous: Option<ChaCha20Poly1305>,

    #[zeroize(skip)]
    window: ReplayWindow,
}

impl<const REKEY_INTERVAL: u16> RecvCrypto<REKEY_INTERVAL> {
    fn new(key: &[u8; 32]) -> Self {
        const { assert!(REKEY_INTERVAL > 0, "the rekey interval must be at least 1") };
        Self {
            cipher: ChaCha20Poly1305::new(key.into()),
            key: *key,
            epoch: 0,
            previous: None,
            window: ReplayWindow::default(),
        }
    }

    /// Authenticate and decrypt a packet whose header has been parsed. Returns the payload and
    /// whether this is the newest packet seen, or `None` if the packet must be dropped. State only
    /// changes when the packet authenticates.
    fn open(&mut self, header: &Header, packet: &[u8]) -> Option<(Vec<u8>, bool)> {
        let counter = header.counter;
        if !self.window.check(counter) {
            return None;
        }

        let (aad, ciphertext) = packet.split_at(HEADER_LEN);
        let decrypt = |cipher: &ChaCha20Poly1305| {
            cipher
                .decrypt(
                    &nonce(counter),
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .ok()
        };

        let epoch = counter / u64::from(REKEY_INTERVAL);
        let plaintext = if epoch == self.epoch {
            decrypt(&self.cipher)?
        } else if epoch + 1 == self.epoch {
            decrypt(self.previous.as_ref()?)?
        } else if epoch > self.epoch && epoch - self.epoch <= MAX_EPOCH_SKIP {
            // Ratchet a copy forward; keep it only if the packet authenticates.
            let mut previous_key = Zeroizing::new(self.key);
            let mut key = ratchet(&self.key);
            for _ in 1..epoch - self.epoch {
                previous_key = key;
                key = ratchet(&previous_key);
            }
            let cipher = ChaCha20Poly1305::new((&*key).into());
            let plaintext = decrypt(&cipher)?;

            self.previous = Some(ChaCha20Poly1305::new((&*previous_key).into()));
            self.cipher = cipher;
            self.key = *key;
            self.epoch = epoch;
            plaintext
        } else {
            return None;
        };

        let newest = self.window.commit(counter);
        Some((plaintext, newest))
    }
}

/// Receive from a connected socket until an authentic, non-keepalive packet arrives
async fn recv_from_server<const REKEY_INTERVAL: u16>(
    socket: &UdpSocket,
    session: SessionId,
    crypto: &mut RecvCrypto<REKEY_INTERVAL>,
) -> Result<Vec<u8>> {
    let mut buf = [0u8; MAX_PACKET_SIZE + 1];
    loop {
        let len = socket.recv(&mut buf).await?;
        let packet = &buf[..len];
        let Some(header) = Header::parse(packet) else {
            continue;
        };
        if header.session != session {
            continue;
        }
        if let Some((plaintext, _)) = crypto.open(&header, packet)
            && !plaintext.is_empty()
        {
            return Ok(plaintext);
        }
    }
}

/// Write half of the client's encrypted datagram socket
pub struct DatagramWrite<const REKEY_INTERVAL: u16> {
    socket: Arc<UdpSocket>,
    session: SessionId,
    crypto: SendCrypto<REKEY_INTERVAL>,
}

impl<const REKEY_INTERVAL: u16> DatagramWrite<REKEY_INTERVAL> {
    /// Send one datagram. Delivery isn't guaranteed, nor is the order of arrival.
    ///
    /// # Errors
    ///
    /// The payload is empty or larger than [`MAX_PAYLOAD_SIZE`], or a network error
    #[inline]
    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            bail!("Datagram payload is empty; use keepalive() to send nothing");
        }
        let packet = self.crypto.seal(self.session, data)?;
        self.socket.send(&packet).await?;
        Ok(())
    }

    /// Send an empty packet, which keeps NAT mappings open and tells the server where the client
    /// is. The server never returns it from `recv`.
    ///
    /// # Errors
    ///
    /// Network errors
    #[inline]
    pub async fn keepalive(&mut self) -> Result<()> {
        let packet = self.crypto.seal(self.session, &[])?;
        self.socket.send(&packet).await?;
        Ok(())
    }

    /// The session this socket belongs to
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session
    }

    /// Encryption rekey interval by number of datagrams sent.
    #[inline]
    #[must_use]
    #[allow(clippy::unused_self)]
    pub const fn interval(&self) -> u16 {
        REKEY_INTERVAL
    }
}

/// Read half of the client's encrypted datagram socket
pub struct DatagramRead<const REKEY_INTERVAL: u16> {
    socket: Arc<UdpSocket>,
    session: SessionId,
    crypto: RecvCrypto<REKEY_INTERVAL>,
}

impl<const REKEY_INTERVAL: u16> DatagramRead<REKEY_INTERVAL> {
    /// Receive the next authentic datagram from the server. Forged, corrupt, duplicate and
    /// too-late packets are dropped silently.
    ///
    /// # Errors
    ///
    /// Network errors
    #[inline]
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        recv_from_server(&self.socket, self.session, &mut self.crypto).await
    }

    /// Encryption rekey interval by number of datagrams sent.
    #[inline]
    #[must_use]
    #[allow(clippy::unused_self)]
    pub const fn interval(&self) -> u16 {
        REKEY_INTERVAL
    }
}

/// Default `EncryptedDatagram`
pub type DefaultEncryptedDatagram = EncryptedDatagram<DEFAULT_REKEY_INTERVAL>;

/// Default `DatagramRead`
pub type DefaultDatagramRead = DatagramRead<DEFAULT_REKEY_INTERVAL>;

/// Default `DatagramWrite`
pub type DefaultDatagramWrite = DatagramWrite<DEFAULT_REKEY_INTERVAL>;

/// Client: an encrypted datagram socket connected to the server
pub struct EncryptedDatagram<const REKEY_INTERVAL: u16> {
    socket: Arc<UdpSocket>,
    session: SessionId,
    send_crypto: SendCrypto<REKEY_INTERVAL>,
    recv_crypto: RecvCrypto<REKEY_INTERVAL>,
}

impl<const REKEY_INTERVAL: u16> EncryptedDatagram<REKEY_INTERVAL> {
    /// Client: Bind a local UDP socket, connect it to the server's media address and send a first
    /// keepalive so the server learns where to send.
    ///
    /// # Errors
    ///
    /// The address doesn't resolve, or a network error
    pub async fn connect<A: ToSocketAddrs>(server: A, ticket: &UdpTicket) -> Result<Self> {
        let server = tokio::net::lookup_host(server)
            .await?
            .next()
            .ok_or_else(|| anyhow!("Server address did not resolve"))?;
        let local: SocketAddr = if server.is_ipv4() {
            (Ipv4Addr::UNSPECIFIED, 0).into()
        } else {
            (Ipv6Addr::UNSPECIFIED, 0).into()
        };
        let socket = UdpSocket::bind(local).await?;
        socket.connect(server).await?;

        let mut datagram = Self::from_socket(socket, ticket);
        datagram.keepalive().await?;
        Ok(datagram)
    }

    /// Client: Wrap a UDP socket that is already connected to the server. Nothing is sent; call
    /// [`Self::keepalive`] before expecting anything from the server.
    #[must_use]
    pub fn from_socket(socket: UdpSocket, ticket: &UdpTicket) -> Self {
        Self {
            socket: Arc::new(socket),
            session: ticket.session,
            send_crypto: SendCrypto::new(&ticket.key(CLIENT_TO_SERVER_INFO)),
            recv_crypto: RecvCrypto::new(&ticket.key(SERVER_TO_CLIENT_INFO)),
        }
    }

    /// Send one datagram. Delivery isn't guaranteed, nor is the order of arrival.
    ///
    /// # Errors
    ///
    /// The payload is empty or larger than [`MAX_PAYLOAD_SIZE`], or a network error
    pub async fn send(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            bail!("Datagram payload is empty; use keepalive() to send nothing");
        }
        let packet = self.send_crypto.seal(self.session, data)?;
        self.socket.send(&packet).await?;
        Ok(())
    }

    /// Send an empty packet, which keeps NAT mappings open and tells the server where the client
    /// is. The server never returns it from `recv`.
    ///
    /// # Errors
    ///
    /// Network errors
    pub async fn keepalive(&mut self) -> Result<()> {
        let packet = self.send_crypto.seal(self.session, &[])?;
        self.socket.send(&packet).await?;
        Ok(())
    }

    /// Receive the next authentic datagram from the server. Forged, corrupt, duplicate and
    /// too-late packets are dropped silently.
    ///
    /// # Errors
    ///
    /// Network errors
    #[inline]
    pub async fn recv(&mut self) -> Result<Vec<u8>> {
        recv_from_server(&self.socket, self.session, &mut self.recv_crypto).await
    }

    /// The session this socket belongs to
    #[inline]
    #[must_use]
    pub const fn session_id(&self) -> SessionId {
        self.session
    }

    /// Get the server's address
    ///
    /// # Errors
    ///
    /// Network errors are possible but improbable.
    #[inline]
    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.socket.peer_addr()
    }

    /// Get the local address
    ///
    /// # Errors
    ///
    /// Network errors are possible but improbable.
    #[inline]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Encryption rekey interval by number of datagrams sent.
    #[inline]
    #[must_use]
    #[allow(clippy::unused_self)]
    pub const fn interval(&self) -> u16 {
        REKEY_INTERVAL
    }

    /// Split the socket into separate read and write halves.
    /// Each half owns its crypto state independently — no shared lock.
    #[must_use]
    pub fn into_split(self) -> (DatagramRead<REKEY_INTERVAL>, DatagramWrite<REKEY_INTERVAL>) {
        (
            DatagramRead {
                socket: self.socket.clone(),
                session: self.session,
                crypto: self.recv_crypto,
            },
            DatagramWrite {
                socket: self.socket,
                session: self.session,
                crypto: self.send_crypto,
            },
        )
    }
}

impl<const REKEY_INTERVAL: u16> std::fmt::Debug for EncryptedDatagram<REKEY_INTERVAL> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Ok(addr) = self.peer_addr() {
            write!(f, "EncryptedDatagram to {addr}")
        } else {
            write!(f, "EncryptedDatagram")
        }
    }
}

/// One client's state on the server
struct ServerSession<const REKEY_INTERVAL: u16> {
    /// Where the client's newest authentic packet came from; `None` until it is first heard from
    addr: Option<SocketAddr>,
    send: SendCrypto<REKEY_INTERVAL>,
    recv: RecvCrypto<REKEY_INTERVAL>,
}

/// All sessions on one server socket, shared by the read and write halves. The lock is never held
/// across an `await`, only while one packet is sealed or opened.
type Sessions<const REKEY_INTERVAL: u16> =
    Arc<Mutex<HashMap<SessionId, ServerSession<REKEY_INTERVAL>>>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Open a packet for whichever session it names, following the client to its newest address
fn open_for_session<const REKEY_INTERVAL: u16>(
    sessions: &Sessions<REKEY_INTERVAL>,
    packet: &[u8],
    from: SocketAddr,
) -> Option<(SessionId, Vec<u8>)> {
    let header = Header::parse(packet)?;
    let mut sessions = lock(sessions);
    let session = sessions.get_mut(&header.session)?;
    let (plaintext, newest) = session.recv.open(&header, packet)?;
    if newest {
        session.addr = Some(from);
    }
    Some((header.session, plaintext))
}

/// Seal a packet for a session, returning it with the address to send it to
fn seal_for_session<const REKEY_INTERVAL: u16>(
    sessions: &Sessions<REKEY_INTERVAL>,
    session_id: SessionId,
    data: &[u8],
) -> Result<(Vec<u8>, SocketAddr)> {
    let mut sessions = lock(sessions);
    let session = sessions
        .get_mut(&session_id)
        .ok_or_else(|| anyhow!("Unknown datagram session {session_id}"))?;
    let addr = session
        .addr
        .ok_or_else(|| anyhow!("Datagram session {session_id} has not been heard from yet"))?;
    Ok((session.send.seal(session_id, data)?, addr))
}

async fn listener_recv<const REKEY_INTERVAL: u16>(
    socket: &UdpSocket,
    sessions: &Sessions<REKEY_INTERVAL>,
) -> Result<(SessionId, Vec<u8>)> {
    let mut buf = [0u8; MAX_PACKET_SIZE + 1];
    loop {
        let (len, from) = match socket.recv_from(&mut buf).await {
            Ok(received) => received,
            // Windows reports an ICMP "port unreachable" for an earlier send_to as a reset on the
            // next receive; it says nothing about this socket, which is still fine.
            Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e.into()),
        };
        if let Some((session, plaintext)) = open_for_session(sessions, &buf[..len], from)
            && !plaintext.is_empty()
        {
            return Ok((session, plaintext));
        }
    }
}

async fn listener_send<const REKEY_INTERVAL: u16>(
    socket: &UdpSocket,
    sessions: &Sessions<REKEY_INTERVAL>,
    session: SessionId,
    data: &[u8],
) -> Result<()> {
    if data.is_empty() {
        bail!("Datagram payload is empty");
    }
    let (packet, addr) = seal_for_session(sessions, session, data)?;
    socket.send_to(&packet, addr).await?;
    Ok(())
}

/// Write half of the server's datagram socket. Cheap to clone, so every task forwarding media can
/// hold its own.
pub struct ListenerWrite<const REKEY_INTERVAL: u16> {
    socket: Arc<UdpSocket>,
    sessions: Sessions<REKEY_INTERVAL>,
}

impl<const REKEY_INTERVAL: u16> Clone for ListenerWrite<REKEY_INTERVAL> {
    fn clone(&self) -> Self {
        Self {
            socket: self.socket.clone(),
            sessions: self.sessions.clone(),
        }
    }
}

impl<const REKEY_INTERVAL: u16> ListenerWrite<REKEY_INTERVAL> {
    /// Send one datagram to a client
    ///
    /// # Errors
    ///
    /// The session is unknown or hasn't been heard from yet, the payload is empty or larger than
    /// [`MAX_PAYLOAD_SIZE`], or a network error
    #[inline]
    pub async fn send(&self, session: SessionId, data: &[u8]) -> Result<()> {
        listener_send(&self.socket, &self.sessions, session, data).await
    }

    /// Accept datagrams for a ticket that has been, or is about to be, sent to a client
    ///
    /// # Errors
    ///
    /// A session with the same ID is already registered
    #[inline]
    pub fn register(&self, ticket: &UdpTicket) -> Result<()> {
        register(&self.sessions, ticket)
    }

    /// Stop accepting datagrams for a session, such as when the client leaves the call. Returns
    /// whether the session was registered.
    #[inline]
    #[must_use]
    pub fn unregister(&self, session: SessionId) -> bool {
        lock(&self.sessions).remove(&session).is_some()
    }

    /// Where the session's newest authentic packet came from, if it has been heard from
    #[inline]
    #[must_use]
    pub fn session_addr(&self, session: SessionId) -> Option<SocketAddr> {
        lock(&self.sessions).get(&session)?.addr
    }

    /// Encryption rekey interval by number of datagrams sent.
    #[inline]
    #[must_use]
    #[allow(clippy::unused_self)]
    pub const fn interval(&self) -> u16 {
        REKEY_INTERVAL
    }
}

/// Read half of the server's datagram socket
pub struct ListenerRead<const REKEY_INTERVAL: u16> {
    socket: Arc<UdpSocket>,
    sessions: Sessions<REKEY_INTERVAL>,
}

impl<const REKEY_INTERVAL: u16> ListenerRead<REKEY_INTERVAL> {
    /// Receive the next authentic datagram from any registered session. Forged, corrupt,
    /// duplicate and too-late packets, and packets for unknown sessions, are dropped silently.
    ///
    /// # Errors
    ///
    /// Network errors
    #[inline]
    pub async fn recv(&mut self) -> Result<(SessionId, Vec<u8>)> {
        listener_recv(&self.socket, &self.sessions).await
    }

    /// Encryption rekey interval by number of datagrams sent.
    #[inline]
    #[must_use]
    #[allow(clippy::unused_self)]
    pub const fn interval(&self) -> u16 {
        REKEY_INTERVAL
    }
}

fn register<const REKEY_INTERVAL: u16>(
    sessions: &Sessions<REKEY_INTERVAL>,
    ticket: &UdpTicket,
) -> Result<()> {
    let mut sessions = lock(sessions);
    if sessions.contains_key(&ticket.session) {
        bail!("Datagram session {} is already registered", ticket.session);
    }
    sessions.insert(
        ticket.session,
        ServerSession {
            addr: None,
            send: SendCrypto::new(&ticket.key(SERVER_TO_CLIENT_INFO)),
            recv: RecvCrypto::new(&ticket.key(CLIENT_TO_SERVER_INFO)),
        },
    );
    Ok(())
}

/// Default `DatagramListener`
pub type DefaultDatagramListener = DatagramListener<DEFAULT_REKEY_INTERVAL>;

/// Default `ListenerRead`
pub type DefaultListenerRead = ListenerRead<DEFAULT_REKEY_INTERVAL>;

/// Default `ListenerWrite`
pub type DefaultListenerWrite = ListenerWrite<DEFAULT_REKEY_INTERVAL>;

/// Server: one UDP socket carrying the encrypted datagrams of every registered session
pub struct DatagramListener<const REKEY_INTERVAL: u16> {
    socket: Arc<UdpSocket>,
    sessions: Sessions<REKEY_INTERVAL>,
}

impl<const REKEY_INTERVAL: u16> DatagramListener<REKEY_INTERVAL> {
    /// Server: Bind the media socket
    ///
    /// # Errors
    ///
    /// Network errors, such as the address being in use
    pub async fn bind<A: ToSocketAddrs>(addr: A) -> Result<Self> {
        Ok(Self::from_socket(UdpSocket::bind(addr).await?))
    }

    /// Server: Wrap an already-bound UDP socket
    #[must_use]
    pub fn from_socket(socket: UdpSocket) -> Self {
        Self {
            socket: Arc::new(socket),
            sessions: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Accept datagrams for a ticket that has been, or is about to be, sent to a client
    ///
    /// # Errors
    ///
    /// A session with the same ID is already registered
    #[inline]
    pub fn register(&self, ticket: &UdpTicket) -> Result<()> {
        register(&self.sessions, ticket)
    }

    /// Stop accepting datagrams for a session, such as when the client leaves the call. Returns
    /// whether the session was registered.
    #[inline]
    #[must_use]
    pub fn unregister(&self, session: SessionId) -> bool {
        lock(&self.sessions).remove(&session).is_some()
    }

    /// Where the session's newest authentic packet came from, if it has been heard from
    #[inline]
    #[must_use]
    pub fn session_addr(&self, session: SessionId) -> Option<SocketAddr> {
        lock(&self.sessions).get(&session)?.addr
    }

    /// Send one datagram to a client
    ///
    /// # Errors
    ///
    /// The session is unknown or hasn't been heard from yet, the payload is empty or larger than
    /// [`MAX_PAYLOAD_SIZE`], or a network error
    #[inline]
    pub async fn send(&self, session: SessionId, data: &[u8]) -> Result<()> {
        listener_send(&self.socket, &self.sessions, session, data).await
    }

    /// Receive the next authentic datagram from any registered session. Forged, corrupt,
    /// duplicate and too-late packets, and packets for unknown sessions, are dropped silently.
    ///
    /// # Errors
    ///
    /// Network errors
    #[inline]
    pub async fn recv(&mut self) -> Result<(SessionId, Vec<u8>)> {
        listener_recv(&self.socket, &self.sessions).await
    }

    /// Get the local address
    ///
    /// # Errors
    ///
    /// Network errors are possible but improbable.
    #[inline]
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Encryption rekey interval by number of datagrams sent.
    #[inline]
    #[must_use]
    #[allow(clippy::unused_self)]
    pub const fn interval(&self) -> u16 {
        REKEY_INTERVAL
    }

    /// Split the listener into separate read and write halves. Unlike the client's halves, these
    /// share the session table (behind a short-lived lock), since sessions come and go while both
    /// halves are in use.
    #[must_use]
    pub fn into_split(self) -> (ListenerRead<REKEY_INTERVAL>, ListenerWrite<REKEY_INTERVAL>) {
        (
            ListenerRead {
                socket: self.socket.clone(),
                sessions: self.sessions.clone(),
            },
            ListenerWrite {
                socket: self.socket,
                sessions: self.sessions,
            },
        )
    }
}

impl<const REKEY_INTERVAL: u16> std::fmt::Debug for DatagramListener<REKEY_INTERVAL> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Ok(addr) = self.local_addr() {
            write!(f, "DatagramListener on {addr}")
        } else {
            write!(f, "DatagramListener")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::time::timeout;

    /// How long to wait for a packet that should be dropped
    const DROP_WAIT: Duration = Duration::from_millis(200);

    async fn listener() -> (DefaultDatagramListener, SocketAddr) {
        let listener = DefaultDatagramListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        (listener, addr)
    }

    /// Crypto states for both directions of a ticket, as `(client send, server recv)`
    fn c2s<const R: u16>(ticket: &UdpTicket) -> (SendCrypto<R>, RecvCrypto<R>) {
        let key = ticket.key(CLIENT_TO_SERVER_INFO);
        (SendCrypto::new(&key), RecvCrypto::new(&key))
    }

    fn open<const R: u16>(recv: &mut RecvCrypto<R>, packet: &[u8]) -> Option<Vec<u8>> {
        let header = Header::parse(packet)?;
        recv.open(&header, packet).map(|(plaintext, _)| plaintext)
    }

    /// A client and server exchange datagrams both ways.
    #[tokio::test]
    async fn round_trip() {
        let (mut listener, addr) = listener().await;
        let ticket = UdpTicket::generate();
        listener.register(&ticket).unwrap();

        let mut client = DefaultEncryptedDatagram::connect(addr, &ticket)
            .await
            .unwrap();
        client.send(b"hello").await.unwrap();

        // The connect keepalive is not returned, only the real payload.
        let (session, data) = listener.recv().await.unwrap();
        assert_eq!(session, ticket.session_id());
        assert_eq!(data, b"hello");
        assert_eq!(
            listener.session_addr(session),
            Some(client.local_addr().unwrap())
        );

        listener.send(session, b"world").await.unwrap();
        assert_eq!(client.recv().await.unwrap(), b"world");
    }

    /// Split halves work from separate tasks, on both ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_echo() {
        const COUNT: usize = 50;
        let (listener, addr) = listener().await;
        let ticket = UdpTicket::generate();
        listener.register(&ticket).unwrap();
        let (mut server_read, server_write) = listener.into_split();

        tokio::spawn(async move {
            loop {
                let (session, data) = server_read.recv().await.unwrap();
                server_write.send(session, &data).await.unwrap();
            }
        });

        let client = DefaultEncryptedDatagram::connect(addr, &ticket)
            .await
            .unwrap();
        let (mut read, mut write) = client.into_split();

        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            while received.len() < COUNT {
                received.push(read.recv().await.unwrap());
            }
            received
        });
        for i in 0..COUNT {
            write.send(format!("packet {i}").as_bytes()).await.unwrap();
            // Localhost rarely drops, but don't flood the socket buffer.
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        let mut received = timeout(Duration::from_secs(5), reader)
            .await
            .unwrap()
            .unwrap();
        received.sort();
        let mut expected: Vec<Vec<u8>> = (0..COUNT)
            .map(|i| format!("packet {i}").into_bytes())
            .collect();
        expected.sort();
        assert_eq!(received, expected);
    }

    /// Duplicates are dropped; reordering within the window is fine; far-too-old packets are not.
    #[test]
    fn replay_window() {
        let ticket = UdpTicket::generate();
        let (mut send, mut recv) = c2s::<DEFAULT_REKEY_INTERVAL>(&ticket);
        let session = ticket.session_id();
        let packets: Vec<_> = (0..200u32)
            .map(|i| send.seal(session, &i.to_be_bytes()).unwrap())
            .collect();

        assert!(open(&mut recv, &packets[5]).is_some());
        assert!(open(&mut recv, &packets[5]).is_none(), "duplicate accepted");
        assert!(
            open(&mut recv, &packets[3]).is_some(),
            "reordered packet dropped"
        );
        assert!(open(&mut recv, &packets[3]).is_none(), "duplicate accepted");
        assert!(open(&mut recv, &packets[199]).is_some());
        assert!(
            open(&mut recv, &packets[100]).is_some(),
            "in-window packet dropped"
        );
        assert!(
            open(&mut recv, &packets[10]).is_none(),
            "packet outside window accepted"
        );
    }

    /// Modified packets fail authentication, and a failed packet doesn't burn its counter.
    #[test]
    fn tampering() {
        let ticket = UdpTicket::generate();
        let (mut send, mut recv) = c2s::<DEFAULT_REKEY_INTERVAL>(&ticket);
        let packet = send.seal(ticket.session_id(), b"payload").unwrap();

        for i in 0..packet.len() {
            let mut bad = packet.clone();
            bad[i] ^= 0x01;
            assert!(open(&mut recv, &bad).is_none(), "byte {i} flip accepted");
        }
        assert!(open(&mut recv, &packet[..packet.len() - 1]).is_none());
        assert_eq!(open(&mut recv, &packet).unwrap(), b"payload");

        // A different ticket's keys don't work, even with the same session ID.
        let other = UdpTicket::generate();
        let (mut other_send, _) = c2s::<DEFAULT_REKEY_INTERVAL>(&other);
        let forged = other_send.seal(ticket.session_id(), b"forged").unwrap();
        assert!(open(&mut recv, &forged).is_none());
    }

    /// Rekeying survives lost packets, skipped epochs and late arrivals from the previous epoch.
    #[test]
    fn rekeying() {
        let ticket = UdpTicket::generate();
        let (mut send, mut recv) = c2s::<4>(&ticket);
        let session = ticket.session_id();
        let packets: Vec<_> = (0..40u32)
            .map(|i| send.seal(session, &i.to_be_bytes()).unwrap())
            .collect();

        assert!(open(&mut recv, &packets[0]).is_some());
        // Epoch 0 → 3, missing everything in between.
        assert!(open(&mut recv, &packets[13]).is_some());
        // Late packet from epoch 2 still opens; one from epoch 1 is too old.
        assert!(open(&mut recv, &packets[10]).is_some());
        assert!(open(&mut recv, &packets[6]).is_none());
        // And onwards.
        for packet in &packets[14..] {
            assert!(open(&mut recv, packet).is_some());
        }
        assert_eq!(recv.epoch, 9);
    }

    /// A forged packet with a huge counter neither costs unbounded work nor moves the receiver.
    #[test]
    fn far_future_counter() {
        let ticket = UdpTicket::generate();
        let (_, mut recv) = c2s::<4>(&ticket);
        let mut forged = Header::encode(ticket.session_id(), u64::MAX - 1).to_vec();
        forged.extend_from_slice(&[0u8; 32]);
        assert!(open(&mut recv, &forged).is_none());
        assert_eq!(recv.epoch, 0);
        assert_eq!(recv.window.next, 0);
    }

    /// The server follows a client to a new address, but a replayed packet can't redirect it.
    #[tokio::test]
    async fn roaming() {
        let (mut listener, addr) = listener().await;
        let ticket = UdpTicket::generate();
        listener.register(&ticket).unwrap();
        let session = ticket.session_id();
        let (mut send, _) = c2s::<DEFAULT_REKEY_INTERVAL>(&ticket);

        let first = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let second = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let packet = send.seal(session, b"one").unwrap();
        first.send_to(&packet, addr).await.unwrap();
        assert_eq!(listener.recv().await.unwrap().1, b"one");
        assert_eq!(
            listener.session_addr(session),
            Some(first.local_addr().unwrap())
        );

        let newer = send.seal(session, b"two").unwrap();
        second.send_to(&newer, addr).await.unwrap();
        assert_eq!(listener.recv().await.unwrap().1, b"two");
        assert_eq!(
            listener.session_addr(session),
            Some(second.local_addr().unwrap())
        );

        // Replaying a captured packet from elsewhere is dropped and changes nothing.
        attacker.send_to(&newer, addr).await.unwrap();
        assert!(timeout(DROP_WAIT, listener.recv()).await.is_err());
        assert_eq!(
            listener.session_addr(session),
            Some(second.local_addr().unwrap())
        );
    }

    /// Packets for unregistered sessions are dropped, and the server can't send to a session it
    /// hasn't heard from.
    #[tokio::test]
    async fn unknown_sessions() {
        let (mut listener, addr) = listener().await;
        let ticket = UdpTicket::generate();

        assert!(listener.send(ticket.session_id(), b"early").await.is_err());
        listener.register(&ticket).unwrap();
        assert!(
            listener.register(&ticket).is_err(),
            "duplicate registration"
        );
        assert!(listener.send(ticket.session_id(), b"early").await.is_err());

        let mut client = DefaultEncryptedDatagram::connect(addr, &ticket)
            .await
            .unwrap();
        assert!(listener.unregister(ticket.session_id()));
        client.send(b"too late").await.unwrap();
        assert!(timeout(DROP_WAIT, listener.recv()).await.is_err());
    }

    /// Payload limits are enforced before anything is sent.
    #[tokio::test]
    async fn payload_limits() {
        let (listener, addr) = listener().await;
        let ticket = UdpTicket::generate();
        listener.register(&ticket).unwrap();
        let mut client = DefaultEncryptedDatagram::connect(addr, &ticket)
            .await
            .unwrap();

        assert!(client.send(&[]).await.is_err());
        assert!(client.send(&[0u8; MAX_PAYLOAD_SIZE + 1]).await.is_err());
        client.send(&[0u8; MAX_PAYLOAD_SIZE]).await.unwrap();
    }

    /// A ticket survives being sent over the wire, and its secret isn't printed.
    #[test]
    fn ticket_serialization() {
        let ticket = UdpTicket::generate();
        let bytes = postcard::to_stdvec(&ticket).unwrap();
        let decoded: UdpTicket = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.session_id(), ticket.session_id());
        assert_eq!(decoded.secret, ticket.secret);
        assert!(!format!("{ticket:?}").contains(&hex::encode(ticket.secret)));
    }
}
