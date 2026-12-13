// SPDX-License-Identifier: Apache-2.0

//! Byte-counting proxies, so each test can report what it sent over the
//! network, by message type, and protocol changes can be judged by their cost.
//!
//! A test runs its server (and tracker) on [`backend`]`(PORT)` and puts a
//! [`Proxy`] on `PORT`, where its clients already connect. The proxy forwards
//! every byte unchanged and parses the framing as it goes:
//!
//! * plaintext messages (`[u32 length][postcard]`) are decoded and counted by
//!   type: the tracker protocol, and a server connection's opening request and
//!   reply (`ClientToServer`, `ServerToClient`);
//! * the key exchange that follows `GoCrypto` is counted as two fixed-size
//!   handshake rows;
//! * after that every record is encrypted, so it is counted only by size, as
//!   `encrypted record`.
//!
//! Nothing outside this crate knows the proxy is there.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};

use conclave_common::crypto::pqc::{
    ML_DSA_PUBLIC_KEY_BYTES, ML_DSA_SIGNATURE_BYTES, ML_KEM_CIPHERTEXT_BYTES,
    ML_KEM_PUBLIC_KEY_BYTES,
};
use conclave_common::server::unencrypted::{ClientToServer, ServerToClient};
use conclave_common::tracker::TrackerProtocol;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde::ser::{self, Impossible};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::testing::LOCALHOST;

/// Where a test runs the real service whose clients connect to `port`.
pub(crate) const fn backend(port: u16) -> u16 {
    port + 1000
}

/// Bytes a plaintext message adds: its `u32` length prefix.
const PLAIN_FRAMING: usize = 4;

/// An encrypted record is `[version u8][length u32][nonce 24][ciphertext][tag 16]`,
/// and `length` counts the nonce, ciphertext and tag (see `conclave_common::net`).
const RECORD_HEADER: usize = 1 + 4;
const NONCE: usize = 24;
const TAG: usize = 16;

/// The client's "an identity key follows" flag in the handshake; private in
/// `conclave_common::net`, so mirrored here.
const USE_CLIENT_KEY: u8 = 1;

/// ML-DSA verifying key and signature, sent after the flag when it is set.
const CLIENT_AUTH: usize = ML_DSA_PUBLIC_KEY_BYTES + ML_DSA_SIGNATURE_BYTES;

/// ML-DSA signature the server sends after the ML-KEM ciphertext.
const SERVER_SIGNATURE: usize = ML_DSA_SIGNATURE_BYTES;

/// What a proxy is standing in front of.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Service {
    /// A Conclave server
    Server,
    /// A tracker
    Tracker,
}

/// Which way a message went.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Direction {
    ToServer,
    ToClient,
    ToTracker,
    FromTracker,
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::ToServer => "C→S",
            Self::ToClient => "S→C",
            Self::ToTracker => "→tracker",
            Self::FromTracker => "tracker→",
        })
    }
}

/// Totals for one kind of message.
#[derive(Clone, Debug, Default)]
struct Entry {
    count: u64,
    min: usize,
    max: usize,
    payload: u64,
    framing: u64,
}

impl Entry {
    fn add(&mut self, payload: usize, framing: usize) {
        if self.count == 0 || payload < self.min {
            self.min = payload;
        }
        self.max = self.max.max(payload);
        self.count += 1;
        self.payload += payload as u64;
        self.framing += framing as u64;
    }

    fn merge(&mut self, other: &Self) {
        if self.count == 0 || (other.count > 0 && other.min < self.min) {
            self.min = other.min;
        }
        self.max = self.max.max(other.max);
        self.count += other.count;
        self.payload += other.payload;
        self.framing += other.framing;
    }

    const fn total(&self) -> u64 {
        self.payload + self.framing
    }
}

type Stats = Arc<Mutex<BTreeMap<(Direction, String), Entry>>>;

fn record(stats: &Stats, direction: Direction, label: String, payload: usize, framing: usize) {
    stats
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .entry((direction, label))
        .or_default()
        .add(payload, framing);
}

/// Listens on a test's port and forwards each connection to the real service,
/// counting what passes through.
pub(crate) struct Proxy {
    stats: Stats,
    accept: JoinHandle<()>,
}

impl Proxy {
    /// Forward `port` to `target`, both on localhost.
    pub(crate) async fn start(service: Service, port: u16, target: u16) -> Self {
        let listener = TcpListener::bind((LOCALHOST, port)).await.unwrap();
        let stats = Stats::default();
        let accept_stats = stats.clone();
        let accept = tokio::spawn(async move {
            while let Ok((client, _)) = listener.accept().await {
                let Ok(upstream) = TcpStream::connect((LOCALHOST, target)).await else {
                    continue;
                };
                let stats = accept_stats.clone();
                tokio::spawn(async move {
                    // A connection ending, cleanly or not, just ends the session.
                    let _ = match service {
                        Service::Server => server_session(client, upstream, stats).await,
                        Service::Tracker => tracker_session(client, upstream, stats).await,
                    };
                });
            }
        });
        Self { stats, accept }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

/// Read one `[u32 length][payload]` frame; `None` at a clean end of stream.
async fn read_frame(from: &mut OwnedReadHalf) -> io::Result<Option<Vec<u8>>> {
    let len = match from.read_u32().await {
        Ok(len) => len as usize,
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    };
    let mut payload = vec![0; len];
    from.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

async fn write_frame(to: &mut OwnedWriteHalf, payload: &[u8]) -> io::Result<()> {
    to.write_u32(u32::try_from(payload.len()).map_err(io::Error::other)?)
        .await?;
    to.write_all(payload).await?;
    to.flush().await
}

/// Forward exactly `n` bytes, returning them.
async fn relay_exact(
    from: &mut OwnedReadHalf,
    to: &mut OwnedWriteHalf,
    n: usize,
) -> io::Result<Vec<u8>> {
    let mut buf = vec![0; n];
    from.read_exact(&mut buf).await?;
    to.write_all(&buf).await?;
    to.flush().await?;
    Ok(buf)
}

/// Forward plaintext frames until the sender hangs up, counting each as a `T`.
async fn relay_frames<T: DeserializeOwned + Serialize>(
    mut from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    stats: Stats,
    direction: Direction,
) -> io::Result<()> {
    while let Some(payload) = read_frame(&mut from).await? {
        record(
            &stats,
            direction,
            decode_label::<T>(&payload),
            payload.len(),
            PLAIN_FRAMING,
        );
        write_frame(&mut to, &payload).await?;
    }
    to.shutdown().await
}

/// Forward encrypted records until the sender hangs up, counting their sizes.
async fn relay_records(
    mut from: OwnedReadHalf,
    mut to: OwnedWriteHalf,
    stats: Stats,
    direction: Direction,
) -> io::Result<()> {
    loop {
        let version = match from.read_u8().await {
            Ok(v) => v,
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(e),
        };
        let len = from.read_u32().await?;
        let mut body = vec![0; len as usize];
        from.read_exact(&mut body).await?;

        let plaintext = (len as usize).saturating_sub(NONCE + TAG);
        record(
            &stats,
            direction,
            "encrypted record".to_string(),
            plaintext,
            RECORD_HEADER + NONCE + TAG,
        );

        to.write_u8(version).await?;
        to.write_u32(len).await?;
        to.write_all(&body).await?;
        to.flush().await?;
    }
    to.shutdown().await
}

/// A server connection opens with one plaintext request. `KeyRequest` and
/// `VersionRequest` get one plaintext reply; `GoCrypto` is followed by the key
/// exchange and then encrypted records both ways.
async fn server_session(client: TcpStream, server: TcpStream, stats: Stats) -> io::Result<()> {
    let (mut client_rx, mut client_tx) = client.into_split();
    let (mut server_rx, mut server_tx) = server.into_split();

    let Some(request) = read_frame(&mut client_rx).await? else {
        return server_tx.shutdown().await;
    };
    record(
        &stats,
        Direction::ToServer,
        decode_label::<ClientToServer>(&request),
        request.len(),
        PLAIN_FRAMING,
    );
    write_frame(&mut server_tx, &request).await?;

    if !matches!(
        postcard::from_bytes::<ClientToServer>(&request),
        Ok(ClientToServer::GoCrypto)
    ) {
        let replies = tokio::spawn(relay_frames::<ServerToClient>(
            server_rx,
            client_tx,
            stats.clone(),
            Direction::ToClient,
        ));
        relay_frames::<ClientToServer>(client_rx, server_tx, stats, Direction::ToServer).await?;
        return replies.await.map_err(io::Error::other)?;
    }

    // Key exchange: the client's ML-KEM public key; the server's ciphertext and
    // its signature over both; then the client's auth flag, and if set its
    // identity key and signature.
    relay_exact(&mut client_rx, &mut server_tx, ML_KEM_PUBLIC_KEY_BYTES).await?;
    relay_exact(
        &mut server_rx,
        &mut client_tx,
        ML_KEM_CIPHERTEXT_BYTES + SERVER_SIGNATURE,
    )
    .await?;
    record(
        &stats,
        Direction::ToClient,
        "handshake: ML-KEM ciphertext + signature".to_string(),
        ML_KEM_CIPHERTEXT_BYTES + SERVER_SIGNATURE,
        0,
    );
    let flag = relay_exact(&mut client_rx, &mut server_tx, 1).await?;
    let auth = if flag[0] == USE_CLIENT_KEY {
        relay_exact(&mut client_rx, &mut server_tx, CLIENT_AUTH).await?;
        CLIENT_AUTH
    } else {
        0
    };
    record(
        &stats,
        Direction::ToServer,
        "handshake: ML-KEM public key + client auth".to_string(),
        ML_KEM_PUBLIC_KEY_BYTES + 1 + auth,
        0,
    );

    let down = tokio::spawn(relay_records(
        server_rx,
        client_tx,
        stats.clone(),
        Direction::ToClient,
    ));
    relay_records(client_rx, server_tx, stats, Direction::ToServer).await?;
    down.await.map_err(io::Error::other)?
}

/// The tracker protocol is plaintext frames in both directions throughout.
async fn tracker_session(client: TcpStream, tracker: TcpStream, stats: Stats) -> io::Result<()> {
    let (client_rx, client_tx) = client.into_split();
    let (tracker_rx, tracker_tx) = tracker.into_split();
    let down = tokio::spawn(relay_frames::<TrackerProtocol>(
        tracker_rx,
        client_tx,
        stats.clone(),
        Direction::FromTracker,
    ));
    relay_frames::<TrackerProtocol>(client_rx, tracker_tx, stats, Direction::ToTracker).await?;
    down.await.map_err(io::Error::other)?
}

/// Measures one test's network traffic. Take it first thing in the test, with
/// a proxy for each service the test runs; when it drops at the end, the
/// summary is printed (`cargo test -- --nocapture` shows it) and written to
/// `testing/wire-stats/<test>.txt`. Those files are checked in, so `git diff`
/// shows what a protocol change did to the bytes sent.
pub(crate) struct WireStats {
    test: &'static str,
    proxies: Vec<Proxy>,
}

/// Put a proxy on each `(service, port)`, forwarding to [`backend`]`(port)`.
pub(crate) async fn wire_stats(test: &'static str, services: &[(Service, u16)]) -> WireStats {
    let mut proxies = Vec::with_capacity(services.len());
    for &(service, port) in services {
        proxies.push(Proxy::start(service, port, backend(port)).await);
    }
    WireStats { test, proxies }
}

impl Drop for WireStats {
    fn drop(&mut self) {
        // A failed test's numbers mean nothing; keep the last good snapshot.
        if std::thread::panicking() {
            return;
        }
        let mut rows: BTreeMap<(Direction, String), Entry> = BTreeMap::new();
        for proxy in &self.proxies {
            for (key, entry) in proxy
                .stats
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
            {
                rows.entry(key.clone()).or_default().merge(entry);
            }
        }
        let summary = format!(
            "Network traffic for `{}`, in bytes. Encrypted records are sized, not typed.\n\n{}",
            self.test,
            Table(&rows)
        );
        println!("{summary}");
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("wire-stats");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{}.txt", self.test)), summary).unwrap();
    }
}

/// Renders the rows as an aligned table with a total line.
struct Table<'a>(&'a BTreeMap<(Direction, String), Entry>);

impl fmt::Display for Table<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        const HEADERS: [&str; 8] = [
            "dir", "message", "count", "min", "max", "payload", "framing", "total",
        ];
        let line = |d: String, m: &str, e: &Entry| {
            [
                d,
                m.to_string(),
                e.count.to_string(),
                e.min.to_string(),
                e.max.to_string(),
                e.payload.to_string(),
                e.framing.to_string(),
                e.total().to_string(),
            ]
        };
        let mut total = Entry::default();
        let mut lines: Vec<[String; 8]> = Vec::new();
        for ((d, m), e) in self.0 {
            total.merge(e);
            lines.push(line(d.to_string(), m, e));
        }
        let total = line(String::new(), "total", &total);

        let mut widths = HEADERS.map(|h| h.chars().count());
        for l in lines.iter().chain(std::iter::once(&total)) {
            for (w, cell) in widths.iter_mut().zip(l) {
                *w = (*w).max(cell.chars().count());
            }
        }
        let row = |f: &mut fmt::Formatter<'_>, cells: [&str; 8]| -> fmt::Result {
            // Text left-aligned, numbers right-aligned.
            write!(
                f,
                "{:<w0$}  {:<w1$}",
                cells[0],
                cells[1],
                w0 = widths[0],
                w1 = widths[1]
            )?;
            for (cell, w) in cells[2..].iter().zip(&widths[2..]) {
                write!(f, "  {cell:>w$}")?;
            }
            writeln!(f)
        };
        let rule = "-".repeat(widths.iter().sum::<usize>() + 2 * (widths.len() - 1));
        row(f, HEADERS)?;
        writeln!(f, "{rule}")?;
        for l in &lines {
            row(f, l.each_ref().map(String::as_str))?;
        }
        writeln!(f, "{rule}")?;
        row(f, total.each_ref().map(String::as_str))
    }
}

/// Decode a plaintext message and name it by its enum variants.
fn decode_label<T: DeserializeOwned + Serialize>(payload: &[u8]) -> String {
    match postcard::from_bytes::<T>(payload) {
        Ok(message) => label(&message),
        Err(_) => format!("undecodable {}", short_type_name::<T>()),
    }
}

fn short_type_name<T>() -> &'static str {
    let name = std::any::type_name::<T>();
    name.rsplit("::").next().unwrap_or(name)
}

/// Name a message by its enum variants, following newtype variants into the
/// enum they wrap: `Outer::Variant(Inner::Variant)`.
fn label<T: Serialize>(message: &T) -> String {
    let mut capture = Capture(Vec::new());
    // Stopping early is the point: `Err` only means "no more enums".
    let _ = message.serialize(&mut capture);
    let parts = capture.0;
    if parts.is_empty() {
        return short_type_name::<T>().to_string();
    }
    let mut out = parts.join("(");
    out.push_str(&")".repeat(parts.len() - 1));
    out
}

/// A serializer that writes nothing: it notes each enum variant it passes
/// through and bails out at the first thing that isn't one.
struct Capture(Vec<String>);

impl Capture {
    fn push(&mut self, name: &str, variant: &str) {
        self.0.push(format!("{name}::{variant}"));
    }
}

#[derive(Debug)]
struct Stop;

impl fmt::Display for Stop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an enum")
    }
}

impl std::error::Error for Stop {}

impl ser::Error for Stop {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self
    }
}

macro_rules! stop {
    ($($method:ident: $ty:ty),* $(,)?) => {
        $(fn $method(self, _: $ty) -> Result<(), Stop> { Err(Stop) })*
    };
}

impl ser::Serializer for &mut Capture {
    type Ok = ();
    type Error = Stop;
    type SerializeSeq = Impossible<(), Stop>;
    type SerializeTuple = Impossible<(), Stop>;
    type SerializeTupleStruct = Impossible<(), Stop>;
    type SerializeTupleVariant = Impossible<(), Stop>;
    type SerializeMap = Impossible<(), Stop>;
    type SerializeStruct = Impossible<(), Stop>;
    type SerializeStructVariant = Impossible<(), Stop>;

    stop!(
        serialize_bool: bool,
        serialize_i8: i8,
        serialize_i16: i16,
        serialize_i32: i32,
        serialize_i64: i64,
        serialize_u8: u8,
        serialize_u16: u16,
        serialize_u32: u32,
        serialize_u64: u64,
        serialize_f32: f32,
        serialize_f64: f64,
        serialize_char: char,
        serialize_str: &str,
        serialize_bytes: &[u8],
        serialize_unit_struct: &'static str,
    );

    fn serialize_none(self) -> Result<(), Stop> {
        Err(Stop)
    }

    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), Stop> {
        value.serialize(self)
    }

    fn serialize_unit(self) -> Result<(), Stop> {
        Err(Stop)
    }

    fn serialize_unit_variant(
        self,
        name: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<(), Stop> {
        self.push(name, variant);
        Ok(())
    }

    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), Stop> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        name: &'static str,
        _: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), Stop> {
        self.push(name, variant);
        value.serialize(self)
    }

    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Stop> {
        Err(Stop)
    }

    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Stop> {
        Err(Stop)
    }

    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Stop> {
        Err(Stop)
    }

    fn serialize_tuple_variant(
        self,
        name: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Stop> {
        self.push(name, variant);
        Err(Stop)
    }

    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Stop> {
        Err(Stop)
    }

    fn serialize_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeStruct, Stop> {
        Err(Stop)
    }

    fn serialize_struct_variant(
        self,
        name: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Stop> {
        self.push(name, variant);
        Err(Stop)
    }
}

#[cfg(test)]
mod tests {
    use super::label;

    use serde::Serialize;

    #[derive(Serialize)]
    enum Inner {
        Unit,
        Struct { _x: u8 },
    }

    #[derive(Serialize)]
    struct Wrapper(Inner);

    #[derive(Serialize)]
    enum Outer {
        Wraps(Inner),
        ThroughNewtype(Wrapper),
        Data(String),
        Tuple(u8, u8),
    }

    #[derive(Serialize)]
    struct NotAnEnum {
        _x: u8,
    }

    #[test]
    fn labels_follow_nested_enums() {
        assert_eq!(
            label(&Outer::Wraps(Inner::Unit)),
            "Outer::Wraps(Inner::Unit)"
        );
        assert_eq!(
            label(&Outer::ThroughNewtype(Wrapper(Inner::Struct { _x: 1 }))),
            "Outer::ThroughNewtype(Inner::Struct)"
        );
        assert_eq!(label(&Outer::Data("hi".into())), "Outer::Data");
        assert_eq!(label(&Outer::Tuple(1, 2)), "Outer::Tuple");
        assert_eq!(label(&NotAnEnum { _x: 1 }), "NotAnEnum");
    }
}
