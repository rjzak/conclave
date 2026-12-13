// SPDX-License-Identifier: Apache-2.0

//! Voice chat in a chatroom.
//!
//! A [`VoiceSession`] is one stay in a room's voice. It owns the encrypted datagram socket to the
//! server, an Opus encoder fed 20 ms frames from the microphone, and a [`mixer::Mixer`] that
//! decodes everyone else for the speakers. Frames are end-to-end encrypted with each sender's own
//! key (see the private `keys` module); see [`conclave_common::voice`] for the protocol.

mod audio;
mod keys;
pub mod mixer;

use keys::{OwnKeys, PeerKeys};
use mixer::Mixer;

use conclave_common::net::udp::{DefaultEncryptedDatagram, UdpTicket};
use conclave_common::voice::{FRAME_SAMPLES, MAX_OPUS_FRAME, SAMPLE_RATE, VoiceKey, VoicePacket};

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use anyhow::Result;
use opus::{Application, Bitrate, Channels, Encoder};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Opus bitrate: clear speech without much bandwidth
const BITRATE: i32 = 32_000;

/// Send a keepalive after this long without sending audio (while muted, say), so the NAT mapping
/// to the server stays open.
const KEEPALIVE: Duration = Duration::from_secs(15);

/// Captured frames waiting for the encoder: 320 ms
const FRAME_QUEUE: usize = 16;

/// How long after handing out a new key it's used, so it has reached everyone first
const KEY_SWITCH_DELAY: Duration = Duration::from_millis(500);

/// Being in one chatroom's voice
pub struct VoiceSession {
    /// Chatroom id
    room: u16,

    /// Frames of 48 kHz mono audio to encode and send
    frames: mpsc::Sender<Vec<f32>>,

    /// Everyone else, decoded and mixed
    mixer: Arc<Mutex<Mixer>>,

    /// This client's keys for what it sends
    own_keys: Arc<Mutex<OwnKeys>>,

    /// Everyone else's keys
    peer_keys: Arc<Mutex<PeerKeys>>,

    /// Whether the microphone is muted. Captured audio is dropped rather than sent.
    muted: Arc<AtomicBool>,

    /// RMS level of the latest captured frame, as `f32` bits
    level: Arc<AtomicU32>,

    /// The sending and receiving tasks
    tasks: Vec<JoinHandle<()>>,

    /// The microphone and speakers, unless they weren't wanted or couldn't be opened
    devices: Option<audio::Devices>,

    /// Problems opening the microphone or speakers, for showing to the user
    device_problems: Vec<String>,
}

impl VoiceSession {
    /// Connect the media socket to the server and start sending and receiving. With
    /// `open_devices` false no microphone or speakers are used; audio goes in through
    /// [`Self::send_frame`] and comes out of [`Self::mix`] (for tests and bots).
    ///
    /// # Errors
    ///
    /// The UDP socket can't be opened or the Opus encoder can't be created. A missing microphone
    /// or speaker isn't an error; see [`Self::device_problems`].
    #[allow(clippy::too_many_lines)]
    pub async fn start(
        server: SocketAddr,
        ticket: &UdpTicket,
        room: u16,
        open_devices: bool,
    ) -> Result<Self> {
        let datagram = DefaultEncryptedDatagram::connect(server, ticket).await?;
        let (mut read, mut write) = datagram.into_split();

        let mut encoder = Encoder::new(SAMPLE_RATE, Channels::Mono, Application::Voip)?;
        encoder.set_bitrate(Bitrate::Bits(BITRATE))?;

        let mixer = Arc::new(Mutex::new(Mixer::default()));
        let muted = Arc::new(AtomicBool::new(false));
        let level = Arc::new(AtomicU32::new(0));
        let (frames, mut frames_rx) = mpsc::channel::<Vec<f32>>(FRAME_QUEUE);
        let own_keys = Arc::new(Mutex::new(OwnKeys::new()));
        let peer_keys = Arc::new(Mutex::new(PeerKeys::default()));

        let sending_muted = muted.clone();
        let sending_keys = own_keys.clone();
        let send = tokio::spawn(async move {
            let mut sequence = 0u32;
            let mut opus = vec![0u8; MAX_OPUS_FRAME];
            let mut last_sent = Instant::now();
            let mut keepalive = tokio::time::interval(KEEPALIVE / 3);
            loop {
                tokio::select! {
                    frame = frames_rx.recv() => {
                        let Some(frame) = frame else { break };
                        if sending_muted.load(Ordering::Relaxed) || frame.len() != FRAME_SAMPLES {
                            continue;
                        }
                        let len = match encoder.encode_float(&frame, &mut opus) {
                            Ok(len) => len,
                            Err(e) => {
                                tracing::warn!("Voice encoding failed: {e}");
                                continue;
                            }
                        };
                        let packet = lock(&sending_keys).current().seal(sequence, &opus[..len]);
                        // Each sequence number is used once per key; after 2³² frames (over
                        // two years) the nonces would repeat, so stop instead.
                        let Some(next) = sequence.checked_add(1) else {
                            tracing::error!("Voice session too long; rejoin to continue");
                            break;
                        };
                        sequence = next;
                        if let Err(e) = write.send(&packet.encode()).await {
                            tracing::debug!("Voice packet not sent: {e}");
                        }
                        last_sent = Instant::now();
                    }
                    _ = keepalive.tick() => {
                        if last_sent.elapsed() >= KEEPALIVE {
                            if let Err(e) = write.keepalive().await {
                                tracing::debug!("Voice keepalive not sent: {e}");
                            }
                            last_sent = Instant::now();
                        }
                    }
                }
            }
        });

        let receiving_mixer = mixer.clone();
        let receiving_keys = peer_keys.clone();
        let receive = tokio::spawn(async move {
            loop {
                match read.recv().await {
                    Ok(bytes) => {
                        let Some(packet) = VoicePacket::parse(&bytes) else {
                            continue;
                        };
                        // Without the sender's key yet (it's on its way) the frame is lost.
                        let Some(opus) = lock(&receiving_keys).open(&packet) else {
                            continue;
                        };
                        lock(&receiving_mixer).push(packet.sender, packet.sequence, opus);
                    }
                    Err(e) => {
                        tracing::warn!("Voice connection lost: {e}");
                        break;
                    }
                }
            }
        });

        let mut session = Self {
            room,
            frames,
            mixer,
            own_keys,
            peer_keys,
            muted,
            level,
            tasks: vec![send, receive],
            devices: None,
            device_problems: Vec::new(),
        };

        if open_devices {
            let frames = session.frames.clone();
            let mixer = session.mixer.clone();
            let level = session.level.clone();
            let opened =
                tokio::task::spawn_blocking(move || audio::Devices::open(frames, mixer, level))
                    .await?;
            match opened {
                Ok((devices, problems)) => {
                    session.devices = Some(devices);
                    session.device_problems = problems;
                }
                Err(e) => session.device_problems = vec![e.to_string()],
            }
        }
        Ok(session)
    }

    /// Chatroom id
    #[must_use]
    pub const fn room(&self) -> u16 {
        self.room
    }

    /// Whether the microphone is muted
    #[must_use]
    pub fn muted(&self) -> bool {
        self.muted.load(Ordering::Relaxed)
    }

    /// Mute or unmute the microphone
    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Ordering::Relaxed);
    }

    /// Whether this client is talking (and not muted)
    #[must_use]
    pub fn self_speaking(&self) -> bool {
        !self.muted() && f32::from_bits(self.level.load(Ordering::Relaxed)) > mixer::SPEAKING_LEVEL
    }

    /// Whether someone else, by connection id, is talking
    #[must_use]
    pub fn speaking(&self, id: u16) -> bool {
        self.mixer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .speaking(id)
    }

    /// Forget someone who left, and their keys
    pub fn remove_participant(&self, id: u16) {
        lock(&self.mixer).remove(id);
        lock(&self.peer_keys).remove(id);
    }

    /// The keys another participant needs to hear this client: the one in use, and one about to
    /// be. Seal each for them with [`conclave_common::voice::seal_key`].
    #[must_use]
    pub fn shareable_keys(&self) -> Vec<VoiceKey> {
        lock(&self.own_keys).shareable()
    }

    /// Make a new key for what this client sends, for when someone leaves. Hand it to everyone
    /// remaining; it's used from a moment later, once it has reached them.
    #[must_use]
    pub fn rotate_key(&self) -> VoiceKey {
        let next = lock(&self.own_keys).rotate();
        let keys = self.own_keys.clone();
        let id = next.id();
        tokio::spawn(async move {
            tokio::time::sleep(KEY_SWITCH_DELAY).await;
            lock(&keys).activate(id);
        });
        next
    }

    /// Another participant's key, opened with [`conclave_common::voice::open_key`]
    pub fn add_peer_key(&self, id: u16, key: VoiceKey) {
        lock(&self.peer_keys).insert(id, key);
    }

    /// Problems opening the microphone or speakers
    #[must_use]
    pub fn device_problems(&self) -> &[String] {
        &self.device_problems
    }

    /// Whether the microphone and speakers are in use
    #[must_use]
    pub const fn has_devices(&self) -> bool {
        self.devices.is_some()
    }

    /// Queue one 20 ms frame ([`FRAME_SAMPLES`] samples of 48 kHz mono) to send, as the
    /// microphone does. Returns `false` if the queue is full or the session has ended.
    #[must_use]
    pub fn send_frame(&self, frame: Vec<f32>) -> bool {
        self.frames.try_send(frame).is_ok()
    }

    /// Take the next 48 kHz mono samples of everyone else mixed together, as the speakers do.
    /// Only meaningful without devices, which would otherwise be taking the same audio.
    pub fn mix(&self, out: &mut [f32]) {
        self.mixer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .mix(out);
    }
}

/// Lock a mutex, carrying on if a panicking thread poisoned it
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Drop for VoiceSession {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl std::fmt::Debug for VoiceSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceSession")
            .field("room", &self.room)
            .field("muted", &self.muted())
            .field("devices", &self.has_devices())
            .finish_non_exhaustive()
    }
}
