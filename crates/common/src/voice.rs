// SPDX-License-Identifier: Apache-2.0

//! Voice chat: who is talking in which chatroom, the media packets, and their end-to-end
//! encryption.
//!
//! Voice belongs to a chatroom, so the room's group restrictions decide who may talk in it. A
//! client joins a room's voice with [`ServerMessagesEncrypted::VoiceJoin`], and the server answers
//! with [`ClientMessagesEncrypted::VoiceJoined`], which carries a fresh
//! [`UdpTicket`](crate::net::udp::UdpTicket) for the encrypted datagram socket. A client is in at
//! most one room's voice at a time.
//!
//! Audio is Opus at [`SAMPLE_RATE`], mono, in [`FRAME_SAMPLES`]-sample frames, one frame per
//! [`VoicePacket`]. The server stamps each packet with the sender's connection id and forwards it
//! to everyone else in the room, and each client decrypts, decodes and mixes what it receives.
//!
//! # End-to-end encryption
//!
//! The datagram socket is encrypted between each client and the server, so the server could
//! listen in. The audio inside is encrypted again, with keys the server never holds:
//!
//! - Everyone in voice has their own [`VoiceKey`] for what they send (a sender key). They give it
//!   to each other participant sealed with the key they already share one-to-one
//!   ([`seal_key`] / [`open_key`], see [`crate::dm`]); the server relays only ciphertext.
//! - Each frame is sealed with the sender's key ([`VoiceKey::seal`]). The nonce is the key id and
//!   the frame's sequence number, both of which travel in the clear header and are
//!   authenticated, so nothing extra is sent per packet.
//! - A receiver picks the key by the sender the *server* stamped on the packet, so another
//!   participant can't pass their audio off as someone else's: it wouldn't open with that
//!   person's key. (Only the server and a participant together could.)
//! - When someone leaves, everyone remaining switches to a new key, so the leaver can't listen
//!   to what follows. Keys aren't changed when someone joins: nothing is recorded, so there is no
//!   earlier audio for a newcomer to read.
//!
//! As with direct messages, the peers' identity keys come from the server's roster; comparing
//! fingerprints out of band is what rules out a server substituting its own.
//!
//! [`ServerMessagesEncrypted::VoiceJoin`]: crate::server::ServerMessagesEncrypted::VoiceJoin
//! [`ClientMessagesEncrypted::VoiceJoined`]: crate::server::ClientMessagesEncrypted::VoiceJoined

use crate::dm;
use crate::net::udp::MAX_PAYLOAD_SIZE;

use anyhow::{Result, anyhow, ensure};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, Generate, KeyInit, Payload},
};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Audio sample rate, in Hz
pub const SAMPLE_RATE: u32 = 48_000;

/// Length of one audio frame, in milliseconds
pub const FRAME_MS: u32 = 20;

/// Samples in one (mono) audio frame
pub const FRAME_SAMPLES: usize = (SAMPLE_RATE / 1000 * FRAME_MS) as usize;

/// Packet kind: one encrypted Opus frame
const KIND_OPUS: u8 = 1;

/// Bytes before the encrypted frame: kind, sender, key id, sequence number
pub const VOICE_HEADER_LEN: usize = 1 + 2 + 1 + 4;

/// Length of the Poly1305 authentication tag on each frame
const TAG_LEN: usize = 16;

/// Largest Opus frame a packet can carry
pub const MAX_OPUS_FRAME: usize = MAX_PAYLOAD_SIZE - VOICE_HEADER_LEN - TAG_LEN;

/// Largest sealed key the server relays; a sealed [`VoiceKey`] is well under this.
pub const MAX_SEALED_KEY: usize = 256;

/// HKDF info deriving the key-grant key from the one-to-one key, so a sealed voice key can't be
/// passed off as a direct message or the reverse.
const KEY_GRANT_INFO: &[u8] = b"conclave-voice-key-grant";

/// Someone in a room's voice
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct VoiceParticipant {
    /// Connection id, which identifies the sender of [`VoicePacket`]s
    pub id: u16,

    /// Display name
    pub display_name: String,
}

/// A change to who is in a room's voice, sent to everyone in the room (in text chat or voice).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum VoiceEvent {
    /// Someone joined the room's voice.
    Joined {
        /// Chatroom id
        room: u16,
        /// Who joined
        participant: VoiceParticipant,
    },

    /// Someone left the room's voice.
    Left {
        /// Chatroom id
        room: u16,
        /// Connection id of who left
        id: u16,
    },
}

/// One frame of audio, the payload of an encrypted datagram.
///
/// `kind (1) || sender (u16 BE) || key id (1) || sequence (u32 BE) || sealed Opus frame`
///
/// A client sends its packets with any sender; the server overwrites it with the client's
/// connection id before forwarding, so the sender can't be forged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoicePacket {
    /// Connection id of the speaker
    pub sender: u16,

    /// Which of the speaker's keys sealed the frame
    pub key_id: u8,

    /// Counts up by one per frame from each speaker, to put frames back in order and spot losses
    pub sequence: u32,

    /// The Opus frame sealed with the speaker's [`VoiceKey`]
    pub sealed: Vec<u8>,
}

impl VoicePacket {
    /// Serialise the packet
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(VOICE_HEADER_LEN + self.sealed.len());
        bytes.push(KIND_OPUS);
        bytes.extend_from_slice(&self.sender.to_be_bytes());
        bytes.push(self.key_id);
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.sealed);
        bytes
    }

    /// Parse a packet, or `None` if it isn't one.
    #[must_use]
    pub fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() <= VOICE_HEADER_LEN + TAG_LEN || bytes[0] != KIND_OPUS {
            return None;
        }
        Some(Self {
            sender: u16::from_be_bytes([bytes[1], bytes[2]]),
            key_id: bytes[3],
            sequence: u32::from_be_bytes(bytes[4..8].try_into().ok()?),
            sealed: bytes[VOICE_HEADER_LEN..].to_vec(),
        })
    }

    /// Overwrite the sender of an encoded packet in place, so the server can forward it without
    /// copying. Returns `false` if the bytes aren't a packet.
    pub fn set_sender(bytes: &mut [u8], sender: u16) -> bool {
        if bytes.len() <= VOICE_HEADER_LEN + TAG_LEN || bytes[0] != KIND_OPUS {
            return false;
        }
        bytes[1..3].copy_from_slice(&sender.to_be_bytes());
        true
    }

    /// What's authenticated alongside the frame: everything in the header but the sender, which
    /// the server rewrites. The sender is bound by which key opens the frame instead.
    fn associated_data(key_id: u8, sequence: u32) -> [u8; 6] {
        let mut aad = [0u8; 6];
        aad[0] = KIND_OPUS;
        aad[1] = key_id;
        aad[2..].copy_from_slice(&sequence.to_be_bytes());
        aad
    }
}

/// One participant's key for the audio they send. Each has an id, which goes in every packet,
/// so receivers can tell a new key's frames from the old one's while the switch is under way.
#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct VoiceKey {
    id: u8,
    key: [u8; 32],
}

impl VoiceKey {
    /// A new random key
    #[must_use]
    pub fn generate(id: u8) -> Self {
        Self {
            id,
            key: Generate::generate(),
        }
    }

    /// The key to switch to next: random, with the next id
    #[must_use]
    pub fn next(&self) -> Self {
        Self::generate(self.id.wrapping_add(1))
    }

    /// The key's id
    #[inline]
    #[must_use]
    pub const fn id(&self) -> u8 {
        self.id
    }

    fn nonce(&self, sequence: u32) -> Nonce {
        let mut nonce = [0u8; 12];
        nonce[0] = self.id;
        nonce[8..].copy_from_slice(&sequence.to_be_bytes());
        nonce.into()
    }

    /// Seal an Opus frame into a packet. Each sequence number must be used once per key. The
    /// sender is left 0 for the server to fill in.
    ///
    /// # Panics
    ///
    /// Never in practice: ChaCha20-Poly1305 encryption cannot fail.
    #[must_use]
    pub fn seal(&self, sequence: u32, opus: &[u8]) -> VoicePacket {
        let aad = VoicePacket::associated_data(self.id, sequence);
        let sealed = ChaCha20Poly1305::new((&self.key).into())
            .encrypt(
                &self.nonce(sequence),
                Payload {
                    msg: opus,
                    aad: &aad,
                },
            )
            .expect("ChaCha20-Poly1305 encryption never fails");
        VoicePacket {
            sender: 0,
            key_id: self.id,
            sequence,
            sealed,
        }
    }

    /// Open a packet sealed with this key, or `None` if it wasn't (or was tampered with).
    #[must_use]
    pub fn open(&self, packet: &VoicePacket) -> Option<Vec<u8>> {
        if packet.key_id != self.id {
            return None;
        }
        let aad = VoicePacket::associated_data(packet.key_id, packet.sequence);
        ChaCha20Poly1305::new((&self.key).into())
            .decrypt(
                &self.nonce(packet.sequence),
                Payload {
                    msg: &packet.sealed,
                    aad: &aad,
                },
            )
            .ok()
    }
}

impl std::fmt::Debug for VoiceKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VoiceKey")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// What a sealed key holds: the key, and the room it's for, so the relaying server can't pass a
/// key from one room's voice off as another's.
#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
struct KeyGrant {
    room: u16,
    key: VoiceKey,
}

/// The key that seals voice keys between two people, derived from their one-to-one key
/// ([`dm::shared_key`]).
fn grant_key(pairwise: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hkdf = Hkdf::<Sha384>::new(None, pairwise);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(KEY_GRANT_INFO, key.as_mut())
        .expect("HKDF expand of 32 bytes never fails");
    key
}

/// Seal a voice key for one other participant, with the key the sender shares with them
/// one-to-one ([`dm::shared_key`]).
///
/// # Panics
///
/// Never in practice: these types always serialize.
#[must_use]
pub fn seal_key(pairwise: &[u8; 32], room: u16, key: &VoiceKey) -> Vec<u8> {
    let grant = KeyGrant {
        room,
        key: key.clone(),
    };
    let bytes = Zeroizing::new(postcard::to_stdvec(&grant).expect("a key grant always serializes"));
    dm::encrypt(&grant_key(pairwise), bytes.as_slice())
}

/// Open a voice key sealed by [`seal_key`].
///
/// # Errors
///
/// Fails if the key wasn't sealed with `pairwise` or is for a different room.
pub fn open_key(pairwise: &[u8; 32], room: u16, sealed: &[u8]) -> Result<VoiceKey> {
    let bytes = Zeroizing::new(dm::decrypt(&grant_key(pairwise), sealed)?);
    let grant: KeyGrant =
        postcard::from_bytes(&bytes).map_err(|e| anyhow!("Unrecognised voice key: {e}"))?;
    ensure!(grant.room == room, "Voice key is for a different room");
    Ok(grant.key.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::tcp::random_keypair;

    #[test]
    fn packets_round_trip() {
        let key = VoiceKey::generate(3);
        let mut packet = key.seal(0xdead_beef, &[1, 2, 3]);
        packet.sender = 0x1234;
        let mut bytes = packet.encode();
        assert_eq!(VoicePacket::parse(&bytes), Some(packet.clone()));

        assert!(VoicePacket::set_sender(&mut bytes, 7));
        let parsed = VoicePacket::parse(&bytes).unwrap();
        assert_eq!(parsed.sender, 7);
        assert_eq!(parsed.key_id, 3);
        assert_eq!(parsed.sequence, packet.sequence);
        // The server rewriting the sender doesn't break the seal.
        assert_eq!(key.open(&parsed).unwrap(), vec![1, 2, 3]);
    }

    #[test]
    fn junk_is_not_a_packet() {
        assert_eq!(VoicePacket::parse(&[]), None);
        assert_eq!(
            VoicePacket::parse(&[KIND_OPUS; VOICE_HEADER_LEN + TAG_LEN]),
            None
        );
        let mut other = vec![9u8; 40];
        assert_eq!(VoicePacket::parse(&other), None);
        assert!(!VoicePacket::set_sender(&mut other, 1));
    }

    #[test]
    fn frames_only_open_with_their_key_and_header() {
        let key = VoiceKey::generate(0);
        let packet = key.seal(5, b"opus");

        assert!(VoiceKey::generate(0).open(&packet).is_none(), "another key");
        assert!(key.next().open(&packet).is_none(), "another key id");

        let mut moved = packet.clone();
        moved.sequence = 6;
        assert!(key.open(&moved).is_none(), "sequence number changed");

        let mut relabelled = packet.clone();
        relabelled.key_id = 1;
        assert!(key.open(&relabelled).is_none(), "key id changed");

        let mut tampered = packet;
        tampered.sealed[0] ^= 1;
        assert!(key.open(&tampered).is_none(), "frame changed");
    }

    #[test]
    fn keys_are_sealed_for_one_person_and_room() {
        let (ada, ada_public) = random_keypair();
        let (grace, grace_public) = random_keypair();
        let (eve, _) = random_keypair();
        let key = VoiceKey::generate(4);

        let sealed = seal_key(&dm::shared_key(&ada, &grace_public), 1, &key);
        let opened = open_key(&dm::shared_key(&grace, &ada_public), 1, &sealed).unwrap();
        assert_eq!(opened.id(), 4);
        assert_eq!(opened.key, key.key);

        assert!(open_key(&dm::shared_key(&grace, &ada_public), 2, &sealed).is_err());
        assert!(open_key(&dm::shared_key(&eve, &ada_public), 1, &sealed).is_err());
        // Nor is it readable as a direct message.
        assert!(dm::decrypt(&dm::shared_key(&grace, &ada_public), &sealed).is_err());
        assert!(sealed.len() < MAX_SEALED_KEY);
    }

    #[test]
    fn a_frame_is_twenty_milliseconds() {
        assert_eq!(FRAME_SAMPLES, 960);
        const { assert!(MAX_OPUS_FRAME > 1000) };
    }
}
