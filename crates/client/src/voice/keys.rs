// SPDX-License-Identifier: Apache-2.0

//! The voice keys a session holds: its own for sending, and each other participant's.
//!
//! Switching to a new key has to be gradual, as the new key reaches the others over the TCP
//! connection while audio goes over UDP. So the new key is handed out first, and only used a
//! moment later; and receivers keep a speaker's last few keys, picking one by the key id in each
//! packet.

use conclave_common::voice::{VoiceKey, VoicePacket};

use std::collections::HashMap;

/// Keys kept per speaker: the one in use, the one before (for late packets), and one on its
/// way in
const KEYS_PER_SPEAKER: usize = 3;

/// This client's keys for what it sends
pub(crate) struct OwnKeys {
    /// The key frames are sealed with
    current: VoiceKey,

    /// A key handed out but not used yet
    pending: Option<VoiceKey>,
}

impl OwnKeys {
    pub fn new() -> Self {
        Self {
            current: VoiceKey::generate(0),
            pending: None,
        }
    }

    /// The key to seal frames with
    pub fn current(&self) -> &VoiceKey {
        &self.current
    }

    /// Every key a participant needs to hear this client now and after the next switch
    pub fn shareable(&self) -> Vec<VoiceKey> {
        std::iter::once(self.current.clone())
            .chain(self.pending.clone())
            .collect()
    }

    /// Make a new key to hand out, to be switched to with [`Self::activate`]
    pub fn rotate(&mut self) -> VoiceKey {
        let next = self.pending.as_ref().unwrap_or(&self.current).next();
        self.pending = Some(next.clone());
        next
    }

    /// Start using a key from [`Self::rotate`], unless a newer one has been made since
    pub fn activate(&mut self, id: u8) {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.id() == id)
            && let Some(pending) = self.pending.take()
        {
            self.current = pending;
        }
    }
}

/// Everyone else's keys
#[derive(Default)]
pub(crate) struct PeerKeys {
    /// Connection id → that speaker's recent keys, oldest first
    speakers: HashMap<u16, Vec<VoiceKey>>,
}

impl PeerKeys {
    /// A speaker gave us a key
    pub fn insert(&mut self, speaker: u16, key: VoiceKey) {
        let keys = self.speakers.entry(speaker).or_default();
        keys.retain(|known| known.id() != key.id());
        keys.push(key);
        if keys.len() > KEYS_PER_SPEAKER {
            keys.remove(0);
        }
    }

    /// Forget a speaker who left
    pub fn remove(&mut self, speaker: u16) {
        self.speakers.remove(&speaker);
    }

    /// Decrypt a packet with its sender's key, or `None` if we don't have it or it doesn't open
    pub fn open(&self, packet: &VoicePacket) -> Option<Vec<u8>> {
        self.speakers
            .get(&packet.sender)?
            .iter()
            .find(|key| key.id() == packet.key_id)?
            .open(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from(sender: u16, mut packet: VoicePacket) -> VoicePacket {
        packet.sender = sender;
        packet
    }

    #[test]
    fn a_new_key_is_handed_out_before_it_is_used() {
        let mut own = OwnKeys::new();
        let first = own.current().id();
        let next = own.rotate();
        assert_eq!(own.current().id(), first, "not used yet");
        assert_eq!(own.shareable().len(), 2, "but shared already");

        // A second rotation before the first switch supersedes it.
        let newer = own.rotate();
        own.activate(next.id());
        assert_eq!(own.current().id(), first);
        own.activate(newer.id());
        assert_eq!(own.current().id(), newer.id());
        assert_eq!(own.shareable().len(), 1);
    }

    #[test]
    fn frames_open_with_the_senders_key_only() {
        let mut ada = OwnKeys::new();
        let mut peers = PeerKeys::default();
        peers.insert(1, ada.current().clone());

        let packet = from(1, ada.current().seal(0, b"hello"));
        assert_eq!(peers.open(&packet).unwrap(), b"hello");
        // The same frame claimed by someone else doesn't open.
        assert!(peers.open(&from(2, packet.clone())).is_none());

        // Across a switch, late frames under the old key still open.
        let next = ada.rotate();
        peers.insert(1, next.clone());
        ada.activate(next.id());
        let new_frame = from(1, ada.current().seal(1, b"again"));
        assert_eq!(peers.open(&new_frame).unwrap(), b"again");
        assert_eq!(peers.open(&packet).unwrap(), b"hello");

        peers.remove(1);
        assert!(peers.open(&new_frame).is_none());
    }

    #[test]
    fn only_a_few_keys_are_kept() {
        let mut own = OwnKeys::new();
        let mut peers = PeerKeys::default();
        let oldest = from(1, own.current().seal(0, b"old"));
        peers.insert(1, own.current().clone());
        for _ in 0..KEYS_PER_SPEAKER {
            let next = own.rotate();
            own.activate(next.id());
            peers.insert(1, next);
        }
        assert!(peers.open(&oldest).is_none());
    }
}
