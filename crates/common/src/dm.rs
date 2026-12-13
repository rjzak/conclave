// SPDX-License-Identifier: Apache-2.0

//! End-to-end encryption for direct messages, and for the files users send each
//! other alongside them.
//!
//! Each pair of users agrees a symmetric key with ML-KEM. Each side encapsulates
//! a fresh secret to the other's ML-KEM key and signs the result with its ML-DSA
//! key (a [`PairOffer`]); the key is derived from both secrets. So only the two
//! users can derive it, each knows the other took part, and the relaying server
//! — which never holds a private key — cannot read the messages. Users can
//! compare the fingerprint of a peer's keys out of band to detect a server
//! substituting its own.
//!
//! Whoever needs the key first sends an offer; the other answers with an offer
//! of its own marked as a reply. Replies are never answered, so two users who
//! start at once simply cross offers and still agree.
//!
//! A file transfer uses the same key: its name and each of its chunks are
//! sealed separately, so the server relaying them learns only how large the
//! file claims to be.

use crate::crypto::identity::{UserKey, UserSecret};
use crate::crypto::pqc::{
    Decapsulate, Encapsulate, KEY_HASH_BYTES, ML_DSA_SIGNATURE_BYTES, ML_KEM_CIPHERTEXT_BYTES,
    MlDsaSignature, MlKemCiphertext, Signer, Verifier,
};

use anyhow::{Result, anyhow, ensure};
use chacha20poly1305::aead::{Aead, Generate};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::Sha384;
use zeroize::Zeroizing;

/// HKDF info string, domain-separating the derived key to this use.
const DM_INFO: &[u8] = b"conclave-direct-message";

/// Domain separation for the signature on a [`PairOffer`]
const OFFER_CONTEXT: &[u8] = b"conclave-pair-offer";

/// Length of the XChaCha20-Poly1305 nonce prepended to each ciphertext.
const NONCE_LEN: usize = 24;

/// Bytes [`encrypt`] adds to a plaintext: the prepended nonce and the trailing
/// authentication tag. Lets a relay bound a ciphertext against the plaintext
/// size it was promised without being able to read either.
pub const OVERHEAD: usize = NONCE_LEN + 16;

/// One user's contribution to the key a pair shares, sent to the other user
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub struct PairOffer {
    /// A secret encapsulated to the recipient's ML-KEM key
    pub ciphertext: Vec<u8>,

    /// The sender's ML-DSA signature over both users' keys, the ciphertext and `reply`
    pub signature: Vec<u8>,

    /// Whether this answers the recipient's offer. Replies are never answered.
    pub reply: bool,
}

impl PairOffer {
    /// Size of an offer, for bounding what a relay accepts
    pub const SIZE: usize = ML_KEM_CIPHERTEXT_BYTES + ML_DSA_SIGNATURE_BYTES + 1;
}

/// One user's contribution to a pair's key, as both sides hold it once known
pub struct PairHalf {
    /// The encapsulation, which orders the two halves the same way on both sides
    ciphertext: Vec<u8>,

    /// The encapsulated secret
    secret: Zeroizing<[u8; 32]>,
}

/// What an offer's signature covers
fn offer_transcript(
    from: &[u8; KEY_HASH_BYTES],
    to: &[u8; KEY_HASH_BYTES],
    ciphertext: &[u8],
    reply: bool,
) -> Vec<u8> {
    let mut transcript =
        Vec::with_capacity(OFFER_CONTEXT.len() + 2 * KEY_HASH_BYTES + ciphertext.len() + 1);
    transcript.extend_from_slice(OFFER_CONTEXT);
    transcript.extend_from_slice(from);
    transcript.extend_from_slice(to);
    transcript.extend_from_slice(ciphertext);
    transcript.push(u8::from(reply));
    transcript
}

/// Make this user's half of the key shared with `to`, and the offer that gives it to them
///
/// # Errors
///
/// Returns an error if `to`'s key exchange key is malformed.
pub fn offer(me: &UserSecret, to: &UserKey, reply: bool) -> Result<(PairHalf, PairOffer)> {
    let (ciphertext, secret) = to.kem.encapsulation_key()?.encapsulate();
    let ciphertext = ciphertext.to_vec();
    let transcript = offer_transcript(&me.public().key_hash(), &to.key_hash(), &ciphertext, reply);
    let signature = me.signing().sign(&transcript).encode().to_vec();
    Ok((
        PairHalf {
            ciphertext: ciphertext.clone(),
            secret: Zeroizing::new(secret.into()),
        },
        PairOffer {
            ciphertext,
            signature,
            reply,
        },
    ))
}

/// Check an offer from `from` and recover their half of the key we share
///
/// # Errors
///
/// Returns an error if the offer is malformed or its signature isn't `from`'s.
pub fn accept(me: &UserSecret, from: &UserKey, offer: &PairOffer) -> Result<PairHalf> {
    let ciphertext: [u8; ML_KEM_CIPHERTEXT_BYTES] = offer
        .ciphertext
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Malformed key exchange offer"))?;
    let signature = MlDsaSignature::try_from(offer.signature.as_slice())
        .map_err(|_| anyhow!("Malformed key exchange signature"))?;
    let transcript = offer_transcript(
        &from.key_hash(),
        &me.public().key_hash(),
        &ciphertext,
        offer.reply,
    );
    from.signing
        .verifying_key()
        .verify(&transcript, &signature)
        .map_err(|_| anyhow!("Key exchange offer isn't signed by its sender"))?;

    let secret = me.kem().decapsulate(&MlKemCiphertext::from(ciphertext));
    Ok(PairHalf {
        ciphertext: ciphertext.to_vec(),
        secret: Zeroizing::new(secret.into()),
    })
}

/// The key a pair shares, from both halves. Either side may pass them in either order.
///
/// # Errors
///
/// Returns an error if both halves are the same one.
pub fn combine(a: &PairHalf, b: &PairHalf) -> Result<Zeroizing<[u8; 32]>> {
    ensure!(a.ciphertext != b.ciphertext, "Both halves are the same");
    let (first, second) = if a.ciphertext < b.ciphertext {
        (a, b)
    } else {
        (b, a)
    };
    let mut material = Zeroizing::new([0u8; 64]);
    material[..32].copy_from_slice(&*first.secret);
    material[32..].copy_from_slice(&*second.secret);
    let hkdf = Hkdf::<Sha384>::new(None, &*material);
    let mut key = Zeroizing::new([0u8; 32]);
    hkdf.expand(DM_INFO, &mut *key)
        .map_err(|_| anyhow!("HKDF expand of 32 bytes failed"))?;
    Ok(key)
}

/// A full exchange between two users, for tests elsewhere that need a pair's key
#[cfg(test)]
pub(crate) fn test_pair(a: &UserSecret, b: &UserSecret) -> [u8; 32] {
    let (a_half, a_offer) = offer(a, b.public(), false).unwrap();
    let (b_half, b_offer) = offer(b, a.public(), true).unwrap();
    let a_key = combine(&a_half, &accept(a, b.public(), &b_offer).unwrap()).unwrap();
    let b_key = combine(&b_half, &accept(b, a.public(), &a_offer).unwrap()).unwrap();
    assert_eq!(*a_key, *b_key);
    *a_key
}

/// Encrypt a direct-message payload. The output is `nonce || ciphertext`.
///
/// # Panics
///
/// Never in practice: XChaCha20-Poly1305 encryption cannot fail.
#[must_use]
#[track_caller]
pub fn encrypt(key: &[u8; 32], plaintext: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce_bytes: [u8; NONCE_LEN] = Generate::generate();
    let nonce: &XNonce = (&nonce_bytes).into();
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .expect("XChaCha20-Poly1305 encryption never fails");
    let mut out = Vec::with_capacity(NONCE_LEN + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    out
}

/// Decrypt a payload produced by [`encrypt`].
///
/// # Errors
///
/// Fails if the payload is malformed or authentication does not verify.
pub fn decrypt(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < NONCE_LEN {
        return Err(anyhow!("Direct message too short"));
    }
    let (nonce_bytes, ciphertext) = data.split_at(NONCE_LEN);
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = <&XNonce>::try_from(nonce_bytes).map_err(|_| anyhow!("Invalid nonce"))?;
    cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| anyhow!("Direct message decryption failed: {e}"))
}

/// Which message in a conversation a reaction is about.
///
/// A conversation has two sides, each numbering its own messages from zero, so a
/// number alone is ambiguous: `own` says which side's numbering to read it in.
/// It is written from the point of view of whoever *sent* the reaction, so the
/// receiving side flips it — their "my message" is the reader's "theirs".
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DmMessageRef {
    /// The number the message's author gave it.
    pub id: u32,

    /// Whether the message belongs to whoever sent this reaction.
    pub own: bool,
}

/// What a direct message's ciphertext holds once opened.
///
/// Sealed messages all look alike from outside, which is the point: a reaction
/// is not distinguishable from a message, and neither is readable.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum DmPayload {
    /// Something somebody said.
    Text {
        /// The sender's own number for this message, which a reaction can name.
        /// Unique within what that sender has sent this session, which is as
        /// long as a conversation lasts.
        id: u32,

        /// The message.
        text: String,
    },

    /// An emoji put on an earlier message in this conversation, or taken back.
    Reaction {
        /// The message reacted to.
        target: DmMessageRef,

        /// The emoji.
        emoji: String,

        /// Whether the reaction was added or taken back.
        add: bool,
    },
}

impl DmPayload {
    /// The bytes to seal for this payload.
    ///
    /// # Panics
    ///
    /// Never in practice: these types always serialize.
    #[must_use]
    pub fn to_vec(&self) -> Vec<u8> {
        postcard::to_stdvec(self).expect("a DM payload always serializes")
    }

    /// Read a payload out of opened ciphertext.
    ///
    /// # Errors
    ///
    /// Fails if the bytes are not a payload this version understands — a peer
    /// speaking an older or newer dialect, rather than a decryption failure,
    /// which is worth telling apart when reporting it.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        postcard::from_bytes(bytes).map_err(|e| anyhow!("Unrecognised direct message: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::{PairOffer, accept, combine, decrypt, encrypt, offer, test_pair};
    use crate::crypto::identity::UserSecret;

    #[test]
    fn both_sides_derive_the_same_key() {
        let alice = UserSecret::generate();
        let bob = UserSecret::generate();
        let key = test_pair(&alice, &bob);
        let sealed = encrypt(&key, b"hello bob");
        assert_eq!(decrypt(&key, &sealed).unwrap(), b"hello bob");

        // Each exchange makes a new key.
        assert_ne!(key, test_pair(&alice, &bob));
    }

    #[test]
    fn offers_that_cross_still_agree() {
        let alice = UserSecret::generate();
        let bob = UserSecret::generate();
        // Both start at once, neither offer is a reply.
        let (a_half, a_offer) = offer(&alice, bob.public(), false).unwrap();
        let (b_half, b_offer) = offer(&bob, alice.public(), false).unwrap();
        let at_alice = combine(&a_half, &accept(&alice, bob.public(), &b_offer).unwrap()).unwrap();
        let at_bob = combine(&b_half, &accept(&bob, alice.public(), &a_offer).unwrap()).unwrap();
        assert_eq!(*at_alice, *at_bob);
        assert_eq!(
            a_offer.ciphertext.len() + a_offer.signature.len() + 1,
            PairOffer::SIZE
        );
    }

    #[test]
    fn offers_are_checked() {
        let alice = UserSecret::generate();
        let bob = UserSecret::generate();
        let eve = UserSecret::generate();
        let (_, from_alice) = offer(&alice, bob.public(), false).unwrap();

        // Someone else can't claim it, and it can't be bent.
        assert!(accept(&bob, eve.public(), &from_alice).is_err());
        let mut flipped = from_alice.clone();
        flipped.reply = true;
        assert!(accept(&bob, alice.public(), &flipped).is_err());
        let mut garbled = from_alice.clone();
        garbled.ciphertext[0] ^= 1;
        assert!(accept(&bob, alice.public(), &garbled).is_err());

        // An offer made for Bob gives Eve nothing: it isn't signed for her, and even taking it
        // she gets a different secret.
        assert!(accept(&eve, alice.public(), &from_alice).is_err());

        // Nor can a half be combined with itself.
        let (half, _) = offer(&alice, bob.public(), false).unwrap();
        assert!(combine(&half, &half).is_err());
    }

    #[test]
    fn a_wrong_key_fails_to_decrypt() {
        let alice = UserSecret::generate();
        let bob = UserSecret::generate();
        let eve = UserSecret::generate();
        let sealed = encrypt(&test_pair(&alice, &bob), b"secret");
        assert!(decrypt(&test_pair(&eve, &bob), &sealed).is_err());
    }

    #[test]
    fn overhead_matches_the_ciphertext_expansion() {
        let key = [9u8; 32];
        for len in [0usize, 1, 64, 65536] {
            let sealed = encrypt(&key, &vec![0u8; len]);
            assert_eq!(sealed.len(), len + super::OVERHEAD);
        }
    }

    #[test]
    fn a_payload_round_trips_through_the_envelope() {
        use super::{DmMessageRef, DmPayload};

        let key = test_pair(&UserSecret::generate(), &UserSecret::generate());
        let (to_bob, to_alice) = (key, key);

        let text = DmPayload::Text {
            id: 7,
            text: "hello bob".to_string(),
        };
        let sealed = encrypt(&to_bob, &text.to_vec());
        // The words are not in the ciphertext, which is the whole point.
        assert!(!sealed.windows(9).any(|w| w == b"hello bob"));
        let opened = DmPayload::from_bytes(&decrypt(&to_alice, &sealed).unwrap()).unwrap();
        assert!(matches!(opened, DmPayload::Text { id: 7, text } if text == "hello bob"));

        let reaction = DmPayload::Reaction {
            target: DmMessageRef { id: 7, own: false },
            emoji: "👩🏽‍💻".to_string(),
            add: true,
        };
        let sealed = encrypt(&to_bob, &reaction.to_vec());
        // Nor is the emoji: a relay sees a sealed payload either way and cannot
        // tell a reaction from something said, let alone which emoji it was.
        let coder = "👩🏽‍💻".as_bytes();
        assert!(!sealed.windows(coder.len()).any(|w| w == coder));
        let opened = DmPayload::from_bytes(&decrypt(&to_alice, &sealed).unwrap()).unwrap();
        assert!(matches!(
            opened,
            DmPayload::Reaction {
                target: DmMessageRef { id: 7, own: false },
                emoji,
                add: true
            } if emoji == "👩🏽‍💻"
        ));
    }

    #[test]
    fn bytes_that_are_not_a_payload_are_told_apart_from_a_bad_key() {
        use super::DmPayload;

        // Decryption succeeding and the contents making no sense are different
        // failures, and the second one says so.
        assert!(DmPayload::from_bytes(&[0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    }
}
