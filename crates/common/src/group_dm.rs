// SPDX-License-Identifier: Apache-2.0

//! End-to-end encryption for group direct messages.
//!
//! One-to-one messages use a key both sides derive with Diffie-Hellman (see
//! [`crate::dm`]). That doesn't stretch to three or more people, and a key
//! derived only from members' *public* keys would be one the relaying server
//! could derive too. Instead:
//!
//! - Whoever starts a group generates a random [`GroupKey`] and sends it to each
//!   member sealed with the key they already share one-to-one
//!   ([`seal_key`] / [`open_key`]). The server relays only ciphertext.
//! - A member adding someone later sends them the same key the same way. The key
//!   is not changed when someone joins or leaves: there is no history to protect
//!   from a newcomer, since nothing is kept, and the server stops relaying to
//!   whoever leaves.
//! - Every message is sealed once with the group key ([`seal`] / [`open`]), and
//!   signed inside the seal with the sender's identity key. All members hold the
//!   group key, so without the signature any of them could pass off a message as
//!   another's.
//!
//! Files are not sealed with the group key: each member is offered the file
//! separately over the one-to-one transfer, so each can accept or decline it on
//! their own.

use anyhow::{Result, anyhow, ensure};
use chacha20poly1305::aead::Generate;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::dm;
use crate::net::tcp::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

/// Identifies a group conversation. Chosen at random by whoever starts the
/// group, so the key can be bound to it before the server has seen it.
pub type GroupId = u64;

/// Most members a group conversation can have, its starter included.
pub const MAX_GROUP_MEMBERS: usize = 32;

/// Longest name a group conversation can be given, in bytes.
pub const MAX_GROUP_NAME_BYTES: usize = 100;

/// Tidy a group name as typed: surrounding space trimmed, and a blank one meaning
/// no name at all.
///
/// # Errors
///
/// Fails if the name is longer than [`MAX_GROUP_NAME_BYTES`].
pub fn normalize_group_name(name: &str) -> Result<Option<String>> {
    let name = name.trim();
    ensure!(
        name.len() <= MAX_GROUP_NAME_BYTES,
        "A group name can be at most {MAX_GROUP_NAME_BYTES} bytes"
    );
    Ok((!name.is_empty()).then(|| name.to_string()))
}

/// Domain separation for message signatures, so a signature made here can't be
/// replayed as one over anything else the identity key signs.
const SIGNATURE_CONTEXT: &[u8] = b"conclave-group-message";

/// Length of an ed25519 signature.
const SIGNATURE_LEN: usize = 64;

/// The symmetric key every member of one group conversation holds.
#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct GroupKey([u8; 32]);

impl GroupKey {
    /// A new random key, for a group that is just starting.
    #[must_use]
    pub fn generate() -> Self {
        Self(Generate::generate())
    }
}

impl std::fmt::Debug for GroupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GroupKey(..)")
    }
}

/// Randomly chosen id for a new group.
#[must_use]
pub fn new_group_id() -> GroupId {
    u64::from_be_bytes(Generate::generate())
}

/// What a sealed key grant holds: the key, the group it is for, so the relaying
/// server can't pass one group's key off as another's, and the group's current
/// name, so a newcomer knows it without the server ever seeing it.
#[derive(Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
struct KeyGrant {
    group: GroupId,
    key: GroupKey,
    name: Option<String>,
}

/// A group's key and name, as a member received them when they were added.
#[derive(Debug)]
pub struct GroupGrant {
    /// The group's key.
    pub key: GroupKey,
    /// The group's name when they were added, if it had one.
    pub name: Option<String>,
}

/// Seal a group's key, and its current name, for one member with the key the
/// sender shares with them one-to-one ([`dm::shared_key`]).
///
/// # Panics
///
/// Never in practice: these types always serialize.
#[must_use]
pub fn seal_key(
    pairwise: &[u8; 32],
    group: GroupId,
    key: &GroupKey,
    name: Option<&str>,
) -> Vec<u8> {
    let grant = KeyGrant {
        group,
        key: key.clone(),
        name: name.map(str::to_string),
    };
    let bytes = zeroize::Zeroizing::new(
        postcard::to_stdvec(&grant).expect("a key grant always serializes"),
    );
    dm::encrypt(pairwise, bytes.as_slice())
}

/// Open a key grant sealed by [`seal_key`].
///
/// # Errors
///
/// Fails if the grant wasn't sealed with `pairwise`, is for a different group,
/// or carries a name that is too long.
pub fn open_key(pairwise: &[u8; 32], group: GroupId, sealed: &[u8]) -> Result<GroupGrant> {
    let bytes = zeroize::Zeroizing::new(dm::decrypt(pairwise, sealed)?);
    let grant: KeyGrant =
        postcard::from_bytes(&bytes).map_err(|e| anyhow!("Unrecognised group key: {e}"))?;
    ensure!(grant.group == group, "Group key is for a different group");
    Ok(GroupGrant {
        key: grant.key.clone(),
        name: match &grant.name {
            Some(name) => normalize_group_name(name)?,
            None => None,
        },
    })
}

/// Which message in a group conversation a reaction is about: its author and the
/// number they gave it.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GroupMessageRef {
    /// Connection id of the message's author.
    pub author: u16,

    /// The number the author gave the message.
    pub id: u32,
}

/// What a group message's ciphertext holds once opened.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum GroupPayload {
    /// Something somebody said.
    Text {
        /// The sender's own number for this message, which a reaction can name.
        id: u32,

        /// The message.
        text: String,
    },

    /// An emoji put on an earlier message in this conversation, or taken back.
    Reaction {
        /// The message reacted to.
        target: GroupMessageRef,

        /// The emoji.
        emoji: String,

        /// Whether the reaction was added or taken back.
        add: bool,
    },

    /// The conversation's name changed. Any member may change it; `None`
    /// removes it, and the conversation is shown by its members' names instead.
    Rename {
        /// The new name, already normalized by [`normalize_group_name`].
        name: Option<String>,
    },
}

/// A payload and the sender's signature over it, which is what gets sealed.
#[derive(Deserialize, Serialize)]
struct Signed {
    payload: Vec<u8>,
    signature: Vec<u8>,
}

/// The bytes a sender signs: the context, the group, and the payload.
fn signed_bytes(group: GroupId, payload: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(SIGNATURE_CONTEXT.len() + 8 + payload.len());
    bytes.extend_from_slice(SIGNATURE_CONTEXT);
    bytes.extend_from_slice(&group.to_be_bytes());
    bytes.extend_from_slice(payload);
    bytes
}

/// Sign a payload with the sender's identity key and seal it with the group key.
///
/// # Panics
///
/// Never in practice: these types always serialize.
#[must_use]
pub fn seal(
    key: &GroupKey,
    group: GroupId,
    sender: &SigningKey,
    payload: &GroupPayload,
) -> Vec<u8> {
    let payload = postcard::to_stdvec(payload).expect("a group payload always serializes");
    let signature = sender.sign(&signed_bytes(group, &payload));
    let signed = Signed {
        payload,
        signature: signature.to_bytes().to_vec(),
    };
    dm::encrypt(
        &key.0,
        &postcard::to_stdvec(&signed).expect("a signed payload always serializes"),
    )
}

/// Open a message sealed by [`seal`], checking it was signed by `sender`.
///
/// # Errors
///
/// Fails if it wasn't sealed with this group's key, wasn't signed by `sender`
/// for this group, or isn't a payload this version understands.
pub fn open(
    key: &GroupKey,
    group: GroupId,
    sender: &VerifyingKey,
    sealed: &[u8],
) -> Result<GroupPayload> {
    let bytes = dm::decrypt(&key.0, sealed)?;
    let signed: Signed =
        postcard::from_bytes(&bytes).map_err(|e| anyhow!("Unrecognised group message: {e}"))?;
    let signature: [u8; SIGNATURE_LEN] = signed
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("Group message signature is malformed"))?;
    sender
        .verify(
            &signed_bytes(group, &signed.payload),
            &Signature::from_bytes(&signature),
        )
        .map_err(|_| anyhow!("Group message is not signed by its sender"))?;
    postcard::from_bytes(&signed.payload).map_err(|e| anyhow!("Unrecognised group message: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::tcp::random_keypair;

    fn text(id: u32, text: &str) -> GroupPayload {
        GroupPayload::Text {
            id,
            text: text.to_string(),
        }
    }

    /// The key reaches each member intact, and only for the group it was sent for.
    #[test]
    fn a_key_grant_opens_for_its_member_and_group_only() {
        let (alice, alice_public) = random_keypair();
        let (bob, bob_public) = random_keypair();
        let (eve, _) = random_keypair();
        let group = new_group_id();
        let key = GroupKey::generate();

        let sealed = seal_key(
            &dm::shared_key(&alice, &bob_public),
            group,
            &key,
            Some("Lunch crew"),
        );
        // The name travels inside the seal, out of the server's sight.
        assert!(!sealed.windows(10).any(|w| w == b"Lunch crew"));
        let opened = open_key(&dm::shared_key(&bob, &alice_public), group, &sealed).unwrap();
        assert_eq!(opened.key.0, key.0);
        assert_eq!(opened.name.as_deref(), Some("Lunch crew"));

        // Relabelled as another group: refused.
        assert!(open_key(&dm::shared_key(&bob, &alice_public), group + 1, &sealed).is_err());
        // Someone else's pairwise key: refused.
        assert!(open_key(&dm::shared_key(&eve, &alice_public), group, &sealed).is_err());

        // A group with no name grants none.
        let sealed = seal_key(&dm::shared_key(&alice, &bob_public), group, &key, None);
        let opened = open_key(&dm::shared_key(&bob, &alice_public), group, &sealed).unwrap();
        assert!(opened.name.is_none());
    }

    #[test]
    fn group_names_are_tidied_and_bounded() {
        assert_eq!(
            normalize_group_name("  Lunch crew \n").unwrap().as_deref(),
            Some("Lunch crew")
        );
        assert_eq!(normalize_group_name("   ").unwrap(), None);
        assert!(normalize_group_name(&"x".repeat(MAX_GROUP_NAME_BYTES)).is_ok());
        assert!(normalize_group_name(&"x".repeat(MAX_GROUP_NAME_BYTES + 1)).is_err());
    }

    #[test]
    fn a_member_reads_another_members_message() {
        let (alice, alice_public) = random_keypair();
        let group = new_group_id();
        let key = GroupKey::generate();

        let sealed = seal(&key, group, &alice, &text(3, "hello group"));
        assert!(!sealed.windows(11).any(|w| w == b"hello group"));
        let opened = open(&key, group, &alice_public, &sealed).unwrap();
        assert!(matches!(opened, GroupPayload::Text { id: 3, text } if text == "hello group"));

        let reaction = GroupPayload::Reaction {
            target: GroupMessageRef { author: 9, id: 3 },
            emoji: "🎉".to_string(),
            add: true,
        };
        let opened = open(
            &key,
            group,
            &alice_public,
            &seal(&key, group, &alice, &reaction),
        )
        .unwrap();
        assert!(matches!(
            opened,
            GroupPayload::Reaction { target: GroupMessageRef { author: 9, id: 3 }, emoji, add: true }
                if emoji == "🎉"
        ));
    }

    /// Every member holds the key, so only the signature says who wrote it.
    #[test]
    fn a_member_cannot_pass_a_message_off_as_another_members() {
        let (_alice, alice_public) = random_keypair();
        let (mallory, _) = random_keypair();
        let group = new_group_id();
        let key = GroupKey::generate();

        let forged = seal(&key, group, &mallory, &text(1, "from alice, honest"));
        assert!(open(&key, group, &alice_public, &forged).is_err());
    }

    #[test]
    fn a_message_does_not_open_elsewhere() {
        let (alice, alice_public) = random_keypair();
        let group = new_group_id();
        let key = GroupKey::generate();
        let sealed = seal(&key, group, &alice, &text(1, "hi"));

        // Another group's key, or replayed into another group: refused.
        assert!(open(&GroupKey::generate(), group, &alice_public, &sealed).is_err());
        assert!(open(&key, group + 1, &alice_public, &sealed).is_err());

        // Tampered: refused.
        let mut tampered = sealed.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(open(&key, group, &alice_public, &tampered).is_err());
    }

    #[test]
    fn a_group_key_is_not_printed() {
        let key = GroupKey::generate();
        assert_eq!(format!("{key:?}"), "GroupKey(..)");
    }
}
