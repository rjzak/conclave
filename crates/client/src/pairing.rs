// SPDX-License-Identifier: Apache-2.0

//! The end-to-end key this client shares with each other user on a server, and the exchange that
//! sets it up (see [`conclave_common::dm`]).
//!
//! Whoever needs the key first sends an offer and waits; the other side answers with an offer of
//! its own marked as a reply, and both derive the key from the two. A reply is never answered, so
//! if both sides start at once their offers cross and they still agree, and nothing can bounce
//! back and forth.
//!
//! Keys are held per connection id, along with the keys that peer had in the roster when the
//! exchange started. A connection id taken over by someone else, or a peer whose keys change, so
//! never gets the old key.

use conclave_common::crypto::identity::{UserKey, UserSecret};
use conclave_common::dm::{self, PairHalf, PairOffer};

use std::collections::HashMap;

use anyhow::Result;
use zeroize::Zeroizing;

/// Where the exchange with one peer stands
enum State {
    /// Our offer is out, and we're waiting for theirs
    Pending(PairHalf),

    /// The key is agreed
    Ready(Zeroizing<[u8; 32]>),
}

/// The exchange with one peer
struct Pair {
    /// The peer's keys, as the roster had them
    peer: UserKey,

    /// Where it stands
    state: State,
}

/// The keys shared with each peer
#[derive(Default)]
pub(crate) struct PairKeys {
    /// Connection id → exchange
    pairs: HashMap<u16, Pair>,
}

impl PairKeys {
    /// The key shared with `peer`, if agreed with the user who has `identity`
    pub fn key(&self, peer: u16, identity: &UserKey) -> Option<[u8; 32]> {
        match self.pairs.get(&peer) {
            Some(Pair {
                peer: known,
                state: State::Ready(key),
            }) if known == identity => Some(**key),
            _ => None,
        }
    }

    /// Start an exchange with `peer`, giving the offer to send them. `None` if one is already
    /// under way or done.
    ///
    /// # Errors
    ///
    /// Returns an error if `identity`'s key exchange key is malformed.
    pub fn start(
        &mut self,
        me: &UserSecret,
        peer: u16,
        identity: &UserKey,
    ) -> Result<Option<PairOffer>> {
        if self
            .pairs
            .get(&peer)
            .is_some_and(|pair| pair.peer == *identity)
        {
            return Ok(None);
        }
        let (half, offer) = dm::offer(me, identity, false)?;
        self.pairs.insert(
            peer,
            Pair {
                peer: identity.clone(),
                state: State::Pending(half),
            },
        );
        Ok(Some(offer))
    }

    /// Take an offer from `peer`, giving the reply to send them, if any.
    ///
    /// # Errors
    ///
    /// Returns an error if the offer isn't validly signed by `identity`.
    pub fn receive(
        &mut self,
        me: &UserSecret,
        peer: u16,
        identity: &UserKey,
        offer: &PairOffer,
    ) -> Result<Option<PairOffer>> {
        let theirs = dm::accept(me, identity, offer)?;
        let ours = match self.pairs.remove(&peer) {
            Some(Pair {
                peer: known,
                state: State::Pending(ours),
            }) if known == *identity => Some(ours),
            previous => {
                if offer.reply {
                    // A reply to an offer we no longer have: nothing to combine it with.
                    if let Some(previous) = previous {
                        self.pairs.insert(peer, previous);
                    }
                    return Ok(None);
                }
                None
            }
        };

        let (ours, reply) = if let Some(ours) = ours {
            (ours, None)
        } else {
            let (ours, reply) = dm::offer(me, identity, true)?;
            (ours, Some(reply))
        };
        let key = dm::combine(&ours, &theirs)?;
        self.pairs.insert(
            peer,
            Pair {
                peer: identity.clone(),
                state: State::Ready(key),
            },
        );
        Ok(reply)
    }

    /// Give up on an exchange with `peer` that hasn't finished, so the next attempt starts over
    pub fn abandon(&mut self, peer: u16, identity: &UserKey) {
        if self
            .pairs
            .get(&peer)
            .is_some_and(|pair| pair.peer == *identity && matches!(pair.state, State::Pending(_)))
        {
            self.pairs.remove(&peer);
        }
    }

    /// Forget `peer`, who left
    #[cfg(test)]
    pub fn remove(&mut self, peer: u16) {
        self.pairs.remove(&peer);
    }

    /// Forget every peer the roster no longer has with the same keys
    pub fn keep_only(&mut self, in_roster: impl Fn(u16, &UserKey) -> bool) {
        self.pairs.retain(|id, pair| in_roster(*id, &pair.peer));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two users, each with the other as peer 1
    fn users() -> (UserSecret, UserSecret, PairKeys, PairKeys) {
        (
            UserSecret::generate(),
            UserSecret::generate(),
            PairKeys::default(),
            PairKeys::default(),
        )
    }

    #[test]
    fn an_offer_and_its_reply_agree_a_key() {
        let (ada, grace, mut at_ada, mut at_grace) = users();

        let offer = at_ada.start(&ada, 1, grace.public()).unwrap().unwrap();
        assert!(
            at_ada.key(1, grace.public()).is_none(),
            "not until the reply"
        );
        assert!(
            at_ada.start(&ada, 1, grace.public()).unwrap().is_none(),
            "one offer at a time"
        );

        let reply = at_grace
            .receive(&grace, 1, ada.public(), &offer)
            .unwrap()
            .unwrap();
        assert!(reply.reply);
        assert!(
            at_ada
                .receive(&ada, 1, grace.public(), &reply)
                .unwrap()
                .is_none(),
            "replies aren't answered"
        );

        let key = at_ada.key(1, grace.public()).unwrap();
        assert_eq!(at_grace.key(1, ada.public()), Some(key));
    }

    #[test]
    fn offers_that_cross_agree_without_more_messages() {
        let (ada, grace, mut at_ada, mut at_grace) = users();
        let from_ada = at_ada.start(&ada, 1, grace.public()).unwrap().unwrap();
        let from_grace = at_grace.start(&grace, 1, ada.public()).unwrap().unwrap();

        assert!(
            at_ada
                .receive(&ada, 1, grace.public(), &from_grace)
                .unwrap()
                .is_none()
        );
        assert!(
            at_grace
                .receive(&grace, 1, ada.public(), &from_ada)
                .unwrap()
                .is_none()
        );
        assert_eq!(at_ada.key(1, grace.public()), at_grace.key(1, ada.public()));
        assert!(at_ada.key(1, grace.public()).is_some());
    }

    #[test]
    fn a_new_offer_replaces_the_key_and_stale_replies_are_ignored() {
        let (ada, grace, mut at_ada, mut at_grace) = users();
        let offer = at_ada.start(&ada, 1, grace.public()).unwrap().unwrap();
        let reply = at_grace
            .receive(&grace, 1, ada.public(), &offer)
            .unwrap()
            .unwrap();
        at_ada.receive(&ada, 1, grace.public(), &reply).unwrap();
        let first = at_ada.key(1, grace.public()).unwrap();

        // The same reply again changes nothing.
        at_ada.receive(&ada, 1, grace.public(), &reply).unwrap();
        assert_eq!(at_ada.key(1, grace.public()), Some(first));

        // Grace starts over (say she lost the key): Ada answers, and both move to a new key.
        at_grace.remove(1);
        let offer = at_grace.start(&grace, 1, ada.public()).unwrap().unwrap();
        let reply = at_ada
            .receive(&ada, 1, grace.public(), &offer)
            .unwrap()
            .unwrap();
        at_grace.receive(&grace, 1, ada.public(), &reply).unwrap();
        let second = at_ada.key(1, grace.public()).unwrap();
        assert_ne!(first, second);
        assert_eq!(at_grace.key(1, ada.public()), Some(second));
    }

    #[test]
    fn a_key_belongs_to_the_identity_it_was_agreed_with() {
        let (ada, grace, mut at_ada, mut at_grace) = users();
        let eve = UserSecret::generate();
        let offer = at_ada.start(&ada, 1, grace.public()).unwrap().unwrap();
        let reply = at_grace
            .receive(&grace, 1, ada.public(), &offer)
            .unwrap()
            .unwrap();
        at_ada.receive(&ada, 1, grace.public(), &reply).unwrap();

        // Someone else with connection id 1 doesn't get Grace's key.
        assert!(at_ada.key(1, eve.public()).is_none());
        // Nor can Eve pass an offer off as Grace's.
        let (_, forged) = dm::offer(&eve, ada.public(), false).unwrap();
        assert!(at_ada.receive(&ada, 1, grace.public(), &forged).is_err());
        assert!(
            at_ada.key(1, grace.public()).is_some(),
            "a bad offer changes nothing"
        );
    }

    #[test]
    fn an_abandoned_exchange_can_start_again() {
        let (ada, grace, mut at_ada, _) = users();
        assert!(at_ada.start(&ada, 1, grace.public()).unwrap().is_some());
        at_ada.abandon(1, grace.public());
        assert!(at_ada.start(&ada, 1, grace.public()).unwrap().is_some());
    }
}
