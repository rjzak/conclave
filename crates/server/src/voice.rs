// SPDX-License-Identifier: Apache-2.0

//! Who is in which chatroom's voice, and where to forward each speaker's packets.
//!
//! The server never decodes audio. Each packet from a client's media session is stamped with the
//! client's connection id and sent on to everyone else in the same room's voice.

use conclave_common::net::udp::SessionId;
use conclave_common::voice::VoiceParticipant;

use std::collections::HashMap;

/// One client in a room's voice
#[derive(Clone, Debug)]
pub(crate) struct VoiceMember {
    /// Chatroom id
    pub room: u16,

    /// The client's media session
    pub session: SessionId,

    /// Display name, for the participant lists
    pub display_name: String,
}

/// Everyone in voice, in every room
#[derive(Debug, Default)]
pub(crate) struct VoiceRooms {
    /// Connection id → membership. A client is in at most one room's voice.
    members: HashMap<u16, VoiceMember>,

    /// Media session → connection id
    sessions: HashMap<SessionId, u16>,
}

impl VoiceRooms {
    /// Put a connection in a room's voice. Returns the membership it had before, if any, which
    /// it no longer has.
    pub fn join(&mut self, connection: u16, member: VoiceMember) -> Option<VoiceMember> {
        let previous = self.leave(connection);
        self.sessions.insert(member.session, connection);
        self.members.insert(connection, member);
        previous
    }

    /// Take a connection out of voice. Returns the membership it had, if any.
    pub fn leave(&mut self, connection: u16) -> Option<VoiceMember> {
        let member = self.members.remove(&connection)?;
        self.sessions.remove(&member.session);
        Some(member)
    }

    /// Take everyone out of a room's voice, or every room's if `room` is `None`. Returns who was
    /// removed.
    pub fn clear(&mut self, room: Option<u16>) -> Vec<(u16, VoiceMember)> {
        let ids: Vec<u16> = self
            .members
            .iter()
            .filter(|(_, member)| room.is_none_or(|room| member.room == room))
            .map(|(id, _)| *id)
            .collect();
        ids.into_iter()
            .filter_map(|id| self.leave(id).map(|member| (id, member)))
            .collect()
    }

    /// Everyone in a room's voice
    pub fn participants(&self, room: u16) -> Vec<VoiceParticipant> {
        let mut participants: Vec<_> = self
            .members
            .iter()
            .filter(|(_, member)| member.room == room)
            .map(|(id, member)| VoiceParticipant {
                id: *id,
                display_name: member.display_name.clone(),
            })
            .collect();
        participants.sort_by_key(|participant| participant.id);
        participants
    }

    /// The room whose voice a connection is in
    pub fn room_of(&self, connection: u16) -> Option<u16> {
        self.members.get(&connection).map(|member| member.room)
    }

    /// Connection ids of everyone in a room's voice
    pub fn connections(&self, room: u16) -> impl Iterator<Item = u16> + '_ {
        self.members
            .iter()
            .filter(move |(_, member)| member.room == room)
            .map(|(id, _)| *id)
    }

    /// For a packet from a media session: the sender's connection id, and the sessions to
    /// forward it to. `None` if the session isn't in voice.
    pub fn route(&self, session: SessionId) -> Option<(u16, Vec<SessionId>)> {
        let sender = *self.sessions.get(&session)?;
        let room = self.members.get(&sender)?.room;
        let targets = self
            .members
            .iter()
            .filter(|(id, member)| **id != sender && member.room == room)
            .map(|(_, member)| member.session)
            .collect();
        Some((sender, targets))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use conclave_common::net::udp::UdpTicket;

    fn member(room: u16) -> VoiceMember {
        VoiceMember {
            room,
            session: UdpTicket::generate().session_id(),
            display_name: format!("someone in {room}"),
        }
    }

    #[test]
    fn packets_go_to_everyone_else_in_the_room() {
        let mut rooms = VoiceRooms::default();
        let a = member(1);
        let b = member(1);
        let c = member(2);
        rooms.join(10, a.clone());
        rooms.join(11, b.clone());
        rooms.join(12, c.clone());

        let (sender, targets) = rooms.route(a.session).unwrap();
        assert_eq!(sender, 10);
        assert_eq!(targets, vec![b.session]);

        let (_, targets) = rooms.route(c.session).unwrap();
        assert_eq!(targets, Vec::<SessionId>::new());

        assert_eq!(
            rooms
                .participants(1)
                .iter()
                .map(|p| p.id)
                .collect::<Vec<_>>(),
            vec![10, 11]
        );
    }

    #[test]
    fn joining_another_room_leaves_the_first() {
        let mut rooms = VoiceRooms::default();
        let first = member(1);
        rooms.join(10, first.clone());
        let previous = rooms.join(10, member(2)).unwrap();
        assert_eq!(previous.room, 1);
        assert!(rooms.route(first.session).is_none());
        assert_eq!(rooms.participants(1), Vec::new());
        assert_eq!(rooms.participants(2).len(), 1);
    }

    #[test]
    fn clearing_a_room_leaves_the_others() {
        let mut rooms = VoiceRooms::default();
        rooms.join(10, member(1));
        rooms.join(11, member(1));
        rooms.join(12, member(2));
        let removed = rooms.clear(Some(1));
        assert_eq!(removed.len(), 2);
        assert_eq!(rooms.participants(2).len(), 1);
        assert_eq!(rooms.clear(None).len(), 1);
        assert!(rooms.leave(12).is_none());
    }
}
