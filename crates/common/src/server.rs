// SPDX-License-Identifier: Apache-2.0

use crate::admin::server::{ClientAdminMessagesEncrypted, ServerAdminMessagesEncrypted};
use crate::crypto::identity::{KemKey, UserKey};
use crate::dm::PairOffer;
use crate::files::FileEntry;
use crate::forum::{ForumPost, ForumThreadInfo, ForumTopic, NewForumPost, NewForumThread};
use crate::group::GroupTag;
use crate::group_dm::GroupId;
use crate::net::udp::UdpTicket;
use crate::poll::{Poll, PollVote};
use crate::reaction::ReactionTally;
use crate::voice::{VoiceEvent, VoiceParticipant};

use std::collections::BTreeMap;

use jiff::{SignedDuration, Timestamp};
use semver::Version;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A server's public key
pub type ServerKey = crate::crypto::identity::IdentityKey;

/// Protocol for getting the server's public key
pub mod unencrypted {
    use anyhow::{Result, anyhow};
    use semver::Version;
    use serde::{Deserialize, Serialize};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::ServerKey;

    /// Unencrypted messages to the server
    #[derive(Debug, PartialEq, Eq, Copy, Clone, Serialize, Deserialize)]
    pub enum ClientToServer {
        /// Request the server's public key
        KeyRequest,

        /// Request the server's version
        VersionRequest,

        /// Switch to encrypted connection
        GoCrypto,
    }

    impl ClientToServer {
        /// Send the message to the server
        ///
        /// # Errors
        ///
        /// Networking errors are possible
        #[inline]
        pub async fn send(&self, stream: &mut TcpStream) -> Result<()> {
            let bytes = postcard::to_stdvec(&self)?;
            stream.write_u32(u32::try_from(bytes.len())?).await?;
            stream.write_all(&bytes).await?;

            Ok(())
        }

        /// Receive a message from the server
        ///
        /// # Errors
        ///
        /// Networking errors are possible
        #[inline]
        pub async fn receive(stream: &mut TcpStream) -> Result<Self> {
            let len = stream.read_u32().await?;
            let mut bytes = vec![0u8; len as usize];
            stream.read_exact(&mut bytes).await?;

            postcard::from_bytes(&bytes).map_err(|e| anyhow!("Failed to deserialize message: {e}"))
        }
    }

    /// Unencrypted messages from the server
    #[derive(Debug, PartialEq, Eq, Clone, Serialize, Deserialize)]
    pub enum ServerToClient {
        /// Server's public key
        PublicKey(ServerKey),

        /// Server's version
        Version(Version),
    }

    impl ServerToClient {
        /// Send the message to the client
        ///
        /// # Errors
        ///
        /// Networking errors are possible
        #[inline]
        pub async fn send(&self, stream: &mut TcpStream) -> Result<()> {
            let bytes = postcard::to_stdvec(&self)?;
            stream.write_u32(u32::try_from(bytes.len())?).await?;
            stream.write_all(&bytes).await?;

            Ok(())
        }

        /// Receive a message from the client
        ///
        /// # Errors
        ///
        /// Networking errors are possible
        #[inline]
        pub async fn receive(stream: &mut TcpStream) -> Result<Self> {
            let len = stream.read_u32().await?;
            let mut bytes = vec![0u8; len as usize];
            stream.read_exact(&mut bytes).await?;

            postcard::from_bytes(&bytes).map_err(|e| anyhow!("Failed to deserialize message: {e}"))
        }
    }
}

/// Server's information response, also used by the client to keep track
/// of servers
#[derive(Debug, Clone, Hash, Deserialize, Serialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct ServerInformation {
    /// Name of the server
    pub name: String,

    /// Description of the server
    pub description: String,

    /// Version of Conclave running the server
    pub version: Version,

    /// Whether the server allows guest users
    pub anonymous: bool,

    /// Number of users currently connected to the server
    pub users_connected: u32,

    /// URL of the server as advertised
    pub url: String,

    /// Public key
    pub key: ServerKey,

    /// Whether chat is enabled on the server
    pub chat_enabled: bool,

    /// Whether threaded discussions (forums) are enabled on the server
    pub forums_enabled: bool,

    /// Whether the server exposes a shared file directory
    pub sharing_enabled: bool,

    /// Whether chatrooms have voice: chat is enabled, an admin allows voice,
    /// and the server has its media (UDP) socket.
    pub voice_enabled: bool,

    /// Whether an admin allows voice. Voice may still be unavailable, if chat
    /// is disabled or the media socket couldn't be opened; see
    /// [`Self::voice_enabled`].
    pub voice_allowed: bool,
}

/// A chatroom the user is allowed to see and join.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChatroomInfo {
    /// Database id of the chatroom
    pub id: u16,

    /// Chatroom name
    pub name: String,

    /// Groups the room is restricted to; empty means every user on the server
    /// can join. A user only ever receives rooms they may join, so this says
    /// who *else* is able to read the room, not whether they may enter.
    pub restricted_to: Vec<GroupTag>,
}

/// A chatroom's current topic and who set it. Held only in server memory: it
/// survives the last member leaving but is lost when the server restarts.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChatTopic {
    /// The topic text.
    pub text: String,

    /// Display name of the user who set the topic.
    pub set_by: String,
}

/// Activity within a chatroom, pushed to its members. History is not preserved,
/// so these are only delivered live to members present at the time.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum ChatEvent {
    /// A user joined the room.
    Joined {
        /// Chatroom id
        room: u16,
        /// Joining user's display name
        display_name: String,
    },

    /// A user left the room.
    Left {
        /// Chatroom id
        room: u16,
        /// Leaving user's display name
        display_name: String,
    },

    /// A user posted a message.
    Message {
        /// Chatroom id
        room: u16,
        /// Id of the message for the purpose of reactions.
        id: u32,
        /// Author's display name
        display_name: String,
        /// Message text
        message: String,
        /// When the server received the message (UTC)
        #[serde(with = "jiff::fmt::serde::timestamp::second::required")]
        at: Timestamp,
    },

    /// A user put an emoji on a message, or took one back.
    ///
    /// The server relays these without keeping a tally of its own: chat has no
    /// history, so each client adds up the reactions to the messages it saw,
    /// and a client that was not there has nothing to add them to.
    Reaction {
        /// Chatroom id
        room: u16,
        /// The message reacted to
        message: u32,
        /// The emoji
        emoji: String,
        /// Connection id of the person reacting, so each client can recognise
        /// its own reaction and count one person once
        user: u16,
        /// That person's display name, for the list of who reacted
        display_name: String,
        /// Whether the reaction was added (`true`) or taken back (`false`)
        added: bool,
    },

    /// A user set (or, with empty text, cleared) the room's topic.
    Topic {
        /// Chatroom id
        room: u16,
        /// Display name of the user who changed the topic
        display_name: String,
        /// The new topic text; empty if the topic was cleared
        topic: String,
    },
}

/// User authentication
#[derive(Clone, Deserialize, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct UserAuthentication {
    /// User name
    pub username: String,

    /// Password
    pub password: String,
}

impl std::fmt::Debug for UserAuthentication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UserAuthentication({})", self.username)
    }
}

impl From<(String, String)> for UserAuthentication {
    fn from((username, password): (String, String)) -> Self {
        Self { username, password }
    }
}

impl From<(&str, &str)> for UserAuthentication {
    fn from((username, password): (&str, &str)) -> Self {
        Self {
            username: username.to_string(),
            password: password.to_string(),
        }
    }
}

/// Minutes of inactivity after which a user is considered idle (and their name
/// is greyed out in the clients).
pub const IDLE_TIMEOUT_MINUTES: SignedDuration = SignedDuration::from_mins(30);

/// Information about a connected user
#[derive(Clone, Debug, Hash, Deserialize, Serialize)]
pub struct ConnectedUser {
    /// Opaque handle for this connection, used to request more details about the
    /// user or (for administrators) to kick them.
    pub id: u16,

    /// Display name of the user which might be different from their username
    pub display_name: String,

    /// Whether the user is an administrator
    pub admin: bool,

    /// Time since the user connected
    #[serde(with = "crate::serde::duration_secs")]
    pub connected_since: SignedDuration,

    /// Time since the user was last active (sent anything but a keep-alive).
    #[serde(with = "crate::serde::duration_secs")]
    pub idle: SignedDuration,

    /// Name colour, mixed from the user's groups' colours (`None` if the user
    /// belongs to no coloured groups).
    pub color: Option<[u8; 3]>,

    /// User's ID, if authenticated.
    pub user_id: Option<u32>,

    /// The user's public keys: the signing key they presented in the handshake, and the key
    /// exchange key end-to-end keys with them are set up with (see [`crate::dm`]).
    pub identity: UserKey,

    /// The user's timezone as whole hours relative to GMT (e.g. `-5`, `2`), if
    /// shared. Other users compute the difference against their own.
    pub timezone: Option<i16>,

    /// The user's avatar as a small (32×32) PNG, if they shared one. Rendered
    /// next to their name in user lists and chat. Kept tiny because this struct
    /// is rebroadcast on every roster change; a future optimisation could fetch
    /// avatars on demand by hash instead of embedding them here.
    pub avatar: Option<Vec<u8>>,
}

/// Maximum size, in bytes, accepted for a shared avatar. A 32×32 PNG is only a
/// couple of kilobytes; this leaves generous headroom while rejecting abuse.
pub const MAX_AVATAR_BYTES: usize = 16 * 1024;

/// Maximum size, in bytes, accepted for a server banner. Banners are capped at
/// 512×128 pixels; this byte limit bounds even a photographic PNG.
pub const MAX_BANNER_BYTES: usize = 512 * 128;

/// Size of one chunk of a user-to-user file transfer, before encryption. The
/// sender splits the file into chunks this large and encrypts each separately,
/// so neither side needs the whole file resident in one buffer on the wire.
pub const DM_FILE_CHUNK_BYTES: usize = 64 * 1024;

/// Largest chunk a server will relay for a user-to-user file transfer: one
/// plaintext chunk plus the end-to-end encryption's per-payload overhead.
pub const MAX_DM_FILE_CHUNK_BYTES: usize = DM_FILE_CHUNK_BYTES + crate::dm::OVERHEAD;

/// Longest file name a server will relay with a file offer. The name is
/// end-to-end encrypted, so this bounds the ciphertext rather than the name.
pub const MAX_DM_FILE_NAME_BYTES: usize = 512;

/// How many file transfers one connection may have offered or in flight at
/// once. Bounds the state a single client can make a server hold.
pub const MAX_DM_FILE_TRANSFERS: usize = 8;

/// Extra, on-demand information about a connected user. The base fields (display
/// name, connection duration, timezone) are already carried by [`ConnectedUser`];
/// this holds what requires a lookup or elevated privileges.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct UserDetails {
    /// Connection handle this refers to (matches [`ConnectedUser::id`]).
    pub connection_id: u16,

    /// Groups the user belongs to (empty for unauthenticated guests).
    pub groups: Vec<String>,

    /// The user's login name. Only populated for administrators viewing an
    /// authenticated user.
    pub username: Option<String>,

    /// The user's IP address. Only populated for administrators.
    pub ip: Option<String>,

    /// The user's free-form profile text (a short bio or "about me"). Visible to
    /// any connected user. Empty if the user has not set one.
    pub profile: String,

    /// The user's shared links as a description → URL map (e.g. social media).
    /// Visible to any connected user. Empty if the user shared none.
    pub urls: BTreeMap<String, String>,
}

/// What a client sends when authenticating: how it wishes to appear to peers,
/// along with optional login credentials. On success the server replies with
/// [`ServerInformation`].
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AuthRequest {
    /// Display name to show to other users.
    pub display_name: String,

    /// Timezone as whole hours relative to GMT, if the user chose to share it.
    pub timezone: Option<i16>,

    /// A small (32×32) PNG avatar, if the user shared one.
    pub avatar: Option<Vec<u8>>,

    /// Free-form profile text (a short bio), served to peers on demand.
    pub profile: String,

    /// Shared links as a description → URL map, served to peers on demand.
    pub urls: BTreeMap<String, String>,

    /// Login credentials; `None` for an anonymous guest.
    pub auth: Option<UserAuthentication>,

    /// The user's key exchange key. With the signing key from the handshake, it makes up the
    /// identity other users see (see [`crate::dm`]).
    pub kem_key: KemKey,
}

/// Client to Server messages for encrypted connections
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub enum ServerMessagesEncrypted {
    /// Ask the server for information about itself
    ServerInformationRequest,

    /// Ask the server to describe itself without joining it, so a client can
    /// look a server up before deciding to connect. Unlike
    /// [`ServerMessagesEncrypted::ServerAuthenticationRequest`] this needs no
    /// identity key and adds no roster entry — the connection is answered and
    /// closed. Credentials are still supplied when the server admits no guests,
    /// since it will not describe itself to a caller it would not admit.
    ServerInformationQuery(Option<UserAuthentication>),

    /// User tries to authenticate, describing how they wish to appear (see
    /// [`AuthRequest`]). The server responds with Server Information on success.
    ///
    /// This is what joins a server, so it requires an identity key: the
    /// handshake must have carried one, or the server answers
    /// [`ServerError::IdentityKeyRequired`] instead. Peers derive the key that
    /// direct messages and files are encrypted to from it, so a member without
    /// one could only be written to in the clear.
    ServerAuthenticationRequest(AuthRequest),

    /// Ask the server for a list of connected users
    ListConnectedUsersRequest,

    /// Ask the server for extra details about a connected user, by connection id.
    UserDetailsRequest(u16),

    /// Ask the server for the chatrooms this user may access.
    ChatRoomsRequest,

    /// Join a chatroom by id (the server replies with the current member list).
    ChatJoin(u16),

    /// Leave a chatroom by id.
    ChatLeave(u16),

    /// Join a chatroom's voice by room id, leaving any other room's voice. The server answers
    /// with [`ClientMessagesEncrypted::VoiceJoined`], or an error.
    VoiceJoin(u16),

    /// Leave whichever room's voice this client is in.
    VoiceLeave,

    /// Give another participant in the same room's voice this client's key for the audio it
    /// sends, sealed for them with [`crate::voice::seal_key`]. Relayed as
    /// [`ClientMessagesEncrypted::VoiceKey`]; the server can't read it.
    VoiceKey {
        /// Connection id of the participant it's for
        to: u16,
        /// The sealed key, at most [`crate::voice::MAX_SEALED_KEY`] bytes
        sealed: Vec<u8>,
    },

    /// Post a message to a chatroom.
    ChatSend {
        /// Chatroom id
        room: u16,
        /// Message text
        message: String,
    },

    /// Put an emoji on a chat message, or take it back. The sender must be a
    /// member of the room.
    ChatReact {
        /// Chatroom id
        room: u16,
        /// The message to react to
        message: u32,
        /// The emoji
        emoji: String,
        /// Whether to add the reaction or take it back
        add: bool,
    },

    /// Set (or, with empty text, clear) a chatroom's topic. The sender must be a
    /// member of the room.
    ChatSetTopic {
        /// Chatroom id
        room: u16,
        /// New topic text; empty clears the topic
        topic: String,
    },

    /// Ask the server for the forum topics this user may access.
    ForumTopicsRequest,

    /// Ask the server for the threads within a forum topic.
    ForumThreadsRequest {
        /// Topic id
        topic: u32,
    },

    /// Open a thread: subscribe to its new posts and receive the current ones.
    ForumThreadOpen {
        /// Thread id
        thread: u32,
    },

    /// Close a thread: stop receiving its posts.
    ForumThreadClose {
        /// Thread id
        thread: u32,
    },

    /// Start a new thread within a topic.
    ForumNewThread(NewForumThread),

    /// Reply within a thread.
    ForumNewPost(NewForumPost),

    /// Delete a forum post by id (administrators only).
    ForumDeletePost {
        /// Post id
        post: u32,
    },

    /// Cast a ballot in a thread's poll. Exactly one option unless the poll is
    /// multiple-choice, and only once: a vote cannot be changed, because what
    /// it was is never recorded.
    ForumPollVote(PollVote),

    /// Put an emoji on a forum post, or take it back. Reacting again with the
    /// same emoji takes it back, so `add` says which way this one goes.
    ForumReact {
        /// The post to react to
        post: u32,
        /// The emoji
        emoji: String,
        /// Whether to add the reaction or take it back
        add: bool,
    },

    /// List a shared directory. `path` is relative to the share root, using `/`
    /// separators; an empty string is the root.
    FileListRequest {
        /// Directory path relative to the share root
        path: String,
    },

    /// Download a shared file. `path` is relative to the share root.
    FileDownloadRequest {
        /// File path relative to the share root
        path: String,
    },

    /// Begin uploading a file to `path` (relative to the share root). The server
    /// replies with [`ClientMessagesEncrypted::FileUploadReady`] or an error;
    /// chunks and [`ServerMessagesEncrypted::FileUploadEnd`] follow.
    FileUploadRequest {
        /// Destination path relative to the share root
        path: String,
        /// Total size of the upload in bytes
        size: u64,
    },

    /// A chunk of the file currently uploading, in order.
    FileUploadChunk {
        /// Raw file bytes
        data: Vec<u8>,
    },

    /// Marks the end of the current upload; the server finalizes the file.
    FileUploadEnd,

    /// Delete a shared file or empty directory (relative to the share root).
    FileDeleteRequest {
        /// Path relative to the share root
        path: String,
    },

    /// Create a new directory (relative to the share root). Requires the `Write`
    /// permission on the parent directory.
    FileMkdirRequest {
        /// Path of the directory to create, relative to the share root
        path: String,
    },

    /// Give another connected user this client's half of the key the two of them share (see
    /// [`crate::dm`]). Relayed as [`ClientMessagesEncrypted::PairOffered`].
    PairOffer {
        /// Recipient's connection id
        to: u16,
        /// The offer
        offer: PairOffer,
    },

    /// Send an encrypted  direct message to another connected user, by connection id.
    DirectMessage {
        /// Recipient's connection id
        to: u16,
        /// Message bytes as [`crate::dm`] ciphertext
        payload: Vec<u8>,
    },

    /// Offer to send a file to another connected user. The server checks `size`
    /// against its upload limit and relays the offer as
    /// [`ClientMessagesEncrypted::DirectFileOffered`]; nothing is sent until the
    /// recipient answers with [`ServerMessagesEncrypted::DirectFileAnswer`].
    DirectFileOffer {
        /// Recipient's connection id
        to: u16,
        /// Sender-chosen id, unique among that sender's live transfers
        transfer: u32,
        /// Size of the file in bytes, before encryption. Plaintext, because the
        /// relaying server enforces its limit against it.
        size: u64,
        /// File name, as [`crate::dm`] ciphertext
        name: Vec<u8>,
        /// The group conversation the file is shared in, if any; both users must
        /// be members of it. The transfer itself is one-to-one either way.
        group: Option<GroupId>,
    },

    /// Accept or decline a file another user offered.
    DirectFileAnswer {
        /// Offering user's connection id
        to: u16,
        /// Transfer id from the offer
        transfer: u32,
        /// Whether the file is accepted
        accept: bool,
    },

    /// A chunk of an accepted file transfer, in order. The server relays it
    /// verbatim, having only checked it against the offer's size.
    DirectFileChunk {
        /// Recipient's connection id
        to: u16,
        /// Transfer id from the offer
        transfer: u32,
        /// Chunk bytes, as [`crate::dm`] ciphertext
        data: Vec<u8>,
    },

    /// Marks the end of a file transfer; no further chunks follow.
    DirectFileEnd {
        /// Recipient's connection id
        to: u16,
        /// Transfer id from the offer
        transfer: u32,
    },

    /// Abandon a transfer before it completes. Either side may send it: the
    /// sender to withdraw, the receiver to give up on a transfer it accepted.
    DirectFileCancel {
        /// The other user's connection id
        to: u16,
        /// Transfer id from the offer
        transfer: u32,
        /// Whether the sender of this message is the one sending the file. Ids
        /// are only unique per sender, so both users may hold the same id at
        /// once — one in each direction — and this says which is meant.
        outgoing: bool,
    },

    /// Start a group conversation with this user as its first member, sending
    /// its key to each invited user. The server tells everyone the resulting
    /// membership with [`ClientMessagesEncrypted::GroupMembers`].
    GroupCreate {
        /// New group's id, chosen at random by its starter
        group: GroupId,
        /// The group key for each invited user
        invites: Vec<GroupKeyDelivery>,
    },

    /// Add users to a group conversation this user is a member of.
    GroupInvite {
        /// The group
        group: GroupId,
        /// The group key for each invited user
        invites: Vec<GroupKeyDelivery>,
    },

    /// Leave a group conversation.
    GroupLeave {
        /// The group
        group: GroupId,
    },

    /// Send a message or reaction to the other members of a group conversation.
    GroupMessage {
        /// The group
        group: GroupId,
        /// Sealed with the group key by [`crate::group_dm::seal`]
        payload: Vec<u8>,
    },

    /// Do nothing message to keep the connection alive.
    KeepAlive,

    /// Drop the connection.
    Disconnect,

    /// Container for administrative requests.
    AdministrativeRequest(ServerAdminMessagesEncrypted),
}

impl ServerMessagesEncrypted {
    /// Serialize with Postcard.
    ///
    /// # Panics
    ///
    /// A panic should be impossible.
    #[inline]
    #[must_use]
    #[track_caller]
    pub fn to_vec(&self) -> Vec<u8> {
        postcard::to_stdvec(&self).expect("`ServerMessagesEncrypted` failed to serialize")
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
}

/// Server to Client messages for encrypted connections
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub enum ClientMessagesEncrypted {
    /// Server's response with information about itself
    ServerInformationResponse(ServerInformation),

    /// Receive a list of connected users
    ListConnectedUsersResponse(Vec<ConnectedUser>),

    /// Extra details about a connected user, or `None` if that user is no longer
    /// connected.
    UserDetailsResponse(Option<UserDetails>),

    /// Server error response
    Error(ServerError),

    /// Do nothing message to keep the connection alive.
    KeepAlive,

    /// Drop the connection.
    Disconnect,

    /// Sent right after a successful authentication so the client knows who it
    /// is connected as and whether it holds administrator rights.
    SessionInfo {
        /// Authenticated user id, or `None` for an anonymous guest
        user_id: Option<u32>,
        /// Whether the authenticated user is an administrator
        admin: bool,
    },

    /// The chatrooms this user may access (or empty if chat is disabled).
    ChatRoomsResponse(Vec<ChatroomInfo>),

    /// Sent to a user who joined a chatroom: the room id, the display names of
    /// the members currently present, and the room's current topic (if any).
    ChatJoined {
        /// Chatroom id
        room: u16,
        /// Display names of the members currently in the room
        users: Vec<String>,
        /// The room's current topic, or `None` if unset
        topic: Option<ChatTopic>,
        /// Who is in the room's voice
        voice: Vec<VoiceParticipant>,
    },

    /// Live activity within a chatroom the user is a member of.
    ChatActivity(ChatEvent),

    /// This client joined a room's voice: how to connect the media socket, and who is there.
    VoiceJoined {
        /// Chatroom id
        room: u16,
        /// UDP port of the server's media socket, at the same address as this connection
        port: u16,
        /// Keys for the media socket, for this join only
        ticket: UdpTicket,
        /// Everyone else already in the room's voice
        participants: Vec<VoiceParticipant>,
    },

    /// This client isn't in a room's voice: the server refused a
    /// [`ServerMessagesEncrypted::VoiceJoin`], or took the client out (the room was deleted, or
    /// chat disabled). Not sent in answer to [`ServerMessagesEncrypted::VoiceLeave`].
    VoiceEnded {
        /// Chatroom id
        room: u16,
        /// Why, for showing to the user
        reason: String,
    },

    /// Someone joined or left the voice of a room this client is in (in text chat or voice).
    VoiceActivity(VoiceEvent),

    /// Another participant's key for the audio they send, sealed for this client (see
    /// [`ServerMessagesEncrypted::VoiceKey`]).
    VoiceKey {
        /// Connection id of the participant whose key it is
        from: u16,
        /// The room whose voice both are in
        room: u16,
        /// The sealed key; open with [`crate::voice::open_key`]
        sealed: Vec<u8>,
    },

    /// The forum topics this user may access (empty if forums are disabled).
    ForumTopicsResponse(Vec<ForumTopic>),

    /// The threads within a forum topic.
    ForumThreadsResponse {
        /// Topic id
        topic: u32,
        /// Threads in the topic, newest activity first
        threads: Vec<ForumThreadInfo>,
    },

    /// The posts within a thread the user opened.
    ForumThreadResponse {
        /// Thread id
        thread: u32,
        /// Posts in the thread, in creation order
        posts: Vec<ForumPost>,
        /// The thread's poll, as this user may see it, if it has one
        poll: Option<Poll>,
    },

    /// A new thread was created in a topic the user may see.
    ForumThreadEvent {
        /// Topic id
        topic: u32,
        /// The new thread
        thread: ForumThreadInfo,
    },

    /// A new post arrived in a thread the user has open.
    ForumPostEvent {
        /// The new post
        post: ForumPost,
    },

    /// A thread's poll changed — someone voted, or the reader just did. Sent
    /// to each viewer separately because what a poll looks like depends on who
    /// is looking: whether they have voted, and whether they may see the tally.
    ForumPollUpdate {
        /// Thread the poll belongs to
        thread: u32,
        /// The poll, as this user may see it
        poll: Poll,
    },

    /// A post's reactions changed. Sent to each viewer separately, because
    /// whether a reaction is the reader's own differs from reader to reader.
    ForumPostReactions {
        /// Thread the post belongs to
        thread: u32,
        /// The post
        post: u32,
        /// The post's reactions, as this user may see them
        reactions: Vec<ReactionTally>,
    },

    /// A post was deleted from a thread the user has open.
    ForumPostDeleted {
        /// Thread the post belonged to
        thread: u32,
        /// Deleted post id
        post: u32,
    },

    /// The server's banner image (a 512×128 PNG), or `None` if unset. Pushed on
    /// connect and whenever an administrator changes it.
    ServerBannerResponse(Option<Vec<u8>>),

    /// A shared-directory listing.
    FileListResponse {
        /// Directory path relative to the share root that was listed
        path: String,
        /// The directory's entries (excluding hidden ACL files)
        entries: Vec<FileEntry>,
    },

    /// Marks the start of a file download; chunks follow in order, then
    /// [`ClientMessagesEncrypted::FileDownloadEnd`].
    FileDownloadBegin {
        /// File path relative to the share root
        path: String,
        /// Total size of the file in bytes
        size: u64,
    },

    /// A chunk of the file currently downloading, delivered in order.
    FileDownloadChunk {
        /// Raw file bytes
        data: Vec<u8>,
    },

    /// Marks the end of the current file download.
    FileDownloadEnd,

    /// The server accepted an upload request; the client may stream chunks.
    FileUploadReady,

    /// The server finalized an upload successfully.
    FileUploadComplete,

    /// Another user's half of the key the two of you share (see [`crate::dm`]).
    PairOffered {
        /// Sender's connection id
        from: u16,
        /// The offer
        offer: PairOffer,
    },

    /// A direct message relayed from another connected user.
    DirectMessageReceived {
        /// Sender's connection id
        from: u16,
        /// Sender's display name
        from_display_name: String,
        /// Message bytes, as [`crate::dm`] ciphertext
        payload: Vec<u8>,
    },

    /// Another user offers to send a file. The recipient replies with
    /// [`ServerMessagesEncrypted::DirectFileAnswer`]; declining ends it there.
    ///
    /// `name`, and every chunk that follows, is always end-to-end encrypted —
    /// so a recipient that cannot decrypt the name has been sent something it
    /// should refuse rather than display.
    DirectFileOffered {
        /// Offering user's connection id
        from: u16,
        /// Offering user's display name
        from_display_name: String,
        /// Transfer id, unique among that sender's live transfers
        transfer: u32,
        /// Size of the file in bytes, before encryption
        size: u64,
        /// File name, as [`crate::dm`] ciphertext
        name: Vec<u8>,
        /// The group conversation the file is shared in, if any
        group: Option<GroupId>,
    },

    /// The recipient's answer to a file this user offered.
    DirectFileAnswered {
        /// Answering user's connection id
        from: u16,
        /// Transfer id from the offer
        transfer: u32,
        /// Whether the file was accepted
        accept: bool,
    },

    /// A chunk of a file transfer this user accepted, delivered in order.
    DirectFileChunk {
        /// Sending user's connection id
        from: u16,
        /// Transfer id from the offer
        transfer: u32,
        /// Chunk bytes, as [`crate::dm`] ciphertext
        data: Vec<u8>,
    },

    /// Marks the end of a file transfer; the received file is complete.
    DirectFileEnded {
        /// Sending user's connection id
        from: u16,
        /// Transfer id from the offer
        transfer: u32,
    },

    /// A file transfer will not complete: the server refused it, the other user
    /// cancelled or disconnected, or the stream broke its own offer.
    DirectFileFailed {
        /// The other user's connection id
        peer: u16,
        /// Transfer id from the offer
        transfer: u32,
        /// Whether this user was the one sending the file
        outgoing: bool,
        /// Human-readable reason, written by this server (never by the peer)
        reason: String,
    },

    /// Container for administrative responses.
    AdministrativeResponse(ClientAdminMessagesEncrypted),

    /// A message an administrator sent to everyone on the server, such as a warning that it is
    /// going down. Shown to the user as a pop-up.
    Broadcast {
        /// Message contents
        message: String,

        /// When the administrator sent it, as whole seconds since the Unix epoch on the wire
        #[serde(with = "jiff::fmt::serde::timestamp::second::required")]
        timestamp: Timestamp,

        /// If the broadcast was sent from the console rather than a logged-in admin
        console: bool,
    },

    /// Another user added this user to a group conversation.
    GroupInvited {
        /// The group
        group: GroupId,
        /// Connection id of whoever added this user; the key is sealed with the
        /// key this user shares with them
        from: u16,
        /// The group key, sealed by [`crate::group_dm::seal_key`]
        key: Vec<u8>,
    },

    /// A group conversation's members, sent to all of them whenever it changes.
    GroupMembers {
        /// The group
        group: GroupId,
        /// Members, in the order they joined
        members: Vec<GroupMember>,
    },

    /// A message or reaction relayed from another member of a group conversation.
    GroupMessageReceived {
        /// The group
        group: GroupId,
        /// Sender's connection id
        from: u16,
        /// Sealed with the group key by [`crate::group_dm::seal`]
        payload: Vec<u8>,
    },

    /// The server refused a group request.
    GroupFailed {
        /// The group
        group: GroupId,
        /// Human-readable reason, written by the server
        reason: String,
    },
}

/// A group key sealed for one invited user.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GroupKeyDelivery {
    /// Invited user's connection id
    pub to: u16,
    /// The group key, sealed by [`crate::group_dm::seal_key`] with the key the
    /// inviter shares with them
    pub key: Vec<u8>,
}

/// A member of a group conversation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GroupMember {
    /// Connection id
    pub id: u16,
    /// Display name
    pub display_name: String,
}

impl ClientMessagesEncrypted {
    /// Serialize with Postcard.
    ///
    /// # Panics
    ///
    /// A panic should be impossible.
    #[inline]
    #[must_use]
    #[track_caller]
    pub fn to_vec(&self) -> Vec<u8> {
        postcard::to_stdvec(&self).expect("`ClientMessagesEncrypted` failed to serialize")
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
}

/// Server error responses
#[derive(Debug, Deserialize, Serialize)]
#[non_exhaustive]
pub enum ServerError {
    /// Authentication was incorrect
    AuthenticationFailed,

    /// No authentication provided when this is required
    AuthenticationRequired,

    /// The client tried to join without having presented an identity key during
    /// the handshake. Conclave requires one of every member so that direct
    /// messages and files are always end-to-end encrypted. Asking a server to
    /// describe itself does not need one.
    IdentityKeyRequired,

    /// The action requires administrator privileges
    NotAuthorized,

    /// The maximum number of clients has been reached
    AtCapacity,

    /// An administrative action failed; the string carries a human-readable reason
    ActionFailed(String),
}

impl std::fmt::Display for ServerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerError::AuthenticationFailed => write!(f, "Authentication failed"),
            ServerError::AuthenticationRequired => write!(f, "Authentication required"),
            ServerError::IdentityKeyRequired => {
                write!(f, "An identity key is required to connect")
            }
            ServerError::NotAuthorized => write!(f, "Administrator privileges required"),
            ServerError::AtCapacity => write!(f, "Server at capacity"),
            ServerError::ActionFailed(reason) => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for ServerError {}
