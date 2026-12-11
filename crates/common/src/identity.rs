// SPDX-License-Identifier: Apache-2.0

//! Identities: the post-quantum keys servers and users are known by.
//!
//! A server has an ML-DSA key, which signs its half of the transport handshake. A user has an
//! ML-DSA key, which signs the handshake, forum posts, group messages and the offers that set up
//! end-to-end keys with other users, and an ML-KEM key, which those offers are encapsulated to
//! (see [`crate::dm`]).
//!
//! Public keys are kept here in their encoded form. The `ml-dsa` and `ml-kem` key types carry
//! expanded matrices (tens of kilobytes) and have no `Eq`, while keys are compared, used to look
//! things up, and sent around in rosters. They are expanded only when used.

use crate::pqc::{
    EncodedMlDsaPublicKey, KEY_HASH_BYTES, KeyExport, KeyInit, Keypair, ML_DSA_PUBLIC_KEY_BYTES,
    ML_DSA_SEED_BYTES, ML_KEM_PUBLIC_KEY_BYTES, ML_KEM_SEED_BYTES, MlDsaPrivateKey, MlDsaPublicKey,
    MlDsaSeed, MlKemPrivateKey, MlKemPublicKey, MlKemSeed,
};

use std::fmt;

use base64::Engine;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

/// Serialize key bytes as base64 in human-readable formats (config files) and as bytes otherwise
/// (the wire).
fn serialize_key<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
    if s.is_human_readable() {
        s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(bytes))
    } else {
        s.serialize_bytes(bytes)
    }
}

/// Read key bytes written by [`serialize_key`]
fn deserialize_key<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
    use serde::de::Error;

    if deserializer.is_human_readable() {
        let text = String::deserialize(deserializer)?;
        base64::engine::general_purpose::STANDARD
            .decode(text)
            .map_err(Error::custom)
    } else {
        crate::serde::deserialize_bytes(deserializer)
    }
}

/// An ML-DSA-87 public key, kept in its 2592-byte encoded form.
///
/// [`Self::verifying_key`] expands it for checking signatures.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct IdentityKey(Box<EncodedMlDsaPublicKey>);

impl IdentityKey {
    /// The key from its encoding
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` isn't the length of an ML-DSA-87 public key.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let encoded = EncodedMlDsaPublicKey::try_from(bytes).map_err(|_| {
            anyhow::anyhow!(
                "Public key was {} bytes long instead of the expected {ML_DSA_PUBLIC_KEY_BYTES} bytes!",
                bytes.len()
            )
        })?;
        Ok(Self(Box::new(encoded)))
    }

    /// The encoded key
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The key, expanded for verifying signatures
    #[must_use]
    pub fn verifying_key(&self) -> MlDsaPublicKey {
        MlDsaPublicKey::decode(&self.0)
    }

    /// SHA-384 of the encoded key, which stands in for it where the key is too big to carry
    #[must_use]
    pub fn key_hash(&self) -> [u8; KEY_HASH_BYTES] {
        Sha384::digest(self.as_bytes()).into()
    }

    /// The [`Self::key_hash`] in hex, for people to compare
    #[must_use]
    pub fn fingerprint(&self) -> String {
        hex::encode(self.key_hash())
    }
}

impl From<&MlDsaPublicKey> for IdentityKey {
    fn from(key: &MlDsaPublicKey) -> Self {
        Self(Box::new(key.to_bytes()))
    }
}

impl fmt::Debug for IdentityKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "IdentityKey({})", self.fingerprint())
    }
}

impl Serialize for IdentityKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_key(self.as_bytes(), s)
    }
}

impl<'de> Deserialize<'de> for IdentityKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_key(deserializer)?;
        Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

/// An ML-KEM-1024 public (encapsulation) key, kept in its 1568-byte encoded form and checked to
/// be well formed.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct KemKey(Box<[u8; ML_KEM_PUBLIC_KEY_BYTES]>);

impl KemKey {
    /// The key from its encoding
    ///
    /// # Errors
    ///
    /// Returns an error if `bytes` isn't a well-formed ML-KEM-1024 public key.
    pub fn from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
        let bytes: [u8; ML_KEM_PUBLIC_KEY_BYTES] = bytes.try_into().map_err(|_| {
            anyhow::anyhow!(
                "Key exchange key was {} bytes long instead of the expected {ML_KEM_PUBLIC_KEY_BYTES} bytes!",
                bytes.len()
            )
        })?;
        let key = Self(Box::new(bytes));
        key.encapsulation_key()?;
        Ok(key)
    }

    /// The encoded key
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_slice()
    }

    /// The key, expanded for encapsulating to
    ///
    /// # Errors
    ///
    /// Returns an error if the key is malformed, which [`Self::from_bytes`] already rules out.
    pub fn encapsulation_key(&self) -> anyhow::Result<MlKemPublicKey> {
        MlKemPublicKey::new(&(*self.0).into())
            .map_err(|e| anyhow::anyhow!("Invalid key exchange key: {e}"))
    }
}

impl From<&MlKemPublicKey> for KemKey {
    fn from(key: &MlKemPublicKey) -> Self {
        Self(Box::new(key.to_bytes().into()))
    }
}

impl fmt::Debug for KemKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "KemKey({})",
            hex::encode(Sha384::digest(self.as_bytes()))
        )
    }
}

impl Serialize for KemKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        serialize_key(self.as_bytes(), s)
    }
}

impl<'de> Deserialize<'de> for KemKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes = deserialize_key(deserializer)?;
        Self::from_bytes(&bytes).map_err(serde::de::Error::custom)
    }
}

/// A user's public keys, as other users see them in the roster
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct UserKey {
    /// Signs the user's handshake, posts, group messages and key exchange offers
    pub signing: IdentityKey,

    /// What other users encapsulate key exchange secrets to
    pub kem: KemKey,
}

impl UserKey {
    /// SHA-384 over both keys: what the user is known by where the keys are too big to carry,
    /// such as the server's record of who reacted to a post.
    #[must_use]
    pub fn key_hash(&self) -> [u8; KEY_HASH_BYTES] {
        let mut hash = Sha384::new();
        hash.update(self.signing.as_bytes());
        hash.update(self.kem.as_bytes());
        hash.finalize().into()
    }

    /// The [`Self::key_hash`] in hex, for people to compare out of band. It covers both keys, so
    /// a server swapping in either of its own shows up.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        hex::encode(self.key_hash())
    }
}

/// A user's private keys
pub struct UserSecret {
    /// Signing key
    signing: MlDsaPrivateKey,

    /// Key exchange (decapsulation) key
    kem: MlKemPrivateKey,

    /// The public keys, derived once
    public: UserKey,
}

impl UserSecret {
    /// New random keys
    #[must_use]
    pub fn generate() -> Self {
        Self::from_parts(
            crate::pqc::Generate::generate(),
            crate::pqc::Generate::generate(),
        )
    }

    /// Keys from their two halves
    fn from_parts(signing: MlDsaPrivateKey, kem: MlKemPrivateKey) -> Self {
        let public = UserKey {
            signing: IdentityKey::from(&signing.verifying_key()),
            kem: KemKey::from(kem.encapsulation_key()),
        };
        Self {
            signing,
            kem,
            public,
        }
    }

    /// The signing key
    #[must_use]
    pub fn signing(&self) -> &MlDsaPrivateKey {
        &self.signing
    }

    /// The key exchange key
    #[must_use]
    pub fn kem(&self) -> &MlKemPrivateKey {
        &self.kem
    }

    /// The public keys
    #[must_use]
    pub fn public(&self) -> &UserKey {
        &self.public
    }
}

impl Clone for UserSecret {
    fn clone(&self) -> Self {
        Self::from_parts(
            MlDsaPrivateKey::from_seed(&self.signing.to_seed()),
            MlKemPrivateKey::new(&self.kem.to_bytes()),
        )
    }
}

impl fmt::Debug for UserSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserSecret")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl PartialEq for UserSecret {
    fn eq(&self, other: &Self) -> bool {
        self.public == other.public
    }
}

impl Eq for UserSecret {}

/// [`UserSecret`] as stored: the seed each key is derived from
#[derive(Serialize, Deserialize)]
struct StoredSecret {
    /// ML-DSA seed
    signing: Zeroizing<String>,

    /// ML-KEM seed
    kem: Zeroizing<String>,
}

impl Serialize for UserSecret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let engine = base64::engine::general_purpose::STANDARD;
        let seed = Zeroizing::new(self.signing.to_seed());
        let kem = Zeroizing::new(self.kem.to_bytes());
        StoredSecret {
            signing: Zeroizing::new(engine.encode(seed.as_slice())),
            kem: Zeroizing::new(engine.encode(kem.as_slice())),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for UserSecret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let engine = base64::engine::general_purpose::STANDARD;
        let stored = StoredSecret::deserialize(deserializer)?;

        let signing = Zeroizing::new(engine.decode(&*stored.signing).map_err(Error::custom)?);
        let signing = MlDsaSeed::try_from(signing.as_slice()).map_err(|_| {
            Error::custom(format!(
                "Signing key was {} bytes long instead of the expected {ML_DSA_SEED_BYTES} bytes!",
                signing.len()
            ))
        })?;

        let kem = Zeroizing::new(engine.decode(&*stored.kem).map_err(Error::custom)?);
        let kem = MlKemSeed::try_from(kem.as_slice()).map_err(|_| {
            Error::custom(format!(
                "Key exchange key was {} bytes long instead of the expected {ML_KEM_SEED_BYTES} bytes!",
                kem.len()
            ))
        })?;

        Ok(Self::from_parts(
            MlDsaPrivateKey::from_seed(&signing),
            MlKemPrivateKey::new(&kem),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::tcp::random_keypair;
    use crate::pqc::{Signer, Verifier};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Holder {
        key: IdentityKey,
    }

    #[test]
    fn identity_keys_round_trip_as_text_and_bytes() {
        let (private, public) = random_keypair();
        let holder = Holder {
            key: IdentityKey::from(&public),
        };

        let text = toml::to_string(&holder).unwrap();
        assert_eq!(toml::from_str::<Holder>(&text).unwrap(), holder);

        let bytes = postcard::to_stdvec(&holder).unwrap();
        assert!(bytes.len() < ML_DSA_PUBLIC_KEY_BYTES + 4, "sent as bytes");
        let received: Holder = postcard::from_bytes(&bytes).unwrap();
        assert_eq!(received, holder);

        let signature = private.sign(b"transcript");
        assert!(
            received
                .key
                .verifying_key()
                .verify(b"transcript", &signature)
                .is_ok()
        );
    }

    #[test]
    fn keys_of_other_lengths_are_rejected() {
        let text = format!(
            "key = \"{}\"",
            base64::engine::general_purpose::STANDARD.encode([7u8; 32])
        );
        assert!(toml::from_str::<Holder>(&text).is_err());
        assert!(IdentityKey::from_bytes(&[0u8; ML_DSA_PUBLIC_KEY_BYTES - 1]).is_err());
        assert!(KemKey::from_bytes(&[0u8; 32]).is_err());
    }

    #[test]
    fn user_secrets_round_trip_and_keep_their_public_keys() {
        #[derive(Serialize, Deserialize)]
        struct Config {
            identity: UserSecret,
        }

        let secret = UserSecret::generate();
        let text = toml::to_string(&Config {
            identity: secret.clone(),
        })
        .unwrap();
        let loaded: Config = toml::from_str(&text).unwrap();
        assert_eq!(loaded.identity.public(), secret.public());
        assert_ne!(UserSecret::generate().public(), secret.public());

        let user = postcard::to_stdvec(secret.public()).unwrap();
        let user: UserKey = postcard::from_bytes(&user).unwrap();
        assert_eq!(&user, secret.public());
        assert_eq!(user.fingerprint().len(), 2 * KEY_HASH_BYTES);
    }
}
