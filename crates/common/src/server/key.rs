// SPDX-License-Identifier: Apache-2.0

//! A server's identity: the public half of its ML-DSA key.

use crate::pqc::{
    EncodedMlDsaPublicKey, KEY_HASH_BYTES, KeyExport, ML_DSA_PUBLIC_KEY_BYTES, MlDsaPublicKey,
};

use std::fmt;

use base64::Engine;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha384};

/// A server's public key, kept in its 2592-byte encoded form.
///
/// An [`MlDsaPublicKey`] carries the expanded public matrix (tens of kilobytes) and has no `Eq`,
/// while clients compare server keys, use them to look things up, and receive many of them in
/// tracker listings. So this holds only the encoding, and [`Self::verifying_key`] expands it for
/// the one place that needs it: checking the server's signature during the handshake.
///
/// It serializes as base64 in human-readable formats (config files) and as bytes otherwise (the
/// wire).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ServerKey(Box<EncodedMlDsaPublicKey>);

impl ServerKey {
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

impl From<&MlDsaPublicKey> for ServerKey {
    fn from(key: &MlDsaPublicKey) -> Self {
        Self(Box::new(key.to_bytes()))
    }
}

impl fmt::Debug for ServerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ServerKey({})", self.fingerprint())
    }
}

impl Serialize for ServerKey {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if s.is_human_readable() {
            s.serialize_str(&base64::engine::general_purpose::STANDARD.encode(self.as_bytes()))
        } else {
            s.serialize_bytes(self.as_bytes())
        }
    }
}

impl<'de> Deserialize<'de> for ServerKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        let bytes = if deserializer.is_human_readable() {
            let text = String::deserialize(deserializer)?;
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .map_err(Error::custom)?
        } else {
            crate::serde::deserialize_bytes(deserializer)?
        };
        Self::from_bytes(&bytes).map_err(Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::tcp::random_keypair_mldsa;
    use crate::pqc::{Signer, Verifier};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Holder {
        key: ServerKey,
    }

    #[test]
    fn round_trips_as_text_and_bytes() {
        let (private, public) = random_keypair_mldsa();
        let holder = Holder {
            key: ServerKey::from(&public),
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
    fn rejects_other_lengths() {
        // An ed25519-sized key
        let text = format!(
            "key = \"{}\"",
            base64::engine::general_purpose::STANDARD.encode([7u8; 32])
        );
        assert!(toml::from_str::<Holder>(&text).is_err());
        assert!(ServerKey::from_bytes(&[0u8; ML_DSA_PUBLIC_KEY_BYTES - 1]).is_err());
    }
}
