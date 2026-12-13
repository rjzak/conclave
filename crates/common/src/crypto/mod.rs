// SPDX-License-Identifier: Apache-2.0

//! Cryptographic building blocks: the post-quantum algorithms, the identity keys built on them,
//! and their serialization.
//!
//! The end-to-end protocols that use them live alongside the features
//! they protect ([`crate::dm`], [`crate::group_dm`], [`crate::voice`]), and the transport
//! encryption in [`crate::net`].

/// Post-quantum primitives, from the `RustCrypto` project's `ml-dsa` and `ml-kem` crates
pub mod pqc;

/// Server and user identity keys
pub mod identity;

/// Serialization helpers for keys and signatures
pub mod serde;
