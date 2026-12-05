// SPDX-License-Identifier: Apache-2.0

/// Default rekey interval (in messages)
pub const DEFAULT_REKEY_INTERVAL: u16 = 1000;

/// Protocol version
pub(crate) const VERSION: u8 = 1;

pub mod tcp;
pub mod udp;
