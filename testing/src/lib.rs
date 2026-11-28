// SPDX-License-Identifier: Apache-2.0

#![deny(clippy::all)]
//#![deny(clippy::cargo)]
#![deny(clippy::pedantic)]
#![allow(clippy::assert_is_empty)]
#![forbid(unsafe_code)]

//! This crate is solely used for testing purposes.

#[cfg(test)]
mod testing;

#[cfg(test)]
mod wire;
