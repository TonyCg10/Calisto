//! Calisto root service library: loader, caches, resolved client, socket, polkit and the service loop.

// Test fakes are filled in field by field; that reads better than struct-update syntax.
#![cfg_attr(test, allow(clippy::field_reassign_with_default))]

pub mod cgroups;
pub mod daemon;
pub mod enforce;
pub mod exes;
pub mod loader;
pub(crate) mod log;
pub mod nft;
pub mod polkit;
pub mod resolved;
pub mod service;
pub mod socket;
#[cfg(test)]
mod testutil;
