//! Calisto root service library: loader, caches, resolved client, socket, polkit and the service loop.

pub mod cgroups;
pub mod daemon;
pub mod exes;
pub mod loader;
pub(crate) mod log;
pub mod polkit;
pub mod resolved;
pub mod service;
pub mod socket;
#[cfg(test)]
mod testutil;
