//! Antivirus in the session service: the sandboxed `clamd` engine and, from C4, jobs, watch and the daily pass.

pub mod clamd_conf;
pub mod engine;
pub mod jobs;
pub mod move_;
pub mod places;
pub mod quiet;
pub mod sigs;
pub mod state;
pub mod watch;

#[cfg(test)]
pub(crate) mod fake;
