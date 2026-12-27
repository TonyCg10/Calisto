//! Calisto AUR gate: content hash, approval record, AUR lookup, makepkg wrapper and build sandbox.

mod calls;
mod copy;
mod hash;
mod localdb;
mod payload_io;
mod pending;
mod rpc;
mod run;
mod sandbox;
mod store;

pub use calls::{Call, Refusal, Stage, classify};
pub use hash::{HashError, MAX_FILES, content_hash, git_commit, hash_files, package_files};
pub use localdb::{PACMAN_LOCAL, by_base, package_base};
pub use payload_io::{PayloadError, checked_packagelist, list_payload, package_version};
pub use pending::{
    MAX_AGE as PENDING_MAX_AGE, MAX_PENDING, MAX_PENDING_BYTES, expire as expire_pending,
    get as get_pending, list as list_pending, list_capped as list_pending_capped, pending_dir,
    take as take_pending, write as write_pending,
};
pub use rpc::{RpcError, fetch_aur_info, parse_aur_info};
pub use run::{Env, run_wrapper, sandboxed_srcinfo_of};
pub use sandbox::{
    SandboxSpec, bwrap_argv, capture_sandboxed, check_writable, run_sandboxed, sandbox_env,
    sandboxed_srcinfo,
};
pub use store::{MAX_RECORD, load_record, record_path, save_record, update_record};
