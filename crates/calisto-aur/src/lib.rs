//! Calisto AUR gate: content hash, approval record, AUR lookup, makepkg wrapper and build sandbox.

mod hash;
mod rpc;
mod store;

pub use hash::{HashError, MAX_FILES, content_hash, git_commit, hash_files, package_files};
pub use rpc::{RpcError, fetch_aur_info, parse_aur_info};
pub use store::{MAX_RECORD, load_record, record_path, save_record, update_record};
