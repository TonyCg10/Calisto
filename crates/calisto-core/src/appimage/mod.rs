//! `AppImage` store, signature pin and install/update/rollback/remove plans (F5-B 6); nothing here runs a program.

use std::path::Path;

use calisto_proto::Reason;

pub mod plan;
pub mod sig;
pub mod store;

/// What the core cannot do itself for a store change: reading an image and seeing processes. The service
/// (and the command line, offline) provide it through `PortalStore::appimages`.
pub trait AppimageTrees {
    /// Extracts `<version_dir>/file.AppImage` into `<version_dir>/tree` and writes its icon to
    /// `<version_dir>/icon.<ext>`. `tree` must appear whole or not at all: its presence is taken as done.
    ///
    /// # Errors
    /// The image cannot be extracted.
    fn build(&self, version_dir: &Path) -> Result<(), Reason>;
    /// Does an instance of this `AppImage` run? Its trees then stay (N16).
    fn running(&self, name: &str) -> bool;
}
