//! Reads a type 2 `AppImage` as data (ELF sections, squashfs payload) and extracts it within bounds. It never runs
//! the file.

mod electron;
pub mod elf;
pub mod entry;
pub mod extract;
mod icon;
mod propose;
pub mod report;
pub mod sha1;
mod squash;
#[cfg(feature = "testkit")]
pub mod testkit;
mod tree;
pub mod updinfo;
pub mod version;
mod x11;
pub mod zsync;

pub use entry::DesktopFacts;
pub use tree::{TreeFacts, inspect_tree};

use std::fmt;

/// Largest `AppImage` file.
pub const MAX_FILE: u64 = 2 << 30;
/// Largest ELF section the reader loads.
pub const MAX_SECTION: u64 = 64 << 10;
/// Largest `.upd_info` text.
pub const MAX_UPD_INFO: usize = 1 << 10;
/// Most inodes, and most directory entries, of a payload.
pub const MAX_INODES: u64 = 200_000;
/// Most bytes the extracted files may declare.
pub const MAX_TREE: u64 = 8 << 30;
/// Most path components of an entry.
pub const MAX_DEPTH: usize = 64;
/// Longest file name, in bytes.
pub const MAX_NAME: usize = 255;
/// Longest report line.
pub const MAX_REPORT: usize = 1 << 20;

/// Why an image is refused. [`ReadError::reason`] is the protocol v9 reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    NotAppimage,
    Type1,
    WrongArch,
    PayloadUnsupported(String),
    /// The desktop entry's `Exec` needs a shell.
    ShellExec,
    TooLarge(String),
    /// Reading the image or writing the tree failed. Protocol v9 has no reason for it, so it travels as
    /// `payload_unsupported` and the detail says what failed.
    Io(String),
}

impl ReadError {
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::NotAppimage => "not_appimage",
            Self::Type1 => "type1",
            Self::WrongArch => "wrong_arch",
            Self::PayloadUnsupported(_) | Self::Io(_) => "payload_unsupported",
            Self::TooLarge(_) => "too_large",
            Self::ShellExec => "shell_exec",
        }
    }

    #[must_use]
    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::NotAppimage | Self::Type1 | Self::WrongArch | Self::ShellExec => None,
            Self::PayloadUnsupported(detail) | Self::TooLarge(detail) | Self::Io(detail) => {
                Some(detail)
            }
        }
    }
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.detail() {
            Some(detail) => write!(f, "{}: {detail}", self.reason()),
            None => f.write_str(self.reason()),
        }
    }
}

impl std::error::Error for ReadError {}

pub(crate) fn unsupported(detail: impl Into<String>) -> ReadError {
    ReadError::PayloadUnsupported(detail.into())
}

pub(crate) fn too_large(detail: impl Into<String>) -> ReadError {
    ReadError::TooLarge(detail.into())
}
