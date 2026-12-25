//! The box's identity files: `/.flatpak-info` in a memfd, and the `--info-fd` file portals read the pid from.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;

use rustix::fs::{MemfdFlags, memfd_create};

/// A sealed-in-practice copy of `text`: bwrap reads it with `--ro-bind-data`, so each reader needs its own.
///
/// # Errors
/// `memfd_create` or the write failed.
pub fn memfd(text: &str) -> io::Result<OwnedFd> {
    let fd = memfd_create("calisto-flatpak-info", MemfdFlags::CLOEXEC)?;
    let mut file = File::from(fd);
    file.write_all(text.as_bytes())?;
    file.seek(SeekFrom::Start(0))?;
    Ok(OwnedFd::from(file))
}

/// Creates `bwrapinfo.json` (0600) in its own directory (0700) for `--info-fd`.
///
/// # Errors
/// The directory or the file could not be created.
pub fn info_file(path: &Path) -> io::Result<File> {
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Whether bwrap wrote its info: it does so once the box is set up, before the command runs.
#[must_use]
pub fn box_started(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.len() > 0)
}
