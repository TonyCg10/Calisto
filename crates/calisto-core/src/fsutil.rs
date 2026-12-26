//! Bounded file reads and atomic writes shared by the state, cache and configuration files.

use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// `OFlags` as `custom_flags` takes them. Every open flag sits below bit 31, so the cast keeps them all
/// (`u32::cast_signed` needs Rust 1.87; the workspace allows 1.85).
#[must_use]
#[allow(clippy::cast_possible_wrap)]
pub fn open_flags(flags: rustix::fs::OFlags) -> i32 {
    flags.bits() as i32
}

/// Opens a regular file. A FIFO or a device at the path would block an `open` or a `read`
/// forever, so the open is non-blocking and anything but a regular file is `InvalidInput`.
///
/// # Errors
/// The file cannot be opened, or it is not a regular file.
pub fn open_regular(path: &Path) -> io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(i32::try_from(rustix::fs::OFlags::NONBLOCK.bits()).unwrap_or(0))
        .open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    Ok(file)
}

/// Reads `path` whole. A file over `cap` bytes is `InvalidData`, never a partial read.
///
/// # Errors
/// The file cannot be opened or read, or it is larger than `cap`.
pub fn read_capped(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(path)?
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "file over its size cap",
        ));
    }
    Ok(bytes)
}

/// A UTF-8 file of at most `cap` bytes; anything else (missing, larger, not text) is `None`.
#[must_use]
pub fn read_text_capped(path: &Path, cap: u64) -> Option<String> {
    String::from_utf8(read_capped(path, cap).ok()?).ok()
}

/// `.<name>.<pid>.tmp` beside `path`: a hidden name that is no application id, so it can never be
/// another override, and one per process, so two writers do not share it.
fn temporary_beside(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    path.with_file_name(format!(".{name}.{}.tmp", std::process::id()))
}

/// Writes to a temporary file beside `path`, then renames over it, so a reader never sees half a file.
///
/// # Errors
/// The directory or the file cannot be written.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let temporary = temporary_beside(path);
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(&temporary, path)
}

/// Like `write_atomic`, but the file gets exactly `mode` and the temporary file is created
/// exclusively, so a planted link at `<path>.tmp` is never followed. The directory must exist.
///
/// # Errors
/// The file cannot be created, written or renamed.
pub fn write_atomic_mode(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let temporary = temporary_beside(path);
    let open = || {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&temporary)
    };
    let mut file = match open() {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            std::fs::remove_file(&temporary)?;
            open()?
        }
        Err(e) => return Err(e),
    };
    let written = file
        .set_permissions(std::fs::Permissions::from_mode(mode))
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.sync_all());
    drop(file);
    written
        .and_then(|()| std::fs::rename(&temporary, path))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&temporary);
        })
}

/// Creates `dir` and any missing parent with `mode` (before the umask).
///
/// # Errors
/// The directory cannot be created.
pub fn create_dir_mode(dir: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(mode)
        .create(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = std::env::temp_dir().join(format!("calisto-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("x.desktop");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        assert_eq!(
            read_capped(&fifo, 10).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_file_over_the_cap_is_refused_and_a_write_replaces_whole() {
        let dir = std::env::temp_dir().join(format!("calisto-fsutil-{}", std::process::id()));
        let path = dir.join("a/b.json");
        write_atomic(&path, b"12345").unwrap();
        assert_eq!(read_capped(&path, 5).unwrap(), b"12345");
        assert_eq!(
            read_capped(&path, 4).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        write_atomic(&path, b"1").unwrap();
        assert_eq!(read_capped(&path, 5).unwrap(), b"1");
        let _ = std::fs::remove_dir_all(dir);
    }
}
