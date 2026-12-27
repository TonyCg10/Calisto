//! The box's descriptors: `/.flatpak-info` in a memfd, the `--info-fd` file portals read the pid from, the
//! status bwrap reports, and the granted paths held open.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use calisto_core::profile::validate::ResolvedPath;
use rustix::fs::{FileType, MemfdFlags, Mode, OFlags, fstat, memfd_create, open};

const MAX_STATUS: u64 = 64 * 1024;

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

/// An `AppImage`'s tree, through the `current` link as it is now: the box keeps that version while it runs.
///
/// # Errors
/// The tree is missing or not a directory.
pub fn open_tree(path: &Path) -> io::Result<OwnedFd> {
    Ok(open(
        path,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// Opens each granted path and checks it is still the one validated, so bwrap mounts that and not what a
/// link swapped in meanwhile points at.
///
/// # Errors
/// A path is gone or now leads elsewhere.
pub fn open_granted(paths: &[ResolvedPath]) -> io::Result<Vec<OwnedFd>> {
    paths
        .iter()
        .map(|granted| open_checked(&granted.path))
        .collect()
}

/// `path`, canonical when it was checked, only if it is still that very place.
///
/// # Errors
/// It is gone or now leads elsewhere.
pub fn open_checked(path: &Path) -> io::Result<OwnedFd> {
    let fd = open(
        path,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let at = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))?;
    // `O_PATH | O_NOFOLLOW` opens a link itself rather than failing.
    let is_link = FileType::from_raw_mode(fstat(&fd)?.st_mode) == FileType::Symlink;
    if at == path && !is_link {
        Ok(fd)
    } else {
        Err(io::Error::other(format!(
            "{} ya no es lo que era",
            path.display()
        )))
    }
}

/// [`open_checked`] for the document portal, which refuses a descriptor that carries `O_NOFOLLOW` with
/// `Invalid fd passed`.
///
/// # Errors
/// It is gone or now leads elsewhere.
pub fn open_document(path: &Path) -> io::Result<OwnedFd> {
    reopen(&open_checked(path)?)
}

/// The same file without `O_NOFOLLOW`, through the descriptor, so a link put at its path meanwhile is not
/// followed.
fn reopen(checked: &OwnedFd) -> io::Result<OwnedFd> {
    Ok(open(
        format!("/proc/self/fd/{}", checked.as_raw_fd()),
        OFlags::PATH | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// Creates `bwrapinfo.json` (0600) for `--info-fd`, in the directory the launch made for it.
///
/// # Errors
/// The file could not be created.
pub fn info_file(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// An empty memfd for `--json-status-fd`, read back with [`box_started`].
///
/// # Errors
/// `memfd_create` failed.
pub fn status_file() -> io::Result<File> {
    Ok(File::from(memfd_create(
        "calisto-box-status",
        MemfdFlags::CLOEXEC,
    )?))
}

/// Whether the command ran: bwrap reports `exit-code` only once its setup and `execvp` succeeded, while
/// `--info-fd` is written before the first mount.
#[must_use]
pub fn box_started(status: &mut File) -> bool {
    let mut text = String::new();
    status.seek(SeekFrom::Start(0)).is_ok()
        && status.take(MAX_STATUS).read_to_string(&mut text).is_ok()
        && text.contains("\"exit-code\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use calisto_proto::PathMode;

    #[test]
    fn a_granted_path_swapped_for_a_link_is_not_opened() {
        let root = std::env::temp_dir().join(format!("calisto-run-info-{}", std::process::id()));
        fs::create_dir_all(root.join("a/music")).unwrap();
        fs::create_dir_all(root.join("secret/music")).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let granted = [ResolvedPath {
            key: "~/a/music".into(),
            path: root.join("a/music"),
            mode: PathMode::Ro,
        }];
        assert_eq!(open_granted(&granted).unwrap().len(), 1);
        // The last part, then a folder above it.
        fs::remove_dir(root.join("a/music")).unwrap();
        std::os::unix::fs::symlink(root.join("secret"), root.join("a/music")).unwrap();
        assert!(open_granted(&granted).is_err());
        fs::remove_file(root.join("a/music")).unwrap();
        fs::remove_dir(root.join("a")).unwrap();
        std::os::unix::fs::symlink(root.join("secret"), root.join("a")).unwrap();
        assert!(open_granted(&granted).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_document_carries_no_nofollow_and_is_the_file_checked() {
        let root = std::env::temp_dir().join(format!("calisto-run-doc-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let root = fs::canonicalize(root).unwrap();
        let file = root.join("photo.jpg");
        fs::write(&file, b"x").unwrap();
        let fd = open_document(&file).unwrap();
        let flags = rustix::fs::fcntl_getfl(&fd).unwrap();
        assert!(flags.contains(OFlags::PATH));
        assert!(!flags.contains(OFlags::NOFOLLOW), "{flags:?}");
        let at = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).unwrap();
        assert_eq!(at, file);
        // A link that takes its place after the check is not followed; before it, it is refused.
        let checked = open_checked(&file).unwrap();
        fs::write(root.join("secret"), b"y").unwrap();
        fs::rename(&file, root.join("moved.jpg")).unwrap();
        std::os::unix::fs::symlink(root.join("secret"), &file).unwrap();
        let again = reopen(&checked).unwrap();
        assert_eq!(fstat(&again).unwrap().st_ino, fstat(&fd).unwrap().st_ino);
        assert!(open_document(&file).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
