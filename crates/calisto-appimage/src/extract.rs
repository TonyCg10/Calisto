//! Writes the payload tree under an output directory (spec 5.2): `openat` with `O_NOFOLLOW` only, so no link of the
//! image is ever followed.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use backhand::{FilesystemReader, SquashfsFileReader};
use rustix::fd::{AsFd, BorrowedFd, OwnedFd};
use rustix::fs::{CWD, Mode, OFlags, fchmod, mkdirat, openat, symlinkat};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};

use crate::squash::{self, Entry, Item};
use crate::{ReadError, unsupported};

const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// An open output directory.
#[derive(Debug)]
pub struct Dir(OwnedFd);

impl Dir {
    /// # Errors
    /// The path is not a directory that can be opened.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self(openat(CWD, path, DIR_FLAGS, Mode::empty())?))
    }
}

impl From<OwnedFd> for Dir {
    fn from(fd: OwnedFd) -> Self {
        Self(fd)
    }
}

/// What an extraction wrote.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub files: u64,
    pub dirs: u64,
    pub links: u64,
    /// Device nodes, fifos and sockets, which are not created.
    pub skipped: u64,
    pub bytes: u64,
}

/// Extracts the squashfs at `offset` of `file` under `out`, which must be empty. Every bound is checked before the
/// first write; a payload that is corrupt further in leaves a partial tree for the caller to delete.
///
/// # Errors
/// The image is refused, or reading or writing failed.
pub fn extract(file: &File, offset: u64, out: &Dir) -> Result<Counts, ReadError> {
    let (reader, entries) = squash::open(file, offset)?;
    let mut counts = Counts::default();
    for entry in &entries {
        write(&reader, out, entry, &mut counts)?;
    }
    Ok(counts)
}

fn write(
    reader: &FilesystemReader<'_>,
    out: &Dir,
    entry: &Entry,
    counts: &mut Counts,
) -> Result<(), ReadError> {
    let Some((name, parents)) = entry.path.split_last() else {
        return Ok(());
    };
    let name: &[u8] = name;
    if matches!(entry.item, Item::Special) {
        counts.skipped += 1;
        return Ok(());
    }
    let mut opened: Option<OwnedFd> = None;
    for part in parents {
        opened = Some(enter(
            opened.as_ref().map_or(out.0.as_fd(), AsFd::as_fd),
            part,
            entry,
        )?);
    }
    let parent = opened.as_ref().map_or(out.0.as_fd(), AsFd::as_fd);
    match &entry.item {
        Item::Dir => {
            enter(parent, name, entry)?;
            counts.dirs += 1;
        }
        Item::File {
            data,
            len,
            executable,
        } => {
            write_file(reader, parent, name, data, *len, *executable, entry)?;
            counts.files += 1;
            counts.bytes += len;
        }
        Item::Link(target) => {
            symlinkat(target.as_slice(), parent, name).map_err(|e| failed(e, entry))?;
            counts.links += 1;
        }
        Item::Special => {}
    }
    Ok(())
}

/// Creates the directory `name` if it is missing and opens it, never through a link.
fn enter(parent: BorrowedFd<'_>, name: &[u8], entry: &Entry) -> Result<OwnedFd, ReadError> {
    let created = match mkdirat(parent, name, Mode::from_raw_mode(0o755)) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(e) => return Err(failed(e, entry)),
    };
    let dir = openat(parent, name, DIR_FLAGS | OFlags::NOFOLLOW, Mode::empty())
        .map_err(|e| failed(e, entry))?;
    if created {
        // Whatever the umask took.
        fchmod(&dir, Mode::from_raw_mode(0o755)).map_err(|e| failed(e, entry))?;
    }
    Ok(dir)
}

fn write_file(
    reader: &FilesystemReader<'_>,
    parent: BorrowedFd<'_>,
    name: &[u8],
    data: &SquashfsFileReader,
    len: u64,
    executable: bool,
    entry: &Entry,
) -> Result<(), ReadError> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd =
        openat(parent, name, flags, Mode::from_raw_mode(0o600)).map_err(|e| failed(e, entry))?;
    let mut target = File::from(fd);
    let broken = |detail: String| unsupported(format!("{}: {detail}", shown(entry)));
    let mut source = reader
        .file(data)
        .reader_checked()
        .map_err(|_| broken("bad fragment".to_owned()))?;
    let mut buffer = vec![0u8; 128 << 10];
    let mut written = 0u64;
    loop {
        let read = source
            .read(&mut buffer)
            .map_err(|_| broken("corrupt data".to_owned()))?;
        if read == 0 {
            break;
        }
        written += read as u64;
        target
            .write_all(&buffer[..read])
            .map_err(|e| ReadError::Io(format!("writing {}: {e}", shown(entry))))?;
    }
    if written != len {
        return Err(broken("shorter than declared".to_owned()));
    }
    let mode = if executable { 0o755 } else { 0o644 };
    fchmod(&target, Mode::from_raw_mode(mode)).map_err(|e| failed(e, entry))
}

fn failed(error: Errno, entry: &Entry) -> ReadError {
    let path = shown(entry);
    match error {
        Errno::LOOP | Errno::NOTDIR => {
            unsupported(format!("{path}: its path goes through a link or a file"))
        }
        Errno::EXIST => unsupported(format!("{path}: two entries with this name")),
        _ => ReadError::Io(format!("writing {path}: {error}")),
    }
}

/// The entry's path for a diagnostic: escaped and short.
fn shown(entry: &Entry) -> String {
    let joined = entry.path.join(&b'/');
    let short = joined.get(..200).unwrap_or(&joined);
    format!("\"{}\"", short.escape_ascii())
}
