//! Bounded file reads and atomic writes shared by the state, cache and configuration files.

use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Reads `path` whole. A file over `cap` bytes is `InvalidData`, never a partial read.
///
/// # Errors
/// The file cannot be opened or read, or it is larger than `cap`.
pub fn read_capped(path: &Path, cap: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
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

/// Writes to `<path>.tmp` beside `path`, then renames over it, so a reader never sees half a file.
///
/// # Errors
/// The directory or the file cannot be written.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    let temporary = PathBuf::from(name);
    std::fs::write(&temporary, bytes)?;
    std::fs::rename(&temporary, path)
}

#[cfg(test)]
mod tests {
    use super::*;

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
