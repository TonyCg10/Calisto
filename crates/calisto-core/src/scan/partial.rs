//! Names of files still being written by a browser or a downloader.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

const SUFFIXES: [&[u8]; 6] = [
    b".part",
    b".crdownload",
    b".download",
    b".partial",
    b".tmp",
    b".!qb",
];

/// A file with such a name waits; the rename to its final name is the arrival. Case ignored.
#[must_use]
pub fn is_partial(name: &OsStr) -> bool {
    let bytes = name.as_bytes();
    SUFFIXES.iter().any(|suffix| {
        bytes.len() >= suffix.len()
            && bytes[bytes.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_six_suffixes() {
        for name in [
            "a.part",
            "a.crdownload",
            "a.download",
            "a.partial",
            "a.tmp",
            "a.!qB",
            "A.PART",
            "x.iso.Part",
        ] {
            assert!(is_partial(OsStr::new(name)), "{name}");
        }
        for name in [
            "a.iso",
            "part",
            "a.parts",
            "tmp",
            "a.tmp.iso",
            "a.qB",
            "",
            "a.pdf.crdownloadx",
        ] {
            assert!(!is_partial(OsStr::new(name)), "{name}");
        }
        assert!(!is_partial(OsStr::from_bytes(b"\xff\xfe")));
    }
}
