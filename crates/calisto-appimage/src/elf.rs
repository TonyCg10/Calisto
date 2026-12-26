//! The ELF end of a type 2 `AppImage` (spec 5.1): magic, architecture, payload offset and the update and signature
//! sections.

use std::fs::File;
use std::ops::Range;
use std::os::unix::fs::FileExt;

use crate::{MAX_FILE, MAX_SECTION, MAX_UPD_INFO, ReadError, too_large, unsupported};

const HEADER_BYTES: usize = 64;
const HEADER: u64 = HEADER_BYTES as u64;
const SECTION_HEADER_BYTES: usize = 64;
const SECTION_HEADER: u64 = SECTION_HEADER_BYTES as u64;
/// A real runtime has about thirty sections.
const MAX_SECTIONS: u16 = 1024;
const SHT_NOBITS: u32 = 8;

#[cfg(target_arch = "x86_64")]
const NATIVE: (u16, &str) = (62, "x86_64");
#[cfg(target_arch = "aarch64")]
const NATIVE: (u16, &str) = (183, "aarch64");

/// What the ELF end says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Probe {
    pub arch: &'static str,
    /// Where the squashfs starts.
    pub payload_offset: u64,
    pub upd_info: Option<String>,
    /// `.sha256_sig` up to its first NUL; `None` when absent or all zero.
    pub sig: Option<Vec<u8>>,
    /// `.sig_key` up to its first NUL; `None` when absent or all zero.
    pub key: Option<Vec<u8>>,
    /// File ranges of `.sha256_sig` and `.sig_key`, to zero-fill while hashing; `0..0` when absent.
    pub sig_ranges: [Range<u64>; 2],
}

/// A section's place in the file and its bytes.
type Loaded = (Range<u64>, Vec<u8>);

struct Section {
    name: u32,
    kind: u32,
    offset: u64,
    size: u64,
}

/// Reads the ELF end of `file` without executing it.
///
/// # Errors
/// The refusal of spec 5.1 that applies first.
pub fn probe(file: &File) -> Result<Probe, ReadError> {
    let len = file.metadata().map_err(io)?.len();
    let mut header = [0u8; HEADER_BYTES];
    if len < HEADER {
        return Err(ReadError::NotAppimage);
    }
    file.read_exact_at(&mut header, 0).map_err(io)?;
    if header[..4] != *b"\x7fELF" {
        return Err(ReadError::NotAppimage);
    }
    match header[8..11] {
        [b'A', b'I', 2] => {}
        [b'A', b'I', 1] => return Err(ReadError::Type1),
        _ => return Err(ReadError::NotAppimage),
    }
    // Class 64 and little endian before any multi-byte field.
    if header[4..6] != [2, 1] || u16_at(&header, 18) != NATIVE.0 {
        return Err(ReadError::WrongArch);
    }

    let table = u64_at(&header, 40);
    let entry = u64::from(u16_at(&header, 58));
    let count = u16_at(&header, 60);
    let names = u16_at(&header, 62);
    if entry != SECTION_HEADER || count == 0 || count > MAX_SECTIONS || names >= count {
        return Err(unsupported("section header table is not usable"));
    }
    let table_len = u64::from(count) * SECTION_HEADER;
    let payload_offset = table
        .checked_add(table_len)
        .filter(|end| table >= HEADER && *end <= len)
        .ok_or_else(|| unsupported("section header table ends past the file"))?;
    let mut magic = [0u8; 4];
    if file.read_exact_at(&mut magic, payload_offset).is_err() || magic != *b"hsqs" {
        return Err(unsupported("no squashfs after the runtime"));
    }
    if len > MAX_FILE {
        return Err(too_large("file over 2 GiB"));
    }

    let mut raw =
        vec![0u8; usize::try_from(table_len).map_err(|_| too_large("section header table"))?];
    file.read_exact_at(&mut raw, table).map_err(io)?;
    let sections: Vec<Section> = raw
        .as_chunks::<SECTION_HEADER_BYTES>()
        .0
        .iter()
        .map(|s| Section {
            name: u32_at(s, 0),
            kind: u32_at(s, 4),
            offset: u64_at(s, 24),
            size: u64_at(s, 32),
        })
        .collect();
    let strings = sections
        .get(usize::from(names))
        .ok_or_else(|| unsupported("no section names"))?;
    let strings = load(file, strings, table, "section names")?.1;

    let upd_info = named(file, &sections, &strings, table, ".upd_info")?;
    let sig = named(file, &sections, &strings, table, ".sha256_sig")?;
    let key = named(file, &sections, &strings, table, ".sig_key")?;

    let upd_info = match upd_info {
        Some((_, bytes)) => {
            let text = String::from_utf8_lossy(until_nul(&bytes))
                .trim_end()
                .to_owned();
            if text.len() > MAX_UPD_INFO {
                return Err(too_large(".upd_info over 1 KiB"));
            }
            Some(text).filter(|t| !t.is_empty())
        }
        None => None,
    };
    let split = |found: Option<Loaded>| match found {
        Some((range, bytes)) => {
            let content = bytes
                .iter()
                .any(|b| *b != 0)
                .then(|| until_nul(&bytes).to_vec());
            (range, content)
        }
        None => (0..0, None),
    };
    let (sig_range, sig) = split(sig);
    let (key_range, key) = split(key);
    Ok(Probe {
        arch: NATIVE.1,
        payload_offset,
        upd_info,
        sig,
        key,
        sig_ranges: [sig_range, key_range],
    })
}

/// The one section called `wanted`: two of them would let tools disagree on what is signed.
fn named(
    file: &File,
    sections: &[Section],
    strings: &[u8],
    table: u64,
    wanted: &str,
) -> Result<Option<Loaded>, ReadError> {
    let mut matching = sections.iter().filter(|s| {
        let name = usize::try_from(s.name)
            .ok()
            .and_then(|at| strings.get(at..));
        name.is_some_and(|rest| until_nul(rest) == wanted.as_bytes())
    });
    let Some(section) = matching.next() else {
        return Ok(None);
    };
    if matching.next().is_some() {
        return Err(unsupported(format!("two {wanted} sections")));
    }
    load(file, section, table, wanted).map(Some)
}

/// Loads a section that lies wholly between the ELF header and the section header table: a zero-filled
/// signature section must never cover the header, the table or the payload.
fn load(file: &File, section: &Section, table: u64, what: &str) -> Result<Loaded, ReadError> {
    if section.size > MAX_SECTION {
        return Err(too_large(format!("{what} over 64 KiB")));
    }
    let end = section
        .offset
        .checked_add(section.size)
        .filter(|end| section.kind != SHT_NOBITS && section.offset >= HEADER && *end <= table)
        .ok_or_else(|| unsupported(format!("{what} is outside the runtime")))?;
    let mut bytes = vec![0u8; usize::try_from(section.size).map_err(|_| too_large(what))?];
    file.read_exact_at(&mut bytes, section.offset).map_err(io)?;
    Ok((section.offset..end, bytes))
}

fn until_nul(bytes: &[u8]) -> &[u8] {
    bytes.split(|b| *b == 0).next().unwrap_or_default()
}

// by value so it can be passed to `map_err` as it is
#[allow(clippy::needless_pass_by_value)]
fn io(error: std::io::Error) -> ReadError {
    ReadError::Io(format!("reading the image: {error}"))
}

fn field<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    // Every caller passes a fixed offset inside a 64-byte record.
    out.copy_from_slice(&bytes[at..at + N]);
    out
}

fn u16_at(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(field(bytes, at))
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(field(bytes, at))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(field(bytes, at))
}
