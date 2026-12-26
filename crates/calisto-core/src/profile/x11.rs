//! The X11 rule (4.7): which entries need X11, from `Exec` words and from what the binary links and names. Reads files, never runs one.

use std::collections::BTreeSet;
use std::io::{self, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use calisto_proto::X11Rule;

use super::exec::ExecArg;
use crate::fsutil::open_regular;

/// The probe reads at most this much of a binary looking for library names.
pub const MAX_NAME_SCAN: u64 = 64 * 1024 * 1024;
const MAX_DYNAMIC_BYTES: u64 = 1024 * 1024;
const MAX_STRTAB_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PROGRAM_HEADERS: usize = 256;
const MAX_LISTED: usize = 256;
const MAX_NAME_LEN: usize = 255;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;

/// Libraries of toolkits that can draw on Wayland; a binary that links or names one is not X11-only.
const WAYLAND_LIBS: [&str; 8] = [
    "libwayland-client",
    "libgtk-3",
    "libgtk-4",
    "libQt5Gui",
    "libQt6Gui",
    "libSDL2",
    "libSDL3",
    "libxul",
];

/// What a binary says about itself: its `DT_NEEDED` entries and the `lib*.so*` strings found inside it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ElfProbe {
    pub needed: Vec<String>,
    /// Libraries it may load by `dlopen`: printable `lib*.so*` words in the first 64 MiB.
    pub names: Vec<String>,
}

impl ElfProbe {
    fn mentions(&self, prefix: &str) -> bool {
        self.needed
            .iter()
            .chain(&self.names)
            .any(|lib| lib.starts_with(prefix))
    }
}

/// The verdict for one entry: `Some(rule)` when it needs X11.
#[must_use]
pub fn verdict(exec: &[ExecArg], probe: &ElfProbe) -> Option<X11Rule> {
    let lits: Vec<&str> = exec
        .iter()
        .filter_map(|a| match a {
            ExecArg::Lit(text) => Some(text.as_str()),
            _ => None,
        })
        .collect();
    for arg in exec {
        if let ExecArg::Env(name, value) = arg {
            let forced = match (name.as_str(), value.as_str()) {
                ("GDK_BACKEND", "x11") => Some("GDK_BACKEND=x11"),
                ("QT_QPA_PLATFORM", "xcb") => Some("QT_QPA_PLATFORM=xcb"),
                _ => None,
            };
            if let Some(word) = forced {
                return Some(X11Rule::ExecForces(word.to_owned()));
            }
        }
    }
    if lits
        .windows(2)
        .any(|pair| matches!(pair[0], "-platform" | "--platform") && pair[1] == "xcb")
        || lits.contains(&"-platform=xcb")
    {
        return Some(X11Rule::ExecForces("-platform xcb".to_owned()));
    }
    if WAYLAND_LIBS.iter().any(|lib| probe.mentions(lib)) {
        return None;
    }
    probe.mentions("libX11.so").then_some(X11Rule::LoadsX11Only)
}

/// `program` as a file: itself when it has a slash, else the first match in `search_path` (a `PATH` value).
#[must_use]
pub fn resolve_on_path(program: &str, search_path: &str) -> Option<PathBuf> {
    if program.contains('/') {
        return Some(PathBuf::from(program));
    }
    search_path
        .split(':')
        .filter(|dir| dir.starts_with('/'))
        .map(|dir| Path::new(dir).join(program))
        .find(|path| path.is_file())
}

/// `verdict` for the entry's own program; a script or an unreadable file gets the `Exec` words only.
#[must_use]
pub fn verdict_of_binary(exec: &[ExecArg], search_path: &str) -> Option<X11Rule> {
    let program = exec.iter().find_map(|a| match a {
        ExecArg::Lit(text) => Some(text.as_str()),
        _ => None,
    });
    let probe = program
        .and_then(|p| resolve_on_path(p, search_path))
        .and_then(|path| probe(&path).ok())
        .unwrap_or_default();
    verdict(exec, &probe)
}

fn bad(text: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, text)
}

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

fn read_at<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    length: u64,
    cap: u64,
) -> io::Result<Vec<u8>> {
    if length > cap {
        return Err(bad("an ELF table is over its bound"));
    }
    reader.seek(SeekFrom::Start(offset))?;
    let mut bytes = Vec::new();
    reader.take(length).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != length {
        return Err(bad("a short ELF table"));
    }
    Ok(bytes)
}

/// Reads the headers by hand (ELF64, little endian) and scans for names; nothing is mapped or executed.
///
/// # Errors
/// The file is not a regular ELF64 little-endian file, or a table is out of bounds. `InvalidData` then.
pub fn probe(path: &Path) -> io::Result<ElfProbe> {
    let mut file = open_regular(path)?;
    let mut probe = probe_headers(&mut file)?;
    file.seek(SeekFrom::Start(0))?;
    probe.names = scan_names(file, MAX_NAME_SCAN);
    Ok(probe)
}

/// The libraries `path` links; none for a file that is no ELF.
pub(super) fn needed(path: &Path) -> Vec<String> {
    open_regular(path)
        .and_then(|mut file| probe_headers(&mut file))
        .map(|probe| probe.needed)
        .unwrap_or_default()
}

/// `DT_NEEDED` of an ELF64 little-endian file.
fn probe_headers<R: Read + Seek>(reader: &mut R) -> io::Result<ElfProbe> {
    let header = read_at(reader, 0, 64, 64).map_err(|_| bad("not an ELF file"))?;
    if header[..4] != *b"\x7fELF" || header[4] != 2 || header[5] != 1 {
        return Err(bad("not an ELF64 little-endian file"));
    }
    let table = u64_at(&header, 0x20).ok_or_else(|| bad("short header"))?;
    let entry_size = usize::from(u16_at(&header, 0x36).ok_or_else(|| bad("short header"))?);
    let count = usize::from(u16_at(&header, 0x38).ok_or_else(|| bad("short header"))?);
    if entry_size < 56 || count > MAX_PROGRAM_HEADERS {
        return Err(bad("unusable program headers"));
    }
    let headers = read_at(
        reader,
        table,
        (entry_size * count) as u64,
        MAX_DYNAMIC_BYTES,
    )?;
    let mut loads = Vec::new();
    let mut dynamic = None;
    for chunk in headers.chunks_exact(entry_size) {
        let (Some(kind), Some(offset), Some(vaddr), Some(size)) = (
            u32_at(chunk, 0),
            u64_at(chunk, 8),
            u64_at(chunk, 16),
            u64_at(chunk, 32),
        ) else {
            return Err(bad("short program header"));
        };
        match kind {
            PT_LOAD => loads.push((vaddr, offset, size)),
            PT_DYNAMIC => dynamic = Some((offset, size)),
            _ => {}
        }
    }
    let Some((dyn_offset, dyn_size)) = dynamic else {
        return Ok(ElfProbe::default());
    };
    let dynamic = read_at(reader, dyn_offset, dyn_size, MAX_DYNAMIC_BYTES)?;
    let (mut needed, mut strtab, mut strsz) = (Vec::new(), None, 0);
    for entry in dynamic.chunks_exact(16) {
        let (Some(tag), Some(value)) = (u64_at(entry, 0), u64_at(entry, 8)) else {
            break;
        };
        match tag {
            DT_NULL => break,
            DT_NEEDED if needed.len() < MAX_LISTED => needed.push(value),
            DT_STRTAB => strtab = Some(value),
            DT_STRSZ => strsz = value,
            _ => {}
        }
    }
    let Some(strtab) = strtab else {
        return Ok(ElfProbe::default());
    };
    let file_offset = loads
        .iter()
        .find(|(vaddr, _, size)| strtab >= *vaddr && strtab - vaddr < *size)
        .and_then(|(vaddr, offset, _)| offset.checked_add(strtab - vaddr))
        .ok_or_else(|| bad("the string table is outside every segment"))?;
    let table = read_at(reader, file_offset, strsz, MAX_STRTAB_BYTES)?;
    let names = needed
        .into_iter()
        .filter_map(|at| {
            let rest = table.get(usize::try_from(at).ok()?..)?;
            let end = rest.iter().position(|&b| b == 0)?;
            let text = std::str::from_utf8(&rest[..end]).ok()?;
            (text.len() <= MAX_NAME_LEN).then(|| text.to_owned())
        })
        .collect();
    Ok(ElfProbe {
        needed: names,
        names: Vec::new(),
    })
}

fn name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')
}

fn flush_word(word: &mut Vec<u8>, overlong: &mut bool, found: &mut BTreeSet<String>) {
    if !*overlong
        && word.len() >= 7
        && word.starts_with(b"lib")
        && word.windows(3).any(|w| w == b".so")
        && found.len() < MAX_LISTED
    {
        if let Ok(text) = String::from_utf8(word.clone()) {
            found.insert(text);
        }
    }
    word.clear();
    *overlong = false;
}

/// Words that look like `lib*.so*` in the first `cap` bytes, sorted, at most 256.
fn scan_names<R: Read>(reader: R, cap: u64) -> Vec<String> {
    let mut found = BTreeSet::new();
    let mut word: Vec<u8> = Vec::new();
    let mut overlong = false;
    for byte in BufReader::new(reader.take(cap)).bytes() {
        let Ok(byte) = byte else { break };
        if name_byte(byte) {
            if word.len() < MAX_NAME_LEN {
                word.push(byte);
            } else {
                overlong = true;
            }
        } else if !word.is_empty() {
            flush_word(&mut word, &mut overlong, &mut found);
        }
    }
    flush_word(&mut word, &mut overlong, &mut found);
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::exec::parse_exec;

    fn probe_of(needed: &[&str], names: &[&str]) -> ElfProbe {
        ElfProbe {
            needed: needed.iter().map(|s| (*s).to_owned()).collect(),
            names: names.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn rule(line: &str, probe: &ElfProbe) -> Option<X11Rule> {
        verdict(&parse_exec(line).expect("exec"), probe)
    }

    #[test]
    fn verdict_from_exec_words() {
        let none = ElfProbe::default();
        assert_eq!(
            rule("env GDK_BACKEND=x11 audacity %F", &none),
            Some(X11Rule::ExecForces("GDK_BACKEND=x11".into()))
        );
        assert_eq!(
            rule("env QT_QPA_PLATFORM=xcb app", &none),
            Some(X11Rule::ExecForces("QT_QPA_PLATFORM=xcb".into()))
        );
        assert_eq!(
            rule(
                "qtractor -platform xcb %f",
                &probe_of(&["libQt5Gui.so.5"], &[])
            ),
            Some(X11Rule::ExecForces("-platform xcb".into()))
        );
        assert_eq!(rule("env GDK_BACKEND=wayland app", &none), None);
        assert!(rule("app --platform xcb", &none).is_some());
    }

    #[test]
    fn verdict_from_the_binary() {
        let sampler = probe_of(
            &["libc.so.6", "libasound.so.2"],
            &["libX11.so.6", "libXext.so.6"],
        );
        assert_eq!(
            rule("decent-sampler", &sampler),
            Some(X11Rule::LoadsX11Only)
        );
        let mpv = probe_of(&["libwayland-client.so.0", "libX11.so.6"], &[]);
        assert_eq!(rule("mpv %U", &mpv), None);
        let krita = probe_of(&["libQt5Gui.so.5"], &["libX11.so.6"]);
        assert_eq!(rule("krita %F", &krita), None);
        let gtk = probe_of(&[], &["libgtk-3.so.0", "libX11.so.6"]);
        assert_eq!(rule("gtkapp", &gtk), None);
        let plain = probe_of(&["libc.so.6"], &[]);
        assert_eq!(rule("tool", &plain), None);
    }

    #[test]
    fn probe_reads_dynamic_needed() {
        let Some(path) = ["/usr/bin/true", "/bin/true"]
            .iter()
            .map(Path::new)
            .find(|p| p.exists())
        else {
            return;
        };
        let probe = probe(path).expect("probe");
        assert!(probe.needed.iter().any(|n| n == "libc.so.6"), "{probe:?}");
    }

    #[test]
    fn probe_refuses_what_is_not_elf64() {
        let dir = std::env::temp_dir().join(format!("calisto-elf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let script = dir.join("script");
        std::fs::write(&script, "#!/bin/sh\nexit 0\n").expect("write");
        assert_eq!(
            probe(&script).expect_err("script").kind(),
            io::ErrorKind::InvalidData
        );
        let mut cut = b"\x7fELF\x02\x01".to_vec();
        cut.resize(30, 0);
        std::fs::write(dir.join("cut"), &cut).expect("write");
        assert!(probe(&dir.join("cut")).is_err());
        assert!(probe(&dir.join("absent")).is_err());
        assert!(
            verdict_of_binary(
                &parse_exec("env GDK_BACKEND=x11 script").expect("exec"),
                "/nonexistent"
            )
            .is_some()
        );
        assert_eq!(
            verdict_of_binary(
                &parse_exec(script.to_str().expect("utf8")).expect("exec"),
                ""
            ),
            None
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn name_scan_is_bounded_and_finds_words() {
        let data = b"junk\0libX11.so.6\0/usr/lib/libfoo-2.so\0notlib.so\0lib.so\0xlibY.so\0libz\0";
        assert_eq!(
            scan_names(&data[..], 1 << 20),
            ["libX11.so.6", "libfoo-2.so"]
        );
        let late = [vec![b' '; 100], b"libX11.so.6".to_vec()].concat();
        assert!(scan_names(&late[..], 50).is_empty());
        assert_eq!(scan_names(&late[..], 1000), ["libX11.so.6"]);
        let long = [b"lib".to_vec(), vec![b'a'; 400], b".so".to_vec()].concat();
        assert!(scan_names(&long[..], 1000).is_empty());
    }

    #[test]
    fn path_resolution() {
        assert_eq!(resolve_on_path("/x/y", ""), Some(PathBuf::from("/x/y")));
        assert_eq!(resolve_on_path("true", "relative:/nonexistent"), None);
        if Path::new("/usr/bin/true").exists() {
            assert_eq!(
                resolve_on_path("true", "/nonexistent:/usr/bin"),
                Some(PathBuf::from("/usr/bin/true"))
            );
        }
    }
}
