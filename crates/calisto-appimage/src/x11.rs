//! Which libraries the tree's binaries name, in one bounded pass, and the X11 rule of F5-A applied to it
//! (spec 5.5).

use std::collections::BTreeSet;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};

use calisto_core::profile::{ElfProbe, ExecArg, verdict};
use calisto_proto::X11Rule;

use crate::tree::{Found, Tree};

const MAX_FILES: usize = 4096;
const MAX_FILE_BYTES: u64 = 256 << 20;
const MAX_TOTAL_BYTES: u64 = 4 << 30;
const LIB_DIRS: [&str; 2] = ["usr/lib", "lib"];
/// Read too when there is no ELF main binary: the program a script `AppRun` starts is in one of them.
const BIN_DIRS: [&str; 2] = ["usr/bin", "bin"];
const CHUNK: usize = 256 << 10;

/// A word looked for in a binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Lib {
    WaylandClient,
    X11,
    Gl,
    Egl,
    Vulkan,
    Gbm,
    Pulse,
    Asound,
    Pipewire,
    Sdl2,
    Curl,
    Ssl,
    Qt6Network,
    Qt5Network,
    Soup,
    Node,
    Electron,
}

const LIBS: [Lib; 17] = [
    Lib::WaylandClient,
    Lib::X11,
    Lib::Gl,
    Lib::Egl,
    Lib::Vulkan,
    Lib::Gbm,
    Lib::Pulse,
    Lib::Asound,
    Lib::Pipewire,
    Lib::Sdl2,
    Lib::Curl,
    Lib::Ssl,
    Lib::Qt6Network,
    Lib::Qt5Network,
    Lib::Soup,
    Lib::Node,
    Lib::Electron,
];

impl Lib {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::WaylandClient => "libwayland-client",
            Self::X11 => "libX11.so",
            Self::Gl => "libGL.so",
            Self::Egl => "libEGL.so",
            Self::Vulkan => "libvulkan.so",
            Self::Gbm => "libgbm.so",
            Self::Pulse => "libpulse.so",
            Self::Asound => "libasound.so",
            Self::Pipewire => "libpipewire-0.3.so",
            Self::Sdl2 => "libSDL2",
            Self::Curl => "libcurl.so",
            Self::Ssl => "libssl.so",
            Self::Qt6Network => "libQt6Network",
            Self::Qt5Network => "libQt5Network",
            Self::Soup => "libsoup",
            Self::Node => "libnode.so",
            Self::Electron => "Electron/",
        }
    }
}

/// The words one file names.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Libs(u32);

impl Libs {
    pub(crate) fn has(self, lib: Lib) -> bool {
        self.0 & (1 << lib as u32) != 0
    }

    /// Adds the words that start in the first `starts` bytes of `bytes`.
    fn find(&mut self, bytes: &[u8], starts: usize) {
        let mut at = 0;
        while let Some(next) = bytes[at..starts]
            .iter()
            .position(|b| matches!(b, b'l' | b'E'))
        {
            at += next;
            for lib in LIBS {
                if bytes[at..].starts_with(lib.word().as_bytes()) {
                    self.0 |= 1 << lib as u32;
                }
            }
            at += 1;
        }
    }
}

/// The words in the first `cap` bytes of `reader`, and how many bytes were read.
fn scan_reader(mut reader: impl Read, cap: u64) -> (Libs, u64) {
    let overlap = LIBS.iter().map(|l| l.word().len()).max().unwrap_or(1) - 1;
    let mut buffer = vec![0u8; CHUNK + overlap];
    let (mut libs, mut held, mut total) = (Libs::default(), 0, 0);
    loop {
        let room = usize::try_from(cap - total)
            .unwrap_or(usize::MAX)
            .min(buffer.len() - held);
        let read = reader.read(&mut buffer[held..held + room]).unwrap_or(0);
        total += read as u64;
        held += read;
        if read == 0 {
            libs.find(&buffer[..held], held);
            return (libs, total);
        }
        if held > overlap {
            let starts = held - overlap;
            libs.find(&buffer[..held], starts);
            buffer.copy_within(starts..held, 0);
            held = overlap;
        }
    }
}

/// The words of one ELF file, nothing for any other.
pub(crate) fn libs_of(tree: &Tree, real: &Path) -> Libs {
    if !tree.is_elf(real) {
        return Libs::default();
    }
    File::open(tree.path(real)).map_or_else(
        |_| Libs::default(),
        |file| scan_reader(file, MAX_FILE_BYTES).0,
    )
}

/// What the main binary and the tree's libraries name, in that order.
pub(crate) struct Scan(Vec<(PathBuf, Libs)>);

impl Scan {
    /// The first file naming one of `libs`.
    pub(crate) fn first(&self, libs: &[Lib]) -> Option<(&Path, Lib)> {
        self.0.iter().find_map(|(path, found)| {
            libs.iter()
                .find(|lib| found.has(**lib))
                .map(|lib| (path.as_path(), *lib))
        })
    }
}

/// The program if it is an ELF file, else what `AppRun` links to if that is one.
pub(crate) fn main_binary(tree: &Tree, program: &Path) -> Option<PathBuf> {
    if tree.is_elf(program) {
        return Some(program.to_owned());
    }
    tree.file("AppRun").filter(|p| tree.is_elf(p))
}

pub(crate) fn scan(tree: &Tree, main: Option<&Path>, files: &[Found]) -> Scan {
    let programs: &[&str] = if main.is_none() { &BIN_DIRS } else { &[] };
    let dirs: BTreeSet<PathBuf> = LIB_DIRS
        .iter()
        .chain(programs)
        .filter_map(|dir| tree.resolve(Path::new(dir)))
        .collect();
    let libraries = files
        .iter()
        .filter(|f| !f.link && dirs.iter().any(|dir| f.path.starts_with(dir)))
        .map(|f| f.path.as_path())
        .filter(|path| Some(*path) != main);
    let mut scanned = Vec::new();
    let mut total = 0;
    for path in main.into_iter().chain(libraries) {
        if scanned.len() >= MAX_FILES || total >= MAX_TOTAL_BYTES {
            break;
        }
        if !tree.is_elf(path) {
            continue;
        }
        let Ok(file) = File::open(tree.path(path)) else {
            continue;
        };
        let (libs, read) = scan_reader(file, MAX_FILE_BYTES.min(MAX_TOTAL_BYTES - total));
        total += read;
        scanned.push((path.to_owned(), libs));
    }
    Scan(scanned)
}

/// A Wayland client library, a Qt Wayland plugin or Electron clears it.
pub(crate) fn rule(
    exec: &[ExecArg],
    scan: &Scan,
    files: &[Found],
    electron: bool,
) -> Option<X11Rule> {
    let qt_wayland = files.iter().any(|f| {
        let name = f.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        name.starts_with("libqwayland")
            && f.path.extension().is_some_and(|e| e == "so")
            && f.path.parent().is_some_and(|p| p.ends_with("platforms"))
    });
    let wayland = qt_wayland || electron || scan.first(&[Lib::WaylandClient]).is_some();
    let names = [
        (Lib::X11, scan.first(&[Lib::X11]).is_some()),
        (Lib::WaylandClient, wayland),
    ]
    .into_iter()
    .filter(|(_, present)| *present)
    .map(|(lib, _)| lib.word().to_owned())
    .collect();
    verdict(
        exec,
        &ElfProbe {
            needed: Vec::new(),
            names,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_word_across_two_chunks_is_found_and_the_cap_holds() {
        for at in [CHUNK - 3, CHUNK, 2 * CHUNK + 5] {
            let mut data = vec![0u8; at];
            data.extend_from_slice(b"libpipewire-0.3.so.0");
            let (libs, read) = scan_reader(&data[..], u64::MAX);
            assert!(libs.has(Lib::Pipewire), "at {at}");
            assert_eq!(read, data.len() as u64);
            assert!(!scan_reader(&data[..], at as u64).0.has(Lib::Pipewire));
        }
    }
}
