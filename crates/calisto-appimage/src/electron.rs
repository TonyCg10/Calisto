//! Whether the tree carries Chromium (spec 5.5): F5-A's signs, or an Electron payload beside a binary naming it.

use std::path::{Path, PathBuf};

use calisto_core::profile::chromium_sign;

use crate::tree::{Found, Tree};
use crate::x11::{self, Lib};

const PAYLOADS: [&str; 2] = ["resources/app.asar", "resources/app/package.json"];
const MAX_BINARIES: usize = 64;

/// The files that show it, relative to the root; `None` when nothing does.
pub(crate) fn signs(tree: &Tree, program: &Path, files: &[Found]) -> Option<Vec<String>> {
    // The program, then what lies in the root or `usr/bin`; only ELF, so no script is followed to the host.
    let binaries: Vec<PathBuf> = std::iter::once(program.to_owned())
        .chain(
            files
                .iter()
                .filter(|f| !f.link)
                .filter(|f| {
                    f.path
                        .parent()
                        .is_some_and(|p| p.as_os_str().is_empty() || p == Path::new("usr/bin"))
                })
                .map(|f| f.path.clone()),
        )
        .filter(|path| tree.is_elf(path))
        .take(MAX_BINARIES)
        .collect();

    let mut found: Vec<String> = Vec::new();
    let add = |found: &mut Vec<String>, sign: String| {
        if !found.contains(&sign) {
            found.push(sign);
        }
    };
    for binary in &binaries {
        let Some(sign) = tree
            .path(binary)
            .to_str()
            .and_then(|p| chromium_sign(p, ""))
        else {
            continue;
        };
        match Path::new(&sign).strip_prefix(tree.root()) {
            // A link out of the tree is no sign of what the image carries.
            Ok(relative) if tree.file(relative).is_some() => {
                add(&mut found, relative.display().to_string());
            }
            Ok(_) => {}
            Err(_) => add(&mut found, format!("{}: {sign}", binary.display())),
        }
    }
    let payload = PAYLOADS.iter().find(|p| tree.file(p).is_some());
    if let Some(payload) = payload {
        let naming = binaries.iter().find_map(|binary| {
            let libs = x11::libs_of(tree, binary);
            [Lib::Node, Lib::Electron]
                .into_iter()
                .find(|lib| libs.has(*lib))
                .map(|lib| format!("{}: {}", binary.display(), lib.word()))
        });
        if let Some(naming) = naming {
            add(&mut found, (*payload).to_owned());
            add(&mut found, naming);
        }
    }
    (!found.is_empty()).then_some(found)
}
