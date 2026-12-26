//! Whether an application carries Chromium (Electron, CEF, a browser): it builds its own sandbox and exits inside the box. Reads files, never runs one.

use std::path::{Path, PathBuf};

use super::x11::{needed, resolve_on_path};
use crate::fsutil::read_capped;

/// A launcher script is read up to here.
const MAX_SCRIPT_BYTES: u64 = 64 * 1024;
/// Programs a launcher script names that are looked at.
const MAX_NAMED: usize = 16;

/// Files Chromium ships beside its binary; `.pak` and ICU files alone also belong to others.
const BESIDE: [&str; 6] = [
    "chrome-sandbox",
    "chrome_crashpad_handler",
    "v8_context_snapshot.bin",
    "snapshot_blob.bin",
    "libcef.so",
    "resources/app.asar",
];

/// What gives the application away: a file beside its program, a library it links, or the Electron its
/// launcher script names. `None` says only that nothing was found.
#[must_use]
pub fn chromium_sign(program: &str, search_path: &str) -> Option<String> {
    let path = resolve_on_path(program, search_path)?;
    sign_of(&path).or_else(|| {
        let real = std::fs::canonicalize(&path).ok()?;
        let script = read_capped_start(&real)?;
        named_programs(&script, search_path)
            .into_iter()
            .take(MAX_NAMED)
            .find_map(|named| {
                if is_electron(&named) {
                    return Some(named.display().to_string());
                }
                sign_of(&named)
            })
    })
}

fn sign_of(path: &Path) -> Option<String> {
    let real = std::fs::canonicalize(path).ok()?;
    if !real.is_file() {
        return None;
    }
    let dir = real.parent()?;
    let mut dirs = vec![dir.to_owned()];
    if let Some(above) = dir
        .parent()
        .filter(|_| dir.file_name().is_some_and(|name| name == "bin"))
    {
        // `/opt/app/bin/app` is a script of the Chromium in `/opt/app`; `/usr/bin/chromium` is a compiled
        // launcher of the one in `/usr/lib/chromium`.
        dirs.push(above.to_owned());
        dirs.push(above.join("lib").join(real.file_name()?));
    }
    for dir in dirs {
        if let Some(found) = BESIDE.iter().map(|f| dir.join(f)).find(|p| p.is_file()) {
            return Some(found.display().to_string());
        }
    }
    needed(&real).into_iter().find(|lib| lib == "libcef.so")
}

/// The start of a `#!` script.
fn read_capped_start(path: &Path) -> Option<String> {
    let bytes = read_capped(path, MAX_SCRIPT_BYTES).ok()?;
    bytes
        .starts_with(b"#!")
        .then(|| String::from_utf8_lossy(&bytes).into_owned())
}

/// The existing files a script names: absolute paths, and Electron by its bare name. Comments are left out.
fn named_programs(script: &str, search_path: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let interpreter = script
        .lines()
        .next()
        .and_then(|first| first.strip_prefix("#!"));
    let code = script.lines().filter(|l| !l.trim_start().starts_with('#'));
    for line in interpreter.into_iter().chain(code) {
        for word in line.split(|c: char| !(c.is_ascii_alphanumeric() || "/._-+@".contains(c))) {
            let path = if word.starts_with('/') {
                Some(PathBuf::from(word)).filter(|p| p.is_file())
            } else if is_electron(Path::new(word)) {
                resolve_on_path(word, search_path).filter(|p| p.is_file())
            } else {
                None
            };
            if let Some(path) = path {
                if !found.contains(&path) {
                    found.push(path);
                }
            }
        }
    }
    found
}

/// `electron` or `electron39`.
fn is_electron(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("electron"))
        .is_some_and(|rest| rest.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    struct Tree(PathBuf);

    impl Tree {
        fn new(label: &str) -> Tree {
            let dir = std::env::temp_dir()
                .join(format!("calisto-chromium-{label}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("bin")).unwrap();
            Tree(fs::canonicalize(dir).unwrap())
        }

        fn file(&self, rel: &str, text: &str) -> PathBuf {
            let path = self.0.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, text).unwrap();
            path
        }

        fn sign(&self, program: &str) -> Option<String> {
            chromium_sign(program, &self.0.join("bin").display().to_string())
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn a_link_to_a_bundled_electron_is_found_by_the_files_beside_it() {
        let tree = Tree::new("link");
        let real = tree.file("lib/app/app", "");
        std::os::unix::fs::symlink(&real, tree.0.join("bin/app")).unwrap();
        assert_eq!(tree.sign("app"), None);
        let helper = tree.file("lib/app/chrome-sandbox", "");
        assert_eq!(tree.sign("app"), Some(helper.display().to_string()));
        assert_eq!(tree.sign("missing"), None);
        // A compiled launcher in `bin` of the browser in `lib`.
        tree.file("bin/browser", "");
        let handler = tree.file("lib/browser/chrome_crashpad_handler", "");
        assert_eq!(tree.sign("browser"), Some(handler.display().to_string()));
    }

    #[test]
    fn launcher_scripts_lead_to_the_electron_or_the_program_they_run() {
        let tree = Tree::new("script");
        tree.file(
            "bin/tool",
            "#!/bin/sh\nexec electron39 /x/app.asar \"$@\"\n",
        );
        assert_eq!(tree.sign("tool"), None, "no such Electron installed");
        let electron = tree.file("bin/electron39", "");
        assert_eq!(tree.sign("tool"), Some(electron.display().to_string()));

        let snapshot = tree.file("opt/brave/v8_context_snapshot.bin", "");
        let brave = tree.file("opt/brave/brave", "");
        tree.file(
            "bin/brave",
            &format!("#!/bin/bash\nexec \"{}\" \"$@\"\n", brave.display()),
        );
        assert_eq!(tree.sign("brave"), Some(snapshot.display().to_string()));

        // Electron as the interpreter.
        tree.file("bin/js", &format!("#!{}\n1;\n", electron.display()));
        assert_eq!(tree.sign("js"), Some(electron.display().to_string()));

        // The script of `/opt/app/bin`, reached through a link.
        let asar = tree.file("opt/code/resources/app.asar", "");
        let code = tree.file("opt/code/bin/code", "#!/bin/sh\n");
        std::os::unix::fs::symlink(code, tree.0.join("bin/code")).unwrap();
        assert_eq!(tree.sign("code"), Some(asar.display().to_string()));
    }

    #[test]
    fn a_comment_a_flags_file_or_a_plain_program_is_no_sign() {
        let tree = Tree::new("plain");
        tree.file("bin/electron", "");
        tree.file("bin/a", "#!/bin/sh\n# runs without electron\nexec mpv\n");
        tree.file("bin/b", "#!/bin/sh\ncat electron-flags.conf\n");
        tree.file("bin/c", "exec electron\n");
        tree.file("lib/viewer/icudtl.dat", "");
        let viewer = tree.file("lib/viewer/viewer", "");
        for program in ["a", "b", "c", viewer.to_str().unwrap()] {
            assert_eq!(tree.sign(program), None, "{program}");
        }
    }
}
