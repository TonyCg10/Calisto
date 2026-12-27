//! File arguments through the document portal (spec 4.6): each local file becomes its path under
//! `$XDG_RUNTIME_DIR/doc/<doc-id>/<name>`; other arguments pass unchanged.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use calisto_core::profile::validate::follow_argument;
use calisto_core::profile::{BoxSpec, Env};

use crate::{Host, Refusal, copy};

/// What one argument is: a local file to forward, or anything else.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Arg {
    File(PathBuf),
    /// Already in the box at its own path: a system file, or inside a granted folder.
    Visible(PathBuf),
    /// A folder, device or socket: the portal forwards none of them.
    Unshared(PathBuf),
    /// Reached through a link the application may have planted, or into a forbidden path.
    Astray(PathBuf),
    Other(OsString),
}

fn classify(arg: &OsStr, cwd: &Path, spec: &BoxSpec, env: &Env) -> Arg {
    let bytes = arg.as_bytes();
    let path = if let Some(rest) = bytes.strip_prefix(b"file://") {
        // `file:///x` and `file://localhost/x`; another host is not a local file.
        let rest = rest.strip_prefix(b"localhost").unwrap_or(rest);
        match (rest.first(), percent_decode(rest)) {
            (Some(b'/'), Some(decoded)) => PathBuf::from(OsString::from_vec(decoded)),
            _ => return Arg::Other(arg.to_owned()),
        }
    } else if bytes.starts_with(b"-")
        || bytes.is_empty()
        || bytes.contains(&b':') && !bytes.starts_with(b"/")
    {
        // An option, or a URI of another scheme (`https:`), passes unchanged.
        return Arg::Other(arg.to_owned());
    } else {
        cwd.join(arg)
    };
    // The portal names a document after the file itself, not after a link to it.
    let Some((end, trusted)) = follow_argument(&path, env, &spec.home_host, &spec.granted) else {
        return Arg::Other(arg.to_owned());
    };
    let Ok(meta) = std::fs::symlink_metadata(&end) else {
        return Arg::Other(arg.to_owned());
    };
    if visible(&end, spec) {
        Arg::Visible(end)
    } else if !trusted {
        Arg::Astray(path)
    } else if meta.is_file() {
        Arg::File(end)
    } else {
        Arg::Unshared(end)
    }
}

fn percent_decode(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = bytes.get(i + 1..i + 3)?;
            let text = std::str::from_utf8(hex).ok()?;
            out.push(u8::from_str_radix(text, 16).ok()?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    // A decoded NUL would cut the path short.
    (!out.contains(&0)).then_some(out)
}

/// Whether the box has `path` at its own place: the system's read-only folders and the granted ones.
fn visible(path: &Path, spec: &BoxSpec) -> bool {
    ["/usr", "/etc", "/opt"].iter().any(|d| path.starts_with(d))
        || spec.granted.iter().any(|g| path.starts_with(&g.path))
}

/// The arguments as the box sees them, and whether any file was forwarded (the box then mounts `doc`).
///
/// # Errors
/// A file the portal would not take, or a folder the box does not see: the launch is refused, never widened.
pub fn forward(
    host: &mut dyn Host,
    args: &[OsString],
    cwd: &Path,
    spec: &BoxSpec,
) -> Result<(Vec<OsString>, bool), Refusal> {
    let env = host.env().profile.clone();
    let classified: Vec<Arg> = args.iter().map(|a| classify(a, cwd, spec, &env)).collect();
    if let Some(reason) = classified.iter().find_map(|a| match a {
        Arg::Unshared(p) => Some(copy::not_shared(&p.display().to_string())),
        Arg::Astray(p) => Some(copy::astray(&p.display().to_string())),
        _ => None,
    }) {
        return Err(Refusal::new(reason));
    }
    let files: Vec<PathBuf> = classified
        .iter()
        .filter_map(|a| match a {
            Arg::File(p) => Some(p.clone()),
            _ => None,
        })
        .collect();
    let refused = || {
        let first = files.first().map(|f| f.display().to_string());
        Refusal::new(copy::document_refused(&first.unwrap_or_default()))
    };
    let ids = if files.is_empty() {
        Vec::new()
    } else {
        match host.add_documents(&spec.id, &files) {
            Ok(ids) => ids,
            Err(why) => {
                host.say(&format!("calisto-run: {}\n", copy::plain(&why)));
                return Err(refused());
            }
        }
    };
    if ids.len() != files.len() || ids.iter().any(|id| !is_doc_id(id)) {
        return Err(refused());
    }
    let mut ids = ids.into_iter();
    let mut out = Vec::with_capacity(classified.len());
    for arg in classified {
        match arg {
            Arg::Other(a) => out.push(a),
            Arg::Visible(p) | Arg::Unshared(p) | Arg::Astray(p) => out.push(p.into_os_string()),
            Arg::File(path) => {
                let (Some(id), Some(name)) = (ids.next(), path.file_name()) else {
                    return Err(refused());
                };
                out.push(
                    spec.runtime_dir
                        .join("doc")
                        .join(id)
                        .join(name)
                        .into_os_string(),
                );
            }
        }
    }
    Ok((out, !files.is_empty()))
}

/// A document id names one directory under `doc/`: no separator, no dot entry.
fn is_doc_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a_box(home: &Path) -> (BoxSpec, Env) {
        use calisto_core::profile::{Offered, box_spec, default_profile, validate};
        let env = Env::new(home, &home.join("run"));
        let profile = default_profile("x.desktop", "x", vec!["/x".into()], &Offered::default());
        let resolved = validate::validate(&profile, &env).unwrap();
        (box_spec(&profile, &resolved, &env, "1"), env)
    }

    #[test]
    fn arguments_are_classified() {
        let dir = std::env::temp_dir().join(format!("calisto-run-docs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dir = std::fs::canonicalize(dir).unwrap();
        let file = dir.join("a b.txt");
        std::fs::write(&file, "x").unwrap();
        let (spec, env) = a_box(&dir);
        let classify = |arg: &OsStr, cwd: &Path| classify(arg, cwd, &spec, &env);
        let uri = format!("file://{}", dir.join("a%20b.txt").display());
        assert_eq!(classify(OsStr::new(&uri), &dir), Arg::File(file.clone()));
        assert_eq!(
            classify(OsStr::new("a b.txt"), &dir),
            Arg::File(file.clone())
        );
        assert_eq!(
            classify(file.as_os_str(), Path::new("/")),
            Arg::File(file.clone())
        );
        for other in [
            "--fullscreen",
            "https://example.org/a",
            "file://host/x",
            "nope.txt",
            "file:///x%00y",
            "",
        ] {
            assert_eq!(
                classify(OsStr::new(other), &dir),
                Arg::Other(other.into()),
                "{other}"
            );
        }
        assert_eq!(
            classify(dir.as_os_str(), Path::new("/")),
            Arg::Unshared(dir.clone())
        );
        assert_eq!(
            classify(OsStr::new("/usr/bin/../bin"), &dir),
            Arg::Visible("/usr/bin".into())
        );
        std::os::unix::fs::symlink(&file, dir.join("link")).unwrap();
        assert_eq!(classify(OsStr::new("link"), &dir), Arg::File(file.clone()));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn doc_ids_name_one_directory() {
        assert!(is_doc_id("8nF32y4_3BG8pMnd1FvRXQ"));
        for bad in ["", "..", "a/b", "a.b", &"x".repeat(65)] {
            assert!(!is_doc_id(bad), "{bad}");
        }
    }
}
