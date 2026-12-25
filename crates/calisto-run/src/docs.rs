//! File arguments through the document portal (spec 4.6): each local file becomes its path under
//! `$XDG_RUNTIME_DIR/doc/<doc-id>/<name>`; other arguments pass unchanged.

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

use crate::{Host, Refusal, copy};

/// What one argument is: a local file to forward, or anything else.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Arg {
    File(PathBuf),
    Other(OsString),
}

fn classify(arg: &OsStr, cwd: &Path) -> Arg {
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
    if path.is_file() {
        Arg::File(path)
    } else {
        Arg::Other(arg.to_owned())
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

/// The arguments as the box sees them, and whether any file was forwarded (the box then mounts `doc`).
///
/// # Errors
/// A file the portal would not take: the launch is refused, never widened.
pub fn forward(
    host: &mut dyn Host,
    app_id: &str,
    args: &[OsString],
    cwd: &Path,
    runtime_dir: &Path,
) -> Result<(Vec<OsString>, bool), Refusal> {
    let classified: Vec<Arg> = args.iter().map(|a| classify(a, cwd)).collect();
    let files: Vec<PathBuf> = classified
        .iter()
        .filter_map(|a| match a {
            Arg::File(p) => Some(p.clone()),
            Arg::Other(_) => None,
        })
        .collect();
    if files.is_empty() {
        return Ok((args.to_vec(), false));
    }
    let refused = || Refusal::new(copy::document_refused(&files[0].display().to_string()));
    let ids = host.add_documents(app_id, &files).map_err(|_| refused())?;
    if ids.len() != files.len() || ids.iter().any(|id| !is_doc_id(id)) {
        return Err(refused());
    }
    let mut ids = ids.into_iter();
    let mut out = Vec::with_capacity(classified.len());
    for arg in classified {
        match arg {
            Arg::Other(a) => out.push(a),
            Arg::File(path) => {
                let (Some(id), Some(name)) = (ids.next(), path.file_name()) else {
                    return Err(refused());
                };
                out.push(runtime_dir.join("doc").join(id).join(name).into_os_string());
            }
        }
    }
    Ok((out, true))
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

    #[test]
    fn arguments_are_classified() {
        let dir = std::env::temp_dir().join(format!("calisto-run-docs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("a b.txt");
        std::fs::write(&file, "x").unwrap();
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
            Arg::Other(dir.clone().into())
        );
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
