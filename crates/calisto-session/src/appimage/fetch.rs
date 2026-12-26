//! Update information (6.3): the `.zsync` control file, a GitHub release's asset and the download, all with `curl`
//! over HTTPS only.

use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use calisto_appimage::updinfo::UpdateSource;
use calisto_appimage::zsync::{self, Control, MAX_HEADER};
use calisto_core::child::{StreamChild, run_child_output};
use calisto_core::{ChildSpec, open_regular};
use calisto_proto::Reason;
use serde::Deserialize;

use super::{Env, Failure};

const API_CAP: usize = 1024 * 1024;
const API_DEADLINE: Duration = Duration::from_secs(60);
const HEADER_DEADLINE: Duration = Duration::from_secs(60);
const DOWNLOAD_DEADLINE: Duration = Duration::from_secs(4 * 3600);
/// What a server may send past the announced length before the download is cut.
const SLACK: u64 = 1 << 20;
const PROGRESS_EVERY: Duration = Duration::from_millis(200);
const MAX_ASSETS: usize = 512;
/// `curl`'s exit for a body over `--max-filesize`.
const CURL_TOO_LARGE: i32 = 63;

fn failed(detail: impl Into<String>) -> Failure {
    Failure::with(Reason::DownloadFailed, detail)
}

/// The fixed head of every request. `-q` first: a `~/.curlrc` must not add a proxy or turn off verification.
const CURL_FLAGS: [&str; 14] = [
    "-q",
    // `[` and `{` in a URL an image or a server wrote must not become a request series.
    "--globoff",
    "--silent",
    "--show-error",
    "--fail",
    "--location",
    "--proto",
    "=https",
    "--proto-redir",
    "=https",
    "--max-redirs",
    "5",
    "--connect-timeout",
    "30",
];

fn curl(env: &Env) -> Result<Vec<String>, Failure> {
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| Failure::new(Reason::Io))
    };
    let mut argv = vec![text(&env.tools.curl)?];
    argv.extend(CURL_FLAGS.map(str::to_owned));
    if let Some(cacert) = &env.tools.cacert {
        argv.extend(["--cacert".to_owned(), text(cacert)?]);
    }
    Ok(argv)
}

fn refs(argv: &[String]) -> Vec<&str> {
    argv.iter().map(String::as_str).collect()
}

/// `*` is the only wildcard.
fn glob(pattern: &str, name: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(mut rest) = name.strip_prefix(first) else {
        return false;
    };
    let Some(mut part) = parts.next() else {
        return rest.is_empty();
    };
    for next in parts {
        match rest.find(part) {
            Some(at) => rest = &rest[at + part.len()..],
            None => return false,
        }
        part = next;
    }
    rest.ends_with(part)
}

#[derive(Deserialize)]
struct Release {
    #[serde(default)]
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

/// The control file's address: the line's own, or the first asset of the release that matches.
fn control_url(env: &Env, source: &UpdateSource, cancel: &AtomicBool) -> Result<String, Failure> {
    let (owner, repo, tag, pattern) = match source {
        UpdateSource::Zsync { url } => return Ok(url.clone()),
        UpdateSource::Github {
            owner,
            repo,
            tag,
            pattern,
        } => (owner, repo, tag, pattern),
        UpdateSource::None { .. } => return Err(Failure::new(Reason::NoUpdate)),
    };
    let release = if tag == "latest" {
        "latest".to_owned()
    } else {
        format!("tags/{tag}")
    };
    let mut argv = curl(env)?;
    argv.extend(
        [
            "--max-time",
            "30",
            "--max-filesize",
            "1048576",
            "--header",
            "Accept: application/vnd.github+json",
        ]
        .map(str::to_owned),
    );
    argv.push(format!(
        "{}/repos/{owner}/{repo}/releases/{release}",
        env.tools.github_api
    ));
    let output = run_child_output(
        &ChildSpec {
            argv: &refs(&argv),
            stdout_cap: API_CAP,
            deadline: API_DEADLINE,
        },
        cancel,
    )
    .map_err(|e| failed(format!("curl: {e}")))?;
    if output.code != Some(0) {
        return Err(failed(format!("release list: curl {:?}", output.code)));
    }
    let release: Release =
        serde_json::from_slice(&output.stdout).map_err(|_| failed("release list is not JSON"))?;
    release
        .assets
        .into_iter()
        .take(MAX_ASSETS)
        .find(|asset| glob(pattern, &asset.name))
        .map(|asset| asset.browser_download_url)
        .filter(|url| url.starts_with("https://"))
        .ok_or_else(|| failed("no asset of the release matches"))
}

/// The header of the control file and the address of the file it describes.
pub(crate) fn control(
    env: &Env,
    source: &UpdateSource,
    cancel: &AtomicBool,
) -> Result<(String, Control), Failure> {
    let url = control_url(env, source, cancel)?;
    let mut argv = curl(env)?;
    // The header is all that is read: a server that ignores the range is cut after it.
    argv.extend(["--max-time", "60", "--range", "0-65535"].map(str::to_owned));
    argv.push(url.clone());
    let mut child = StreamChild::spawn(&refs(&argv)).map_err(|e| failed(format!("curl: {e}")))?;
    let started = Instant::now();
    let mut head = Vec::new();
    let complete = |head: &[u8]| head.windows(2).any(|w| w == b"\n\n");
    while !complete(&head) && head.len() < MAX_HEADER && started.elapsed() < HEADER_DEADLINE {
        if cancel.load(Ordering::Acquire) {
            return Err(Failure::cancelled());
        }
        if child.read(&mut head, PROGRESS_EVERY).is_err() {
            break;
        }
    }
    drop(child);
    head.truncate(MAX_HEADER);
    let control = zsync::parse_header(&head)
        .map_err(|e| failed(e.detail().unwrap_or("no control file").to_owned()))?;
    let file = zsync::resolve(&url, &control.url).ok_or_else(|| failed("not an HTTPS address"))?;
    Ok((file, control))
}

pub(crate) fn sha1_of(path: &Path) -> io::Result<[u8; 20]> {
    calisto_appimage::sha1::digest(open_regular(path)?)
}

/// Downloads `url` into the new file `dest` (0600) and checks it is what the control file announced.
pub(crate) fn download(
    env: &Env,
    url: &str,
    control: &Control,
    dest: &Path,
    cancel: &AtomicBool,
    progress: &(dyn Fn(u64) + Sync),
) -> Result<(), Failure> {
    use std::os::unix::fs::OpenOptionsExt;
    let cap = control.length.saturating_add(SLACK);
    let _ = std::fs::remove_file(dest);
    // `curl --output` keeps the mode of a file that is there.
    File::options()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(dest)?;
    let mut argv = curl(env)?;
    argv.extend(
        [
            "--speed-limit",
            "1024",
            "--speed-time",
            "60",
            "--max-filesize",
        ]
        .map(str::to_owned),
    );
    argv.push(cap.to_string());
    argv.push("--output".to_owned());
    argv.push(
        dest.to_str()
            .ok_or_else(|| Failure::new(Reason::Io))?
            .to_owned(),
    );
    argv.push(url.to_owned());

    let stop = AtomicBool::new(false);
    let done = AtomicBool::new(false);
    let result = std::thread::scope(|scope| {
        scope.spawn(|| {
            while !done.load(Ordering::Acquire) {
                let written = dest.metadata().map_or(0, |m| m.len());
                progress(written);
                // A server that announces no length is not stopped by `--max-filesize` in every curl.
                if cancel.load(Ordering::Acquire) || written > cap {
                    stop.store(true, Ordering::Release);
                }
                std::thread::sleep(PROGRESS_EVERY);
            }
        });
        let result = run_child_output(
            &ChildSpec {
                argv: &refs(&argv),
                stdout_cap: 4096,
                deadline: DOWNLOAD_DEADLINE,
            },
            &stop,
        );
        done.store(true, Ordering::Release);
        result
    });
    if cancel.load(Ordering::Acquire) {
        return Err(Failure::cancelled());
    }
    let length = dest.metadata().map_or(0, |m| m.len());
    if length > cap {
        return Err(Failure::with(Reason::Mismatch, "longer than announced"));
    }
    match result {
        Ok(output) if output.code == Some(0) => {}
        Ok(output) if output.code == Some(CURL_TOO_LARGE) => {
            return Err(Failure::with(Reason::Mismatch, "longer than announced"));
        }
        Ok(output) => return Err(failed(format!("curl {:?}", output.code))),
        Err(e) => return Err(failed(format!("curl: {e}"))),
    }
    if length != control.length {
        return Err(Failure::with(Reason::Mismatch, "not the announced length"));
    }
    if sha1_of(dest)? != control.sha1 {
        return Err(Failure::with(Reason::Mismatch, "not the announced SHA-1"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn curl_takes_urls_literally_and_https_only() {
        for flag in ["--globoff", "=https", "--proto-redir"] {
            assert!(CURL_FLAGS.contains(&flag), "{flag}");
        }
    }

    #[test]
    fn appimage_asset_patterns_take_stars_only() {
        for (pattern, name, want) in [
            (
                "App-*-x86_64.AppImage.zsync",
                "App-1.2-x86_64.AppImage.zsync",
                true,
            ),
            (
                "App-*-x86_64.AppImage.zsync",
                "App-1.2-aarch64.AppImage.zsync",
                false,
            ),
            ("*.zsync", "a.zsync", true),
            ("a*b*c", "aXbYc", true),
            ("a*b*c", "ac", false),
            ("a*a", "a", false),
            ("exact", "exact", true),
            ("exact", "exactly", false),
        ] {
            assert_eq!(glob(pattern, name), want, "{pattern} {name}");
        }
    }
}
