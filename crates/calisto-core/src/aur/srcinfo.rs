//! `.SRCINFO` parser: package base, version, names, sources with host and checksum state.

use std::collections::BTreeMap;
use std::fmt;

use super::{MAX_SOURCES, MAX_SRCINFO};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SrcInfo {
    pub pkgbase: String,
    /// `[epoch:]pkgver-pkgrel`.
    pub version: String,
    pub pkgnames: Vec<String>,
    pub sources: Vec<Source>,
    pub install: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Source {
    pub raw: String,
    /// The part after `name::`, when it has a scheme.
    pub url: Option<String>,
    /// Lower-case host of an http(s), ftp, git or VCS-prefixed URL.
    pub host: Option<String>,
    pub vcs: bool,
    pub checksum_skip: bool,
}

/// Bytes of `[epoch:]pkgver-pkgrel`.
const MAX_VERSION: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SrcInfoError {
    TooLarge,
    TooMany,
    MissingPkgbase,
    /// A version over 128 bytes: it is stored in the record and printed.
    LongVersion,
}

impl fmt::Display for SrcInfoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => ".SRCINFO is too large",
            Self::TooMany => ".SRCINFO lists too many sources or names",
            Self::MissingPkgbase => ".SRCINFO has no pkgbase",
            Self::LongVersion => ".SRCINFO has a version over 128 bytes",
        })
    }
}

impl std::error::Error for SrcInfoError {}

const SUM_KINDS: [&str; 8] = [
    "md5sums",
    "sha1sums",
    "sha224sums",
    "sha256sums",
    "sha384sums",
    "sha512sums",
    "b2sums",
    "cksums",
];

/// Parses `.SRCINFO` text.
///
/// # Errors
/// `TooLarge` over 256 KiB, `TooMany` over 256 sources or names, `MissingPkgbase` without `pkgbase`.
pub fn parse_srcinfo(text: &str) -> Result<SrcInfo, SrcInfoError> {
    if text.len() > MAX_SRCINFO {
        return Err(SrcInfoError::TooLarge);
    }
    let mut pkgbase = None;
    let (mut pkgver, mut pkgrel, mut epoch) = (String::new(), String::new(), String::new());
    let mut pkgnames = Vec::new();
    let mut install: Vec<String> = Vec::new();
    // (arch, source) in file order; the index of a source inside its arch is its checksum slot.
    let mut sources: Vec<(String, Source)> = Vec::new();
    let mut per_arch: BTreeMap<String, usize> = BTreeMap::new();
    let mut sums: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();

    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        let (base, arch) = key.split_once('_').unwrap_or((key, ""));
        match key {
            "pkgbase" => {
                if pkgbase.is_none() {
                    pkgbase = Some(value.to_string());
                }
            }
            "pkgver" => pkgver = value.to_string(),
            "pkgrel" => pkgrel = value.to_string(),
            "epoch" => epoch = value.to_string(),
            "pkgname" => {
                if pkgnames.len() >= MAX_SOURCES {
                    return Err(SrcInfoError::TooMany);
                }
                pkgnames.push(value.to_string());
            }
            "install" => {
                if !value.is_empty() && !install.iter().any(|i| i == value) {
                    install.push(value.to_string());
                }
            }
            _ if base == "source" => {
                if sources.len() >= MAX_SOURCES {
                    return Err(SrcInfoError::TooMany);
                }
                *per_arch.entry(arch.to_string()).or_insert(0) += 1;
                sources.push((arch.to_string(), parse_source(value)));
            }
            _ if SUM_KINDS.contains(&base) => {
                sums.entry((arch.to_string(), base.to_string()))
                    .or_default()
                    .push(value.to_string());
            }
            _ => {}
        }
    }

    let pkgbase = pkgbase.ok_or(SrcInfoError::MissingPkgbase)?;
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let sources = sources
        .into_iter()
        .map(|(arch, mut source)| {
            let slot = seen.entry(arch.clone()).or_insert(0);
            let index = *slot;
            *slot += 1;
            source.checksum_skip = sums
                .iter()
                .any(|((a, _), list)| *a == arch && list.get(index).is_some_and(|s| s == "SKIP"));
            source
        })
        .collect();
    let mut version = String::new();
    if !epoch.is_empty() && epoch != "0" {
        version.push_str(&epoch);
        version.push(':');
    }
    version.push_str(&pkgver);
    if !pkgrel.is_empty() {
        version.push('-');
        version.push_str(&pkgrel);
    }
    if version.len() > MAX_VERSION {
        return Err(SrcInfoError::LongVersion);
    }
    Ok(SrcInfo {
        pkgbase,
        version,
        pkgnames,
        sources,
        install,
    })
}

fn parse_source(raw: &str) -> Source {
    let target = raw.split_once("::").map_or(raw, |(_, rest)| rest);
    let mut source = Source {
        raw: raw.to_string(),
        ..Source::default()
    };
    let Some((scheme, rest)) = target.split_once("://") else {
        return source;
    };
    let scheme = scheme.to_ascii_lowercase();
    source.url = Some(target.to_string());
    source.vcs = ["git", "svn", "hg", "bzr", "fossil"]
        .iter()
        .any(|v| scheme == *v || scheme.starts_with(&format!("{v}+")));
    // Any scheme a `DLAGENTS` entry can fetch (`rsync`, `scp`, …) names a host; `file://` none.
    source.host = host_of(rest);
    source
}

fn host_of(rest: &str) -> Option<String> {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(inner) = authority.strip_prefix('[') {
        inner.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host.trim().to_ascii_lowercase();
    if host.is_empty() { None } else { Some(host) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_version_is_refused() {
        let text = format!(
            "pkgbase = a\n\tpkgver = {}\n\tpkgrel = 1\npkgname = a\n",
            "1".repeat(130)
        );
        assert_eq!(parse_srcinfo(&text), Err(SrcInfoError::LongVersion));
    }

    #[test]
    fn every_scheme_names_its_host() {
        for (raw, host) in [
            ("rsync://Evil.example/x.tar", Some("evil.example")),
            ("x::scp://user@host.example:/srv/x", Some("host.example")),
            ("fossil+https://f.example/repo", Some("f.example")),
            ("file:///srv/x.tar", None),
        ] {
            assert_eq!(parse_source(raw).host.as_deref(), host, "{raw}");
        }
    }

    #[test]
    fn srcinfo_parses_split_package_and_arch_sources() {
        let text = "pkgbase = example-bin\n\tpkgver = 2.4.1\n\tpkgrel = 1\n\tepoch = 1\n\
            \tsource = https://Downloads.Example.net:8443/example-2.4.1.tar.gz\n\
            \tsha256sums = SKIP\n\
            \tsource = local.patch\n\tsha256sums = abc\n\
            \tsource_x86_64 = foo::git+https://user@github.com/x/y.git#tag=v1\n\
            \tsha256sums_x86_64 = SKIP\n\n\
            pkgname = example-bin\n\tinstall = example.install\n\
            pkgname = example-bin-docs\n\tinstall = example.install\n";
        let info = parse_srcinfo(text).unwrap();
        assert_eq!(info.pkgbase, "example-bin");
        assert_eq!(info.version, "1:2.4.1-1");
        assert_eq!(info.pkgnames, ["example-bin", "example-bin-docs"]);
        assert_eq!(info.install, ["example.install"]);
        assert_eq!(info.sources.len(), 3);
        let first = &info.sources[0];
        assert_eq!(first.host.as_deref(), Some("downloads.example.net"));
        assert!(first.checksum_skip && !first.vcs);
        let local = &info.sources[1];
        assert!(local.host.is_none() && local.url.is_none() && !local.checksum_skip);
        let git = &info.sources[2];
        assert!(git.vcs && git.checksum_skip);
        assert_eq!(git.host.as_deref(), Some("github.com"));
    }

    #[test]
    fn srcinfo_rejects_oversize_and_missing_pkgbase() {
        let big = "x".repeat(MAX_SRCINFO + 1);
        assert_eq!(parse_srcinfo(&big), Err(SrcInfoError::TooLarge));
        assert_eq!(
            parse_srcinfo("pkgver = 1\n"),
            Err(SrcInfoError::MissingPkgbase)
        );
        let many: String = std::iter::once("pkgbase = a\n".to_owned())
            .chain((0..=MAX_SOURCES).map(|i| format!("source = f{i}\n")))
            .collect();
        assert_eq!(parse_srcinfo(&many), Err(SrcInfoError::TooMany));
    }
}
