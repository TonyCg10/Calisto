//! The `.upd_info` line of an `AppImage` (spec 6.3): where its updates come from. HTTPS only.

/// Where updates come from. `None` keeps the line for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateSource {
    Zsync {
        url: String,
    },
    Github {
        owner: String,
        repo: String,
        /// `latest`, or a release tag.
        tag: String,
        /// The asset name, with `*` as the only wildcard.
        pattern: String,
    },
    None {
        line: String,
    },
}

impl UpdateSource {
    /// The host a check downloads from, shown before any download.
    #[must_use]
    pub fn host(&self) -> Option<&str> {
        match self {
            Self::Zsync { url } => https_authority(url),
            Self::Github { .. } => Some("api.github.com"),
            Self::None { .. } => None,
        }
    }
}

/// A line over 1 KiB or with control characters is `None` with an empty line.
#[must_use]
pub fn parse(text: &str) -> UpdateSource {
    let line = text.trim_end_matches(['\0', '\n', '\r', ' ']);
    if line.len() > crate::MAX_UPD_INFO || line.chars().any(char::is_control) {
        return UpdateSource::None {
            line: String::new(),
        };
    }
    let fields: Vec<&str> = line.split('|').collect();
    match fields.as_slice() {
        ["zsync", url] if https_authority(url).is_some() => UpdateSource::Zsync {
            url: (*url).to_owned(),
        },
        ["gh-releases-zsync", owner, repo, tag, pattern]
            if is_slug(owner)
                && is_slug(repo)
                && is_slug(tag)
                && !pattern.is_empty()
                && !pattern.contains('/') =>
        {
            UpdateSource::Github {
                owner: (*owner).to_owned(),
                repo: (*repo).to_owned(),
                tag: (*tag).to_owned(),
                pattern: (*pattern).to_owned(),
            }
        }
        _ => UpdateSource::None {
            line: line.to_owned(),
        },
    }
}

/// One path segment of an API address.
fn is_slug(text: &str) -> bool {
    !matches!(text, "" | "." | "..")
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-~".contains(&b))
}

/// `host[:port]` of a plain HTTPS address: no user, no space, no backslash.
pub(crate) fn https_authority(url: &str) -> Option<&str> {
    let rest = url.strip_prefix("https://")?;
    if url.chars().any(|c| c.is_control() || c == ' ' || c == '\\') {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    let plain = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        && port.is_none_or(|p| p.parse::<u16>().is_ok());
    plain.then_some(authority)
}
