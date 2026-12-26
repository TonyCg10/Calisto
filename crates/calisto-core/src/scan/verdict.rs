//! Parses one `clamd` reply (FILDES) into a verdict.

const MAX_REPLY: usize = 4096;
const MAX_SIGNATURE: usize = 256;
const MAX_MESSAGE: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Clean,
    Found(String),
    /// A size or recursion limit stopped the scan; shown, never quarantined.
    NotFullyScanned(String),
    Error(String),
}

/// Accepts the reply with or without its trailing NUL and with or without the `fd[N]: ` prefix.
#[must_use]
pub fn parse_reply(reply: &[u8]) -> Verdict {
    if reply.len() > MAX_REPLY {
        return Verdict::Error("reply too long".to_owned());
    }
    let text = String::from_utf8_lossy(reply);
    let text = text.trim_matches(|c: char| c == '\0' || c.is_whitespace());
    let body = strip_fd_prefix(text);
    if body == "OK" {
        return Verdict::Clean;
    }
    if let Some(sig) = body.strip_suffix(" FOUND") {
        let sig = sig.trim();
        if sig.is_empty() || sig.len() > MAX_SIGNATURE || sig.chars().any(char::is_control) {
            return Verdict::Error("malformed detection".to_owned());
        }
        if sig.starts_with("Heuristics.Limits.Exceeded") {
            return Verdict::NotFullyScanned(sig.to_owned());
        }
        return Verdict::Found(sig.to_owned());
    }
    let message = body.strip_suffix("ERROR").unwrap_or(body).trim();
    Verdict::Error(
        message
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_MESSAGE)
            .collect(),
    )
}

fn strip_fd_prefix(text: &str) -> &str {
    text.strip_prefix("fd[")
        .and_then(|rest| rest.split_once("]: "))
        .filter(|(n, _)| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        .map_or(text, |(_, body)| body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_clamd_replies() {
        let table: &[(&[u8], Verdict)] = &[
            (b"fd[9]: OK\0", Verdict::Clean),
            (b"OK", Verdict::Clean),
            (
                b"fd[10]: Eicar-Test-Signature FOUND\0",
                Verdict::Found("Eicar-Test-Signature".into()),
            ),
            (
                b"Eicar-Test-Signature FOUND",
                Verdict::Found("Eicar-Test-Signature".into()),
            ),
            (
                b"fd[9]: Heuristics.Limits.Exceeded.MaxFileSize FOUND\0",
                Verdict::NotFullyScanned("Heuristics.Limits.Exceeded.MaxFileSize".into()),
            ),
            (b"ERROR\0", Verdict::Error(String::new())),
            (
                b"fd[9]: Error processing command. ERROR\0",
                Verdict::Error("Error processing command.".into()),
            ),
            (b"something odd\0", Verdict::Error("something odd".into())),
            (b" FOUND", Verdict::Error("FOUND".into())),
            (b"a\x01 FOUND", Verdict::Error("malformed detection".into())),
            (b"fd[x]: OK", Verdict::Error("fd[x]: OK".into())),
        ];
        for (reply, want) in table {
            assert_eq!(
                &parse_reply(reply),
                want,
                "{:?}",
                String::from_utf8_lossy(reply)
            );
        }
    }

    #[test]
    fn hostile_replies_are_bounded() {
        assert_eq!(
            parse_reply(&vec![b'a'; 5000]),
            Verdict::Error("reply too long".into())
        );
        let long = format!("{} FOUND", "a".repeat(300));
        assert!(matches!(parse_reply(long.as_bytes()), Verdict::Error(_)));
        assert!(matches!(parse_reply(b"a\x1b[2J FOUND"), Verdict::Error(_)));
        assert!(matches!(
            parse_reply(&[0xff, 0xfe, b' ', b'O', b'K']),
            Verdict::Error(_)
        ));
    }
}
