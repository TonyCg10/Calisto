//! Desktop Entry `Exec` lines: parsing without a shell, field-code expansion, the profile's exec prefix.

use std::ffi::OsString;
use std::fmt;

use super::{MAX_FILE_ARG_BYTES, MAX_FILE_ARGS};

const MAX_EXEC_BYTES: usize = 8192;
const MAX_WORDS: usize = 64;
const SHELLS: [&str; 6] = ["sh", "bash", "dash", "zsh", "ksh", "fish"];
/// Unquoted, these make the line a shell line (the spec says they must be quoted).
const SHELL_CHARS: [char; 6] = ['|', ';', '&', '>', '<', '`'];

/// The field codes that carry files or addresses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldCode {
    /// `%f`
    File,
    /// `%F`
    Files,
    /// `%u`
    Url,
    /// `%U`
    Urls,
}

impl FieldCode {
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            FieldCode::File => "%f",
            FieldCode::Files => "%F",
            FieldCode::Url => "%u",
            FieldCode::Urls => "%U",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecArg {
    Lit(String),
    Field(FieldCode),
    /// `env A=B prog`: the variable, kept apart from the arguments.
    Env(String, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecError {
    Empty,
    TooLong,
    TooManyWords,
    /// `sh -c …` or a reserved shell character outside quotes: a shell would be needed.
    ShellExec,
    /// A field code inside a word or inside quotes.
    FieldInWord,
    UnknownFieldCode,
    Unterminated,
    /// A control character other than space and tab.
    Control,
    /// `env` with an option; only `env NAME=value program` is understood.
    EnvOption,
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            ExecError::Empty => "the Exec line has no program",
            ExecError::TooLong => "the Exec line is too long",
            ExecError::TooManyWords => "the Exec line has too many words",
            ExecError::ShellExec => "the Exec line needs a shell",
            ExecError::FieldInWord => "a field code is inside a word or in quotes",
            ExecError::UnknownFieldCode => "unknown field code",
            ExecError::Unterminated => "an open quote is not closed",
            ExecError::Control => "a control character in the Exec line",
            ExecError::EnvOption => "`env` with an option",
        })
    }
}

impl std::error::Error for ExecError {}

/// The Desktop Entry string escapes (`\s`, `\n`, `\t`, `\r`, `\\`); any other backslash stays.
fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.clone().next() {
            Some('s') => out.push(' '),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            _ => {
                out.push('\\');
                continue;
            }
        }
        chars.next();
    }
    out
}

enum Code {
    Kept(FieldCode),
    Dropped,
}

fn code_of(c: char) -> Result<Code, ExecError> {
    match c {
        'f' => Ok(Code::Kept(FieldCode::File)),
        'F' => Ok(Code::Kept(FieldCode::Files)),
        'u' => Ok(Code::Kept(FieldCode::Url)),
        'U' => Ok(Code::Kept(FieldCode::Urls)),
        // Deprecated codes, and `%i %c %k`, which a profile cannot honour: removed.
        'd' | 'D' | 'n' | 'N' | 'v' | 'm' | 'i' | 'c' | 'k' => Ok(Code::Dropped),
        _ => Err(ExecError::UnknownFieldCode),
    }
}

#[derive(Default)]
struct Word {
    text: String,
    started: bool,
    quoted: bool,
    codes: usize,
    field: Option<FieldCode>,
}

impl Word {
    fn finish(self) -> Result<Option<ExecArg>, ExecError> {
        if self.codes > 0 && (!self.text.is_empty() || self.quoted || self.codes > 1) {
            return Err(ExecError::FieldInWord);
        }
        Ok(match self.field {
            Some(code) => Some(ExecArg::Field(code)),
            None if self.codes > 0 => None,
            None => Some(ExecArg::Lit(self.text)),
        })
    }
}

fn is_env_name(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Splits an `Exec` value, as written in the file, into arguments; never runs or expands anything.
/// Double quotes group; inside them a backslash escapes `"` `` ` `` `$` `\`; `%%` is a literal `%`.
/// `%f %F %u %U` must be a whole unquoted word; other codes are removed.
///
/// # Errors
/// See `ExecError`: a shell line, a field code in a word, an open quote, a bound.
pub fn parse_exec(value: &str) -> Result<Vec<ExecArg>, ExecError> {
    if value.len() > MAX_EXEC_BYTES {
        return Err(ExecError::TooLong);
    }
    let text = unescape(value);
    let mut words: Vec<Option<ExecArg>> = Vec::new();
    let mut word = Word::default();
    let mut in_quote = false;
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != ' ' && c != '\t' && c.is_control() {
            return Err(ExecError::Control);
        }
        if in_quote {
            match c {
                '"' => in_quote = false,
                '\\' => match chars.peek() {
                    Some(&n) if matches!(n, '"' | '`' | '$' | '\\') => {
                        word.text.push(n);
                        chars.next();
                    }
                    _ => word.text.push('\\'),
                },
                '%' => match chars.next() {
                    Some('%') => word.text.push('%'),
                    Some(n) => {
                        code_of(n)?;
                        return Err(ExecError::FieldInWord);
                    }
                    None => return Err(ExecError::UnknownFieldCode),
                },
                _ => word.text.push(c),
            }
            continue;
        }
        match c {
            ' ' | '\t' => {
                if word.started {
                    words.push(std::mem::take(&mut word).finish()?);
                }
            }
            '"' => {
                word.started = true;
                word.quoted = true;
                in_quote = true;
            }
            '%' => {
                word.started = true;
                match chars.next() {
                    Some('%') => word.text.push('%'),
                    Some(n) => {
                        word.codes += 1;
                        if let Code::Kept(code) = code_of(n)? {
                            word.field = Some(code);
                        }
                    }
                    None => return Err(ExecError::UnknownFieldCode),
                }
            }
            '$' => return Err(ExecError::ShellExec),
            c if SHELL_CHARS.contains(&c) => return Err(ExecError::ShellExec),
            c => {
                word.started = true;
                word.text.push(c);
            }
        }
        if words.len() > MAX_WORDS {
            return Err(ExecError::TooManyWords);
        }
    }
    if in_quote {
        return Err(ExecError::Unterminated);
    }
    if word.started {
        words.push(word.finish()?);
    }
    let args: Vec<ExecArg> = words.into_iter().flatten().collect();
    if args.len() > MAX_WORDS {
        return Err(ExecError::TooManyWords);
    }
    finish(args)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Moves `env A=B` items into `Env` and refuses shell lines.
fn finish(args: Vec<ExecArg>) -> Result<Vec<ExecArg>, ExecError> {
    let mut out = Vec::with_capacity(args.len());
    let mut rest = args.into_iter().peekable();
    if matches!(rest.peek(), Some(ExecArg::Lit(p)) if basename(p) == "env") {
        rest.next();
        while let Some(ExecArg::Lit(word)) = rest.peek() {
            if word.starts_with('-') {
                return Err(ExecError::EnvOption);
            }
            let Some((name, value)) = word.split_once('=').filter(|(n, _)| is_env_name(n)) else {
                break;
            };
            out.push(ExecArg::Env(name.to_owned(), value.to_owned()));
            rest.next();
        }
    }
    let program = match rest.next() {
        Some(ExecArg::Lit(p)) if !p.is_empty() => p,
        _ => return Err(ExecError::Empty),
    };
    let rest: Vec<ExecArg> = rest.collect();
    if SHELLS.contains(&basename(&program))
        && rest.iter().any(|a| {
            matches!(a, ExecArg::Lit(f) if f.starts_with('-') && !f.starts_with("--") && f.contains('c'))
        })
    {
        return Err(ExecError::ShellExec);
    }
    out.push(ExecArg::Lit(program));
    out.extend(rest);
    Ok(out)
}

/// Whether every field code comes after the last literal. A launch passes the profile's words and then the
/// files, so `prog --open %f --verbose` would change meaning.
#[must_use]
pub fn fields_are_last(args: &[ExecArg]) -> bool {
    let first_field = args.iter().position(|a| matches!(a, ExecArg::Field(_)));
    first_field.is_none_or(|at| !args[at..].iter().any(|a| matches!(a, ExecArg::Lit(_))))
}

/// The `NAME=value` items of an `env` prefix.
#[must_use]
pub fn env_items(args: &[ExecArg]) -> Vec<(&str, &str)> {
    args.iter()
        .filter_map(|a| match a {
            ExecArg::Env(name, value) => Some((name.as_str(), value.as_str())),
            _ => None,
        })
        .collect()
}

/// The argument vector: literals as they are, `%f`/`%u` the first of `files`, `%F`/`%U` all of them.
/// `Env` items are left out (see `env_items`). At most 64 files, each at most 4096 bytes; a longer one is skipped.
#[must_use]
pub fn expand(args: &[ExecArg], files: &[OsString]) -> Vec<OsString> {
    use std::os::unix::ffi::OsStrExt;
    let usable: Vec<&OsString> = files
        .iter()
        .filter(|f| f.as_bytes().len() <= MAX_FILE_ARG_BYTES)
        .take(MAX_FILE_ARGS)
        .collect();
    let mut out = Vec::new();
    for arg in args {
        match arg {
            ExecArg::Lit(text) => out.push(OsString::from(text)),
            ExecArg::Field(FieldCode::File | FieldCode::Url) => {
                out.extend(usable.first().map(|f| (*f).clone()));
            }
            ExecArg::Field(FieldCode::Files | FieldCode::Urls) => {
                out.extend(usable.iter().map(|f| (*f).clone()));
            }
            ExecArg::Env(..) => {}
        }
    }
    out
}

/// M4: the command after `--` must start with the profile's exec, word for word.
#[must_use]
pub fn starts_with(entry_cmd: &[OsString], profile_exec: &[String]) -> bool {
    !profile_exec.is_empty()
        && entry_cmd.len() >= profile_exec.len()
        && entry_cmd
            .iter()
            .zip(profile_exec)
            .all(|(have, want)| have == want.as_str())
}

/// Whether the file arguments respect the bounds `expand` enforces by skipping.
#[must_use]
pub fn files_within_bounds(files: &[OsString]) -> bool {
    use std::os::unix::ffi::OsStrExt;
    files.len() <= MAX_FILE_ARGS
        && files
            .iter()
            .all(|f| f.as_bytes().len() <= MAX_FILE_ARG_BYTES)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lit(text: &str) -> ExecArg {
        ExecArg::Lit(text.to_owned())
    }

    #[test]
    fn a_literal_after_a_field_code_is_seen() {
        for (line, last) in [
            ("mpv -- %U", true),
            ("mpv", true),
            ("prog --open %f --verbose", false),
        ] {
            let args = parse_exec(line).expect("parses");
            assert_eq!(fields_are_last(&args), last, "{line}");
        }
    }

    #[test]
    fn exec_parsing_table() {
        let cases: Vec<(&str, Result<Vec<ExecArg>, ExecError>)> = vec![
            (
                "mpv --player-operation-mode=pseudo-gui -- %U",
                Ok(vec![
                    lit("mpv"),
                    lit("--player-operation-mode=pseudo-gui"),
                    lit("--"),
                    ExecArg::Field(FieldCode::Urls),
                ]),
            ),
            (
                "/opt/zen-browser-bin/zen-bin %u",
                Ok(vec![
                    lit("/opt/zen-browser-bin/zen-bin"),
                    ExecArg::Field(FieldCode::Url),
                ]),
            ),
            (
                "env GDK_BACKEND=x11 audacity %F",
                Ok(vec![
                    ExecArg::Env("GDK_BACKEND".into(), "x11".into()),
                    lit("audacity"),
                    ExecArg::Field(FieldCode::Files),
                ]),
            ),
            (
                "qtractor -platform xcb %f",
                Ok(vec![
                    lit("qtractor"),
                    lit("-platform"),
                    lit("xcb"),
                    ExecArg::Field(FieldCode::File),
                ]),
            ),
            (
                r#"/bin/sh -c "scrcpy --otg || scrcpy""#,
                Err(ExecError::ShellExec),
            ),
            (r#"bash -lc "x""#, Err(ExecError::ShellExec)),
            ("prog | cat", Err(ExecError::ShellExec)),
            ("prog a;b", Err(ExecError::ShellExec)),
            ("prog $HOME", Err(ExecError::ShellExec)),
            ("prog > out", Err(ExecError::ShellExec)),
            (
                r#""/opt/My App/run" "a \"b\" \$x \\ \`y\`" tail"#,
                Ok(vec![
                    lit("/opt/My App/run"),
                    lit("a \"b\" $x \\ `y`"),
                    lit("tail"),
                ]),
            ),
            (
                "prog 100%% \"50%%\" %%U",
                Ok(vec![lit("prog"), lit("100%"), lit("50%"), lit("%U")]),
            ),
            (r#"prog "" x"#, Ok(vec![lit("prog"), lit(""), lit("x")])),
            (
                "prog %i %c %U",
                Ok(vec![lit("prog"), ExecArg::Field(FieldCode::Urls)]),
            ),
            ("prog --file=%f", Err(ExecError::FieldInWord)),
            ("prog %f%f", Err(ExecError::FieldInWord)),
            (r#"prog "%f""#, Err(ExecError::FieldInWord)),
            ("prog %z", Err(ExecError::UnknownFieldCode)),
            ("prog 5%", Err(ExecError::UnknownFieldCode)),
            (r#"prog "open"#, Err(ExecError::Unterminated)),
            ("env -i prog", Err(ExecError::EnvOption)),
            ("env A=B", Err(ExecError::Empty)),
            ("", Err(ExecError::Empty)),
            ("%U", Err(ExecError::Empty)),
            ("prog\u{1}", Err(ExecError::Control)),
            ("a\\sb c", Ok(vec![lit("a"), lit("b"), lit("c")])),
        ];
        for (line, want) in cases {
            assert_eq!(parse_exec(line), want, "{line}");
        }
    }

    #[test]
    fn exec_bounds() {
        assert_eq!(parse_exec(&"a".repeat(9000)), Err(ExecError::TooLong));
        let many = vec!["a"; 70].join(" ");
        assert_eq!(parse_exec(&many), Err(ExecError::TooManyWords));
    }

    #[test]
    fn expansion_uses_files() {
        let args = parse_exec("mpv -- %U").expect("parse");
        let files = [OsString::from("/a"), OsString::from("/b")];
        assert_eq!(
            expand(&args, &files),
            ["mpv", "--", "/a", "/b"].map(OsString::from)
        );
        assert_eq!(expand(&args, &[]), ["mpv", "--"].map(OsString::from));
        let one = parse_exec("viewer %f").expect("parse");
        assert_eq!(expand(&one, &files), ["viewer", "/a"].map(OsString::from));
    }

    #[test]
    fn expansion_bounds_files() {
        let args = parse_exec("p %F").expect("parse");
        let many: Vec<OsString> = (0..100).map(|n| OsString::from(format!("/f{n}"))).collect();
        assert_eq!(expand(&args, &many).len(), 1 + MAX_FILE_ARGS);
        assert!(!files_within_bounds(&many));
        let long = [OsString::from("x".repeat(MAX_FILE_ARG_BYTES + 1))];
        assert_eq!(expand(&args, &long), [OsString::from("p")]);
        assert!(!files_within_bounds(&long));
    }

    #[test]
    fn env_items_are_kept_apart() {
        let args = parse_exec("env A=1 B=two prog x").expect("parse");
        assert_eq!(env_items(&args), [("A", "1"), ("B", "two")]);
        assert_eq!(expand(&args, &[]), ["prog", "x"].map(OsString::from));
    }

    #[test]
    fn exec_prefix_rule() {
        let exec = vec!["/usr/bin/mpv".to_owned(), "--".to_owned()];
        let cmd = |parts: &[&str]| parts.iter().map(OsString::from).collect::<Vec<_>>();
        assert!(starts_with(&cmd(&["/usr/bin/mpv", "--", "/f"]), &exec));
        assert!(starts_with(&cmd(&["/usr/bin/mpv", "--"]), &exec));
        assert!(!starts_with(&cmd(&["/usr/bin/mpv"]), &exec));
        assert!(!starts_with(&cmd(&["/usr/bin/vlc", "--"]), &exec));
        assert!(!starts_with(&cmd(&["/usr/bin/mpv", "-x"]), &exec));
        assert!(!starts_with(&cmd(&["a"]), &[]));
    }
}
