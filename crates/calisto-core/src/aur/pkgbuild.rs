//! PKGBUILD text scanner: finds function bodies (`prepare`, `build`, `package*`, helpers) by brace depth.
//! Reads text only.

use super::MAX_PKGBUILD;

const MAX_DEPTH: u32 = 64;
const MAX_FUNCTIONS: usize = 256;

/// Function bodies found in a PKGBUILD.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scan {
    pub functions: Vec<Function>,
}

/// `lines` holds the header and body as `(line number, text)`; here-document bodies are left out
/// because they are data, not commands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    pub name: String,
    pub first_line: u32,
    pub lines: Vec<(u32, String)>,
}

/// Scans PKGBUILD text. Never panics or loops on hostile input: text is cut at 1 MiB and depth
/// is capped.
#[must_use]
pub fn scan_pkgbuild(text: &str) -> Scan {
    let text = cap_text(text);
    let mut scan = Scan::default();
    let mut lex = Lex::default();
    let mut current: Option<Open> = None;

    for (index, line) in text.lines().enumerate() {
        let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
        if let Some(open) = current.as_mut() {
            let in_heredoc = lex.heredoc.is_some();
            let opened = lex.feed(line);
            open.seen |= opened;
            if !in_heredoc {
                open.function.lines.push((number, line.to_string()));
            }
            let idle = lex.quote.is_none() && lex.heredoc.is_none();
            let depth = if open.paren { lex.parens } else { lex.depth };
            let closed = open.seen && depth == 0 && idle;
            let abandoned =
                !open.seen && !line.trim().is_empty() && number != open.function.first_line;
            if closed || abandoned {
                let full = scan.functions.len() >= MAX_FUNCTIONS;
                if let Some(done) = current.take().filter(|_| closed && !full) {
                    scan.functions.push(done.function);
                }
                lex = Lex::default();
            }
            continue;
        }
        let clean = lex.quote.is_none() && lex.heredoc.is_none() && lex.depth == 0;
        if clean {
            if let Some((name, rest_at, paren)) = function_header(line) {
                lex = Lex::default();
                let seen = lex.feed(&line[rest_at..]);
                let open = Open {
                    function: Function {
                        name,
                        first_line: number,
                        lines: vec![(number, line.to_string())],
                    },
                    seen,
                    paren,
                };
                let idle = lex.quote.is_none() && lex.heredoc.is_none();
                let depth = if paren { lex.parens } else { lex.depth };
                if open.seen && depth == 0 && idle {
                    if scan.functions.len() < MAX_FUNCTIONS {
                        scan.functions.push(open.function);
                    }
                    lex = Lex::default();
                } else {
                    current = Some(open);
                }
                continue;
            }
        }
        lex.feed(line);
        if lex.depth > 0 && lex.quote.is_none() && lex.heredoc.is_none() {
            // A stray brace outside any function must not hide the functions after it.
            lex = Lex::default();
        }
    }
    scan
}

fn cap_text(text: &str) -> &str {
    if text.len() <= MAX_PKGBUILD {
        return text;
    }
    let mut end = MAX_PKGBUILD;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

struct Open {
    function: Function,
    seen: bool,
    paren: bool,
}

#[derive(Default)]
struct Lex {
    quote: Option<char>,
    heredoc: Option<(String, bool)>,
    depth: u32,
    parens: u32,
}

impl Lex {
    /// Advances over one line. Returns whether a body delimiter (`{` or `(`) opened on it.
    fn feed(&mut self, line: &str) -> bool {
        if let Some((term, dash)) = &self.heredoc {
            let body = line.trim_end_matches('\r');
            let body = if *dash {
                body.trim_start_matches('\t')
            } else {
                body
            };
            if body == term {
                self.heredoc = None;
            }
            return false;
        }
        let chars: Vec<char> = line.chars().collect();
        let mut opened = false;
        let mut prev_space = true;
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            match self.quote {
                Some('\'') => {
                    if c == '\'' {
                        self.quote = None;
                    }
                }
                Some(q) => {
                    if c == '\\' {
                        i += 1;
                    } else if c == q {
                        self.quote = None;
                    }
                }
                None => match c {
                    '\\' => i += 1,
                    '\'' | '"' => self.quote = Some(c),
                    '#' if prev_space => break,
                    '{' => {
                        self.depth = (self.depth + 1).min(MAX_DEPTH);
                        opened = true;
                    }
                    '}' => self.depth = self.depth.saturating_sub(1),
                    '(' => {
                        self.parens = (self.parens + 1).min(MAX_DEPTH);
                        opened = true;
                    }
                    ')' => self.parens = self.parens.saturating_sub(1),
                    '<' if chars.get(i + 1) == Some(&'<') && chars.get(i + 2) != Some(&'<') => {
                        if let Some((term, dash, next)) = heredoc_word(&chars, i + 2) {
                            self.heredoc = Some((term, dash));
                            i = next;
                        }
                    }
                    _ => {}
                },
            }
            prev_space = c.is_whitespace();
            i += 1;
        }
        opened
    }
}

/// Reads `<<[-] ['"]WORD['"]`; `i` points after `<<`. A word must start with a letter or `_`,
/// so `$((1<<3))` is not a here-document.
fn heredoc_word(chars: &[char], mut i: usize) -> Option<(String, bool, usize)> {
    let dash = chars.get(i) == Some(&'-');
    if dash {
        i += 1;
    }
    while chars.get(i).is_some_and(|c| *c == ' ' || *c == '\t') {
        i += 1;
    }
    let quoted = chars.get(i).is_some_and(|c| *c == '\'' || *c == '"');
    if quoted {
        i += 1;
    }
    let first = *chars.get(i)?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    let mut term = String::new();
    while let Some(c) = chars
        .get(i)
        .filter(|c| c.is_ascii_alphanumeric() || **c == '_')
    {
        term.push(*c);
        i += 1;
    }
    Some((term, dash, i))
}

/// `name() {`, `name()`, `function name {`; returns the name, where the rest of the line starts
/// and whether the body is a `( … )` subshell. `None` unless it is a function header.
fn function_header(line: &str) -> Option<(String, usize, bool)> {
    let start = line.len() - line.trim_start().len();
    let mut at = start;
    let keyword = line[at..]
        .strip_prefix("function")
        .filter(|r| r.starts_with([' ', '\t']));
    if let Some(rest) = keyword {
        at = line.len() - rest.len();
        at += rest.len() - rest.trim_start().len();
    }
    let name_len = line[at..]
        .find(|c: char| !(c.is_ascii_alphanumeric() || "_-+.@".contains(c)))
        .unwrap_or(line.len() - at);
    let name = &line[at..at + name_len];
    if !is_makepkg_function(name) {
        return None;
    }
    at += name_len;
    let after = line[at..].trim_start();
    at = line.len() - after.len();
    let after = if let Some(rest) = after.strip_prefix('(') {
        let rest = rest.trim_start().strip_prefix(')')?;
        at = line.len() - rest.len();
        rest
    } else if keyword.is_some() {
        after
    } else {
        return None;
    };
    let rest = after.trim_start();
    let paren = rest.starts_with('(');
    if rest.is_empty() || rest.starts_with(['{', '(', '#']) {
        Some((name.to_string(), at, paren))
    } else {
        None
    }
}

/// Any shell function name: helpers called from `build()` are scanned like it.
fn is_makepkg_function(name: &str) -> bool {
    name.chars()
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_keeps_function_bodies_through_heredocs_and_quotes() {
        let text = "pkgname=x\nbuild() {\n  cat > \"$srcdir/f\" <<'EOF'\n  } not a close { {\nEOF\n  echo \"}\" '{'\n  make # }\n}\n\
            function package_x-y {\n  echo ${#arr[@]}\n}\nprepare() ( cd x; true )\nbuild2() {\n}\n\
            check()\n{\n  true\n}\n";
        let scan = scan_pkgbuild(text);
        let names: Vec<_> = scan.functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            ["build", "package_x-y", "prepare", "build2", "check"]
        );
        let build = &scan.functions[0];
        assert_eq!(build.first_line, 2);
        assert_eq!(build.lines.len(), 5, "heredoc body is left out");
        assert_eq!(build.lines.last().map(|l| l.1.as_str()), Some("}"));
        assert_eq!(scan.functions[2].lines.len(), 1);
        assert_eq!(scan.functions[4].lines.len(), 4);
    }

    #[test]
    fn scan_survives_hostile_text() {
        let deep = format!("build() {}\n", "{".repeat(10_000));
        let _ = scan_pkgbuild(&deep);
        let _ = scan_pkgbuild("build() {\n  echo 'unterminated\n");
        let _ = scan_pkgbuild("}}}}\nbuild() {\n}\n");
        let big = "x\n".repeat(MAX_PKGBUILD);
        let _ = scan_pkgbuild(&big);
    }
}
