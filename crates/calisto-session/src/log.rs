//! One-line diagnostics on stderr, where the journal collects them.

use std::io::Write;

pub(crate) fn warn(message: &str) {
    // A closed stderr must not take the service down.
    let _ = writeln!(std::io::stderr().lock(), "calisto-session: {message}");
}
