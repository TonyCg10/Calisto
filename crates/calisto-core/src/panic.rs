//! The panic flag file: `$XDG_STATE_HOME/calisto/panic`; shared by the service, the command line and `calisto-run`.

use std::io;
use std::path::{Path, PathBuf};

use crate::fsutil::{create_dir_mode, write_atomic_mode};

const FLAG_MODE: u32 = 0o600;
const DIR_MODE: u32 = 0o700;

/// The flag inside Calisto's state directory (`$XDG_STATE_HOME/calisto`).
#[must_use]
pub fn flag_in(state_dir: &Path) -> PathBuf {
    state_dir.join("panic")
}

/// `$XDG_STATE_HOME/calisto/panic`.
#[must_use]
pub fn panic_flag(state_home: &Path) -> PathBuf {
    flag_in(&state_home.join("calisto"))
}

/// Anything at `flag` counts: the launcher only asks whether the path exists.
#[must_use]
pub fn present(flag: &Path) -> bool {
    std::fs::symlink_metadata(flag).is_ok()
}

/// Writes (0600, empty) or removes `flag`; removing an absent flag is fine.
///
/// # Errors
/// The directory or the file cannot be written or removed.
pub fn write_flag(flag: &Path, on: bool) -> io::Result<()> {
    if on {
        if let Some(dir) = flag.parent() {
            create_dir_mode(dir, DIR_MODE)?;
        }
        return write_atomic_mode(flag, b"", FLAG_MODE);
    }
    match std::fs::remove_file(flag) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

#[must_use]
pub fn is_set(state_home: &Path) -> bool {
    present(&panic_flag(state_home))
}

/// Sets or lifts the flag and returns whether it was set before.
///
/// # Errors
/// The flag cannot be written or removed.
pub fn set(state_home: &Path, on: bool) -> io::Result<bool> {
    let flag = panic_flag(state_home);
    let previous = present(&flag);
    write_flag(&flag, on)?;
    Ok(previous)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn set_and_lift_report_the_previous_state() {
        let home = std::env::temp_dir().join(format!("calisto-panic-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        assert!(!is_set(&home));
        assert!(!set(&home, true).unwrap());
        assert!(is_set(&home));
        let mode = std::fs::metadata(panic_flag(&home))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(set(&home, true).unwrap());
        assert!(set(&home, false).unwrap());
        assert!(!set(&home, false).unwrap());
        assert!(!is_set(&home));
        let _ = std::fs::remove_dir_all(&home);
    }
}
