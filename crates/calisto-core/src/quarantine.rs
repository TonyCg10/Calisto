//! Quarantine decisions without IO: the move protocol's choice and the name a restored file takes.

/// Device and inode of a file, as `fstat`/`lstat` report them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MovePlan {
    /// `renameat` into the quarantine directory.
    Rename,
    /// Copy from the scanned descriptor, fsync, compare SHA-256, remove the source if still the scanned inode.
    CopyVerify,
    /// The path no longer names the file that was scanned.
    Refuse,
}

#[must_use]
pub fn plan_move(scanned: FileId, current: FileId, same_fs: bool) -> MovePlan {
    if scanned != current {
        MovePlan::Refuse
    } else if same_fs {
        MovePlan::Rename
    } else {
        MovePlan::CopyVerify
    }
}

const MAX_NAME_BYTES: usize = 255;
const MAX_TRIES: u32 = 4096;

/// `name` when free; else `stem (devuelto).ext`, then `stem (devuelto 2).ext` and so on. The extension is
/// the text after the last dot of a name that has a stem (`a.tar.gz` gives `a.tar (devuelto).gz`).
pub fn restore_name<I, S>(dir_entries: I, name: &str) -> String
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let taken: std::collections::HashSet<String> = dir_entries
        .into_iter()
        .map(|s| s.as_ref().to_owned())
        .collect();
    if !taken.contains(name) {
        return name.to_owned();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 && i + 1 < name.len() => name.split_at(i),
        _ => (name, ""),
    };
    let mut candidate = String::new();
    for n in 1..=MAX_TRIES {
        let tag = if n == 1 {
            " (devuelto)".to_owned()
        } else {
            format!(" (devuelto {n})")
        };
        candidate = fit(stem, &tag, ext);
        if !taken.contains(&candidate) {
            break;
        }
    }
    candidate
}

fn fit(stem: &str, tag: &str, ext: &str) -> String {
    let room = MAX_NAME_BYTES.saturating_sub(tag.len() + ext.len());
    let mut end = stem.len().min(room);
    while !stem.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}{tag}{ext}", &stem[..end])
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: FileId = FileId { dev: 1, ino: 10 };

    #[test]
    fn move_plan_table() {
        let other_inode = FileId { dev: 1, ino: 11 };
        let other_dev = FileId { dev: 2, ino: 10 };
        assert_eq!(plan_move(A, A, true), MovePlan::Rename);
        assert_eq!(plan_move(A, A, false), MovePlan::CopyVerify);
        assert_eq!(plan_move(A, other_inode, true), MovePlan::Refuse);
        assert_eq!(plan_move(A, other_dev, false), MovePlan::Refuse);
    }

    #[test]
    fn restore_names() {
        let none: [&str; 0] = [];
        assert_eq!(restore_name(none, "eicar.com"), "eicar.com");
        assert_eq!(
            restore_name(["eicar.com"], "eicar.com"),
            "eicar (devuelto).com"
        );
        assert_eq!(
            restore_name(["eicar.com", "eicar (devuelto).com"], "eicar.com"),
            "eicar (devuelto 2).com"
        );
        assert_eq!(
            restore_name(
                [
                    "eicar.com",
                    "eicar (devuelto).com",
                    "eicar (devuelto 2).com"
                ],
                "eicar.com"
            ),
            "eicar (devuelto 3).com"
        );
        assert_eq!(
            restore_name(["Makefile"], "Makefile"),
            "Makefile (devuelto)"
        );
        assert_eq!(restore_name([".bashrc"], ".bashrc"), ".bashrc (devuelto)");
        assert_eq!(restore_name(["a."], "a."), "a. (devuelto)");
    }

    #[test]
    fn long_names_stay_within_the_limit() {
        let name = format!("{}.bin", "é".repeat(120));
        let out = restore_name([name.clone()], &name);
        assert!(
            out.len() <= MAX_NAME_BYTES && out.ends_with(" (devuelto).bin"),
            "{out}"
        );
    }
}
