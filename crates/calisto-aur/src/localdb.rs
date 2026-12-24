//! Package base of installed packages from pacman's local database (`%BASE%` in `desc`).

use std::collections::BTreeMap;
use std::path::Path;

use calisto_core::read_capped;

/// Where pacman keeps one directory per installed package.
pub const PACMAN_LOCAL: &str = "/var/lib/pacman/local";
const MAX_DESC: u64 = 256 * 1024;

/// `%BASE%` of `<local>/<name>-<version>/desc`; the name itself when it has none.
#[must_use]
pub fn package_base(local: &Path, name: &str, version: &str) -> String {
    let desc = local.join(format!("{name}-{version}")).join("desc");
    let base = read_capped(&desc, MAX_DESC).ok().and_then(|bytes| {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        let mut lines = text.lines();
        lines.find(|l| *l == "%BASE%")?;
        lines.next().map(str::to_owned)
    });
    base.filter(|b| !b.is_empty() && !b.contains('/'))
        .unwrap_or_else(|| name.to_owned())
}

/// Package name to version, regrouped by package base: the record's key. A split base takes
/// the version of its first package name.
#[must_use]
pub fn by_base(packages: &BTreeMap<String, String>, local: &Path) -> BTreeMap<String, String> {
    let mut bases = BTreeMap::new();
    for (name, version) in packages {
        bases
            .entry(package_base(local, name, version))
            .or_insert_with(|| version.clone());
    }
    bases
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_split_package_groups_under_its_base() {
        let dir = std::env::temp_dir().join(format!("calisto-localdb-{}", std::process::id()));
        for (entry, base) in [("x-1-1", "x"), ("x-docs-1-1", "x")] {
            std::fs::create_dir_all(dir.join(entry)).unwrap();
            std::fs::write(
                dir.join(entry).join("desc"),
                format!("%NAME%\nn\n\n%BASE%\n{base}\n\n"),
            )
            .unwrap();
        }
        let packages: BTreeMap<String, String> = [("x", "1-1"), ("x-docs", "1-1"), ("y", "2-1")]
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        let bases = by_base(&packages, &dir);
        assert_eq!(bases.keys().collect::<Vec<_>>(), ["x", "y"]);
        assert_eq!(package_base(&dir, "x-docs", "1-1"), "x");
        let _ = std::fs::remove_dir_all(dir);
    }
}
