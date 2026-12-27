//! `calisto perfil editar`: open the profile in the person's editor, validate, offer to edit again.

use std::ffi::OsString;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::Command;

use calisto_core::profile::{self, Env, Offered, ProfileError};

use crate::copy::profiles as words;

/// How a loop of edits ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edited {
    Valid,
    /// The person chose not to edit again; the file stays invalid.
    LeftInvalid,
}

/// `$VISUAL`, then `$EDITOR`, then `vi`, or `nano` where there is no `vi`: the value split on whitespace,
/// then the path. No shell.
pub fn editor_argv(
    visual: Option<&str>,
    editor: Option<&str>,
    installed: &dyn Fn(&str) -> bool,
    path: &Path,
) -> Vec<OsString> {
    let chosen = [visual, editor]
        .into_iter()
        .flatten()
        .find(|value| !value.trim().is_empty())
        .unwrap_or_else(|| {
            if !installed("vi") && installed("nano") {
                "nano"
            } else {
                "vi"
            }
        });
    let mut argv: Vec<OsString> = chosen.split_whitespace().map(OsString::from).collect();
    argv.push(path.as_os_str().to_owned());
    argv
}

/// Runs `argv` with the terminal attached and waits.
///
/// # Errors
/// The program cannot be started. Its exit status is not judged: the file is.
pub fn run_editor(argv: &[OsString]) -> io::Result<()> {
    let (program, rest) = argv
        .split_first()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    Command::new(program)
        .args(rest)
        .status()
        .map(|_| ())
        .map_err(|e| {
            let shown = program.to_string_lossy();
            io::Error::new(e.kind(), words::editor_failed(&shown, &e.to_string()))
        })
}

/// Opens the file with `open`, then runs `check` on it ([`check_with`] for the real one). On an error says where and asks
/// whether to edit again (default yes).
///
/// # Errors
/// The editor cannot be started, or the terminal cannot be written.
pub fn edit_loop(
    path: &Path,
    open: &mut dyn FnMut(&Path) -> io::Result<()>,
    check: &dyn Fn(&Path) -> Result<(), ProfileError>,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
) -> io::Result<Edited> {
    loop {
        open(path)?;
        let Err(error) = check(path) else {
            return Ok(Edited::Valid);
        };
        writeln!(out, "{}", words::edit_error(error.line, &error.text))?;
        write!(out, "{}", words::EDIT_AGAIN)?;
        out.flush()?;
        let mut answer = String::new();
        let read = input.read_line(&mut answer)?;
        let again = read > 0 && !matches!(answer.trim(), "n" | "N");
        if !again {
            return Ok(Edited::LeftInvalid);
        }
    }
}

/// What a launch checks: the file's shape, then its paths, bus names and portals on this machine.
///
/// # Errors
/// The first problem found.
pub fn check_with(path: &Path, env: &Env) -> Result<(), ProfileError> {
    let loaded = profile::load(path)?;
    profile::validate_with(&loaded, env, &Offered::default()).map(|_| ())
}

#[cfg(test)]
mod tests {
    use calisto_core::profile::load;

    use std::path::PathBuf;

    use super::*;

    const GOOD: &str = "format = 1
id = \"org.calisto.run.gimp\"
name = \"gimp\"
entry = \"gimp.desktop\"
exec = [\"/usr/bin/gimp\"]
";
    const BAD: &str = "format = 1
id = \"org.calisto.run.gimp\"
name = \"gimp\"
entry = \"gimp.desktop\"
exec = [\"/usr/bin/gimp\"]
filesystem = 1
";

    fn shape(path: &Path) -> Result<(), ProfileError> {
        load(path).map(|_| ())
    }

    #[test]
    fn the_check_sees_what_a_launch_would_refuse() {
        let tmp = Tmp::new("check");
        let path = tmp.0.join("gimp.toml");
        let env = Env::new(&tmp.0, &tmp.0.join("run"));
        std::fs::write(&path, GOOD).unwrap();
        assert!(check_with(&path, &env).is_ok());
        std::fs::write(
            &path,
            format!("{GOOD}\n[filesystems]\n\"~/.ssh\" = \"ro\"\n"),
        )
        .unwrap();
        assert!(shape(&path).is_ok());
        assert!(check_with(&path, &env).is_err());
    }

    struct Tmp(PathBuf);

    impl Tmp {
        fn new(label: &str) -> Tmp {
            let dir =
                std::env::temp_dir().join(format!("calisto-edit-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Tmp(dir)
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn the_editor_is_visual_then_editor_then_vi_without_a_shell() {
        let path = Path::new("/x/gimp.toml");
        let argv = |v, e| -> Vec<String> {
            editor_argv(v, e, &|_| true, path)
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect()
        };
        assert_eq!(
            argv(Some("code -w"), Some("nano")),
            ["code", "-w", "/x/gimp.toml"]
        );
        assert_eq!(argv(Some("  "), Some("nano")), ["nano", "/x/gimp.toml"]);
        assert_eq!(argv(None, None), ["vi", "/x/gimp.toml"]);
        let without_vi = editor_argv(None, None, &|name| name == "nano", path);
        assert_eq!(without_vi[0], "nano");
        assert_eq!(
            argv(Some("vim; rm -rf ~"), None),
            ["vim;", "rm", "-rf", "~", "/x/gimp.toml"]
        );
    }

    #[test]
    fn a_bad_save_is_reported_and_edited_again() {
        let tmp = Tmp::new("loop");
        let path = tmp.0.join("gimp.toml");
        let mut saves = [BAD, GOOD].into_iter();
        let mut open = |p: &Path| std::fs::write(p, saves.next().unwrap());
        let mut input: &[u8] = b"\n";
        let mut out = Vec::new();
        let ended = edit_loop(&path, &mut open, &shape, &mut input, &mut out).unwrap();
        assert_eq!(ended, Edited::Valid);
        let shown = String::from_utf8(out).unwrap();
        assert!(shown.starts_with("Error en la línea 6: "), "{shown}");
        assert!(shown.ends_with("¿Volver a editar? [S/n] "), "{shown}");
        assert_eq!(saves.next(), None);
    }

    #[test]
    fn answering_n_leaves_the_invalid_file() {
        let tmp = Tmp::new("decline");
        let path = tmp.0.join("gimp.toml");
        let mut open = |p: &Path| std::fs::write(p, BAD);
        let mut input: &[u8] = b"n\n";
        let mut out = Vec::new();
        let ended = edit_loop(&path, &mut open, &shape, &mut input, &mut out).unwrap();
        assert_eq!(ended, Edited::LeftInvalid);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), BAD);
    }

    #[test]
    fn a_real_editor_process_runs_with_the_path_last() {
        let tmp = Tmp::new("spawn");
        let good = tmp.0.join("good.toml");
        std::fs::write(&good, GOOD).unwrap();
        let path = tmp.0.join("gimp.toml");
        let editor = format!("cp {}", good.display());
        let argv = editor_argv(None, Some(&editor), &|_| true, &path);
        let mut input: &[u8] = b"";
        let mut out = Vec::new();
        let ended = edit_loop(
            &path,
            &mut |_| run_editor(&argv),
            &shape,
            &mut input,
            &mut out,
        )
        .unwrap();
        assert_eq!(ended, Edited::Valid);
        assert!(out.is_empty());
    }
}
