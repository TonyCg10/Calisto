//! The Spanish text the makepkg wrapper prints: refusals, the kill switch, the payload block.

use std::fmt::Write as _;
use std::path::Path;

use calisto_core::aur::{PayloadEntry, PayloadKind};

use crate::calls::Refusal;

pub const KILL_SWITCH: &str =
    "calisto-makepkg: Calisto está desactivado; makepkg corre sin aislar.";
pub const NO_TERMINAL: &str =
    "calisto-makepkg: no hay terminal para confirmar la carga privilegiada; no se instala.";
pub const PAYLOAD_PENDING: &str = "calisto-makepkg: la revisión de la carga queda pendiente; apruébala en Barita o con `calisto aur approve` y vuelve a lanzar la instalación.";
pub const PAYLOAD_DECLINED: &str =
    "calisto-makepkg: carga privilegiada no aceptada; no se instala.";

const WIDTH: usize = 80;
const LABEL: usize = 20;
/// Entries printed per package; a package with thousands of `/etc` files stays readable.
const MAX_LINES: usize = 40;

pub use calisto_core::aur::clean;

/// After a failed build stage that had no network.
#[must_use]
pub fn network_hint(pkgbase: &str) -> String {
    format!(
        "calisto-makepkg: compiló sin red; si la necesita, «calisto aur allow-network {pkgbase}» se la da."
    )
}

fn clip(line: &str) -> String {
    if line.chars().count() <= WIDTH {
        return line.to_owned();
    }
    let mut out: String = line.chars().take(WIDTH - 1).collect();
    out.push('…');
    out
}

fn shown(path: &Path) -> String {
    clean(&path.to_string_lossy())
}

/// The refusal line and the two ways on, ready for stderr.
#[must_use]
pub fn refusal(refusal: &Refusal, dir: &Path, makepkg: &Path) -> String {
    let reason = match refusal {
        Refusal::UnknownArguments(args) => {
            format!(
                "argumentos de makepkg no admitidos: {}; no se ejecuta.",
                clean(args)
            )
        }
        Refusal::NotApproved { pkgbase } => {
            format!("{} no está aprobado; no se compila.", clean(pkgbase))
        }
        Refusal::Changed { pkgbase } => {
            format!(
                "{} cambió después de aprobarlo; no se compila.",
                clean(pkgbase)
            )
        }
        Refusal::UnsafeMakepkg => format!(
            "{} no es de root o lo pueden escribir otros; no se ejecuta.",
            shown(makepkg)
        ),
        Refusal::UnsafePath(path) => format!(
            "{} no puede quedar escribible en el aislamiento; no se compila.",
            shown(path)
        ),
        Refusal::NoPkgbuild => format!("no hay PKGBUILD en {}; no se ejecuta.", shown(dir)),
        Refusal::NoHome => "falta un HOME absoluto o un USER válido; no se ejecuta.".to_owned(),
    };
    with_hints(&reason, dir)
}

/// An internal error (a failing hash, `bwrap` missing) with the same two ways on.
#[must_use]
pub fn error(message: &str, dir: &Path) -> String {
    with_hints(message, dir)
}

fn with_hints(reason: &str, dir: &Path) -> String {
    format!(
        "calisto-makepkg: {reason}\n  Revisar:            calisto aur review {}\n  Saltar una vez:     paru --makepkg /usr/bin/makepkg …\n",
        shown(dir)
    )
}

#[must_use]
pub fn kind_label(kind: PayloadKind) -> &'static str {
    match kind {
        PayloadKind::Setuid => "setuid",
        PayloadKind::SystemdUnit => "servicio systemd",
        PayloadKind::PacmanHook => "hook de pacman",
        PayloadKind::UdevRule => "regla udev",
        PayloadKind::Polkit => "regla polkit",
        PayloadKind::Sudoers => "sudoers",
        PayloadKind::Pam => "PAM",
        PayloadKind::DbusSystemService => "servicio D-Bus",
        PayloadKind::KernelModule => "módulo del kernel",
        PayloadKind::Dkms => "fuente DKMS",
        PayloadKind::EtcFile => "archivo en /etc",
        PayloadKind::InstallScriptlet => "script de pacman",
    }
}

/// `Calisto · <pkg>: sin carga privilegiada.`
#[must_use]
pub fn no_payload(package: &str) -> String {
    clip(&format!(
        "Calisto · {}: sin carga privilegiada.",
        clean(package)
    ))
}

/// The header and one line per entry of a package's privileged payload.
#[must_use]
pub fn payload_block(package: &str, entries: &[PayloadEntry]) -> String {
    let mut out = clip(&format!(
        "Calisto · {} instalará con privilegios:",
        clean(package)
    ));
    out.push('\n');
    for entry in entries.iter().take(MAX_LINES) {
        let label = kind_label(entry.kind);
        let pad = LABEL.saturating_sub(label.chars().count()).max(1);
        let line = format!("  {label}{}{}", " ".repeat(pad), clean(&entry.path));
        out.push_str(&clip(&line));
        out.push('\n');
    }
    if entries.len() > MAX_LINES {
        let _ = writeln!(out, "  … y {} más", entries.len() - MAX_LINES);
    }
    out
}

/// `Novedad respecto a lo aprobado: <kinds>. ¿Seguir con la instalación? [s/N]: `
#[must_use]
pub fn payload_question(new: &[PayloadKind]) -> String {
    let kinds: Vec<&str> = new.iter().map(|k| kind_label(*k)).collect();
    format!(
        "Novedad respecto a lo aprobado: {}. ¿Seguir con la instalación? [s/N]: ",
        kinds.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_changed_refusal_matches_the_preview() {
        let text = refusal(
            &Refusal::Changed {
                pkgbase: "example-bin".into(),
            },
            Path::new("/ruta/al/paquete"),
            Path::new("/usr/bin/makepkg"),
        );
        assert_eq!(
            text,
            "calisto-makepkg: example-bin cambió después de aprobarlo; no se compila.\n  Revisar:            calisto aur review /ruta/al/paquete\n  Saltar una vez:     paru --makepkg /usr/bin/makepkg …\n"
        );
    }

    #[test]
    fn the_payload_block_matches_the_preview() {
        let entries = [
            PayloadEntry {
                kind: PayloadKind::SystemdUnit,
                path: "usr/lib/systemd/system/example.service".into(),
            },
            PayloadEntry {
                kind: PayloadKind::Setuid,
                path: "usr/bin/example-helper\u{1b}[2J".into(),
            },
        ];
        assert_eq!(
            payload_block("example-bin 2.4.1-1", &entries),
            "Calisto · example-bin 2.4.1-1 instalará con privilegios:\n  servicio systemd    usr/lib/systemd/system/example.service\n  setuid              usr/bin/example-helper [2J\n"
        );
        assert_eq!(
            payload_question(&[PayloadKind::Setuid]),
            "Novedad respecto a lo aprobado: setuid. ¿Seguir con la instalación? [s/N]: "
        );
    }
}
