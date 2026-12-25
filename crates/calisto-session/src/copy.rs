//! Spanish words of the notifications: the only place the session service holds user-facing text.

use calisto_proto::DriftKind;

pub(crate) const APP_NAME: &str = "Calisto";
pub(crate) const ADVISORY_SUMMARY: &str = "Paquete con fallo conocido";
pub(crate) const DRIFT_SUMMARY: &str = "Cambio en el sistema";

pub(crate) fn advisory_body(package: &str, installed: &str, fixed: &str) -> String {
    format!("{package} {installed}: hay arreglo en {fixed}")
}

pub(crate) fn drift_body(kind: DriftKind, subject: &str) -> String {
    match kind {
        DriftKind::UnitAdded => format!("Nuevo servicio: {subject}"),
        DriftKind::UnitEnabled => format!("{subject} arranca al inicio"),
        DriftKind::ListenerAdded => format!("Nuevo puerto abierto: {subject}"),
        DriftKind::AutostartAdded => format!("Nuevo programa de inicio: {subject}"),
        DriftKind::ForeignPackageAdded => format!("Nuevo paquete del AUR: {subject}"),
        DriftKind::SetuidAdded => format!("Nuevo archivo con setuid: {subject}"),
        DriftKind::PermissionGranted => format!("Permiso concedido: {subject}"),
    }
}

pub(crate) fn collapsed_body(more: u32) -> String {
    format!("{more} cambios más")
}

/// The label of the notice's action: it opens Barita on the application.
pub(crate) const VIEW_ACTION: &str = "Ver";

pub(crate) fn destinations_title(app: &str, sites: usize) -> String {
    if sites == 1 {
        format!("{app} habló con un sitio nuevo")
    } else {
        format!("{app} habló con {sites} sitios nuevos")
    }
}

/// The first two names, then how many more. `names` holds at most the first two of `sites`.
pub(crate) fn destinations_body(names: &[String], sites: usize) -> String {
    match names {
        [] => String::new(),
        [only] if sites <= 1 => only.clone(),
        [a, b] if sites == 2 => format!("{a} y {b}"),
        [a] => format!("{a} y {} más", sites.saturating_sub(1)),
        [a, b, ..] => format!("{a}, {b} y {} más", sites.saturating_sub(2)),
    }
}

/// The label of the unconfirmed-block notice's action: it keeps the block.
pub(crate) const KEEP_ACTION: &str = "Mantener";

/// `dest` is a name or an address; none means the whole network.
pub(crate) fn unconfirmed_title(app: &str, dest: Option<&str>) -> String {
    match dest {
        Some(dest) => format!("Bloqueo sin confirmar: {app} → {dest}"),
        None => format!("Bloqueo sin confirmar: {app} → toda su red"),
    }
}

/// The notice of a pending resume: every kept rule applies again.
pub(crate) const RESUME_TITLE: &str = "Bloqueos reanudados sin confirmar";

pub(crate) fn unconfirmed_body(seconds: u64) -> String {
    format!("Se deshace solo en {seconds} s si no lo mantienes.")
}
