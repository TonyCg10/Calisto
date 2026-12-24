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
