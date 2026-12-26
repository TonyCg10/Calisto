//! Spanish words of the notifications: the only place the session service holds user-facing text.

use calisto_core::qstore::HeldKind;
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

/// The notice that the daily pass is late (preview section 4, «Aviso de repaso atrasado»).
pub(crate) const LATE_BODY: &str =
    "No has estado enchufado y sin usar el equipo a la vez. Puedes lanzarlo desde Barita.";

pub(crate) fn late_summary(days: u64) -> String {
    if days == 1 {
        "El repaso diario lleva 1 día sin hacerse".to_owned()
    } else {
        format!("El repaso diario lleva {days} días sin hacerse")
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

/// The action of a notice about an area (preview section 4, «Ver en Barita»).
pub(crate) const VIEW_IN_BARITA: &str = "Ver en Barita";

/// The detection notice (preview section 4, «Aviso de una detección»).
pub(crate) fn quarantined_summary(name: &str) -> String {
    format!("{name} está en cuarentena")
}

pub(crate) fn quarantined_body(signature: &str, folder: &str) -> String {
    format!(
        "ClamAV reconoce en él «{signature}». Calisto lo ha movido de {folder}; no se ha borrado."
    )
}

/// A detection that was not moved. The preview has no such notice: the words follow its tone, and
/// «sigue en marcha» and «Mover a cuarentena» are the ones spec 6 and the plan name.
pub(crate) fn held_summary(name: &str) -> String {
    format!("{name} no se ha movido")
}

pub(crate) fn held_body(signature: &str, kind: HeldKind) -> String {
    let why = match kind {
        HeldKind::Running => {
            "Sigue en marcha y Calisto no lo ha movido. Puedes usar «Mover a cuarentena» en Barita."
        }
        HeldKind::Startup => {
            "Arranca con tu sesión y Calisto no lo ha movido. Puedes usar «Mover a cuarentena» en Barita."
        }
        HeldKind::ActionsOff => "Los cambios de Calisto están apagados y no lo ha movido.",
        HeldKind::Unsafe => "No es un archivo que Calisto mueva por su cuenta. Sigue donde estaba.",
        // Not in the preview.
        HeldKind::Burst => {
            "Hay demasiadas detecciones en este análisis y Calisto ha dejado de moverlas por su cuenta. Puedes usar «Mover a cuarentena» en Barita."
        }
    };
    format!("ClamAV reconoce en él «{signature}». {why}")
}

pub(crate) fn failed_summary(name: &str) -> String {
    format!("No se ha podido mover {name}")
}

pub(crate) fn failed_body(signature: &str, folder: &str) -> String {
    format!(
        "ClamAV reconoce en él «{signature}». Sigue en {folder}. Puedes intentarlo desde Barita."
    )
}

/// After five detection notices in a minute the rest wait in Barita.
pub(crate) const MORE_DETECTIONS_SUMMARY: &str = "Más archivos detectados";
pub(crate) const MORE_DETECTIONS_BODY: &str =
    "Calisto ha detectado más archivos. Míralos en Barita.";

/// One notice for every detection a job holds past its move cap. Not in the preview.
pub(crate) const BURST_SUMMARY: &str = "Demasiadas detecciones";
pub(crate) const BURST_BODY: &str =
    "Calisto ha dejado de mover archivos por su cuenta en este análisis. Míralos en Barita.";
