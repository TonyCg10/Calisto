//! Spanish words the command line shows: usage, errors and notices.

use std::path::Path;

use calisto_core::ConfigError;

use crate::args::ArgsError;
use crate::client::ClientError;

pub const USAGE: &str = "\
Uso: calisto [--json] [--all] [--config RUTA] [ORDEN]

Órdenes:
  status                 resumen de todas las áreas (por defecto)
  vulns                  vulnerabilidades de los paquetes instalados
  services               servicios en marcha
  listeners              puertos a la escucha
  sensors                micrófono, cámara y pantalla en uso
  permissions            permisos concedidos a las aplicaciones
  drift                  cambios respecto a la línea base
  watch [ÁREA…]          sigue los cambios de una o varias áreas
  check-config           comprueba el archivo de configuración
  version                muestra la versión
  help                   muestra esta ayuda

Opciones:
  --all                  muestra también lo que no es amplio ni arranca al inicio
  --json                 imprime cada mensaje del servicio tal como llegó
  --config RUTA          archivo de configuración (solo check-config)";

pub const VERSION_LINE: &str = concat!("calisto ", env!("CARGO_PKG_VERSION"));

pub fn args_error(error: &ArgsError) -> String {
    match error {
        ArgsError::UnknownCommand(word) => format!("orden desconocida: {word}"),
        ArgsError::UnknownArea(word) => format!("área desconocida: {word}"),
        ArgsError::UnknownFlag(flag) => format!("opción desconocida: {flag}"),
        ArgsError::MissingValue(flag) => format!("a {flag} le falta su valor"),
        ArgsError::UnexpectedArgument(word) => format!("argumento inesperado: {word}"),
    }
}

pub fn client_error(error: &ClientError) -> String {
    match error {
        ClientError::NotRunning => {
            "calisto-session no está en marcha; arráncalo y vuelve a intentarlo".to_owned()
        }
        ClientError::Io(e) => format!("fallo de comunicación con calisto-session: {e}"),
        ClientError::Protocol(e) => {
            format!("calisto-session respondió con un error: {}", e.message)
        }
        ClientError::BadMessage(why) => format!("respuesta ilegible de calisto-session: {why}"),
        ClientError::Closed => "calisto-session cerró la conexión".to_owned(),
        ClientError::NoSocket => {
            "no hay ruta del socket: define CALISTO_SOCKET o XDG_RUNTIME_DIR".to_owned()
        }
    }
}

pub fn config_valid(path: &Path, exists: bool) -> String {
    if exists {
        format!("Configuración válida: {}", path.display())
    } else {
        format!(
            "No existe {}; se usan los valores por defecto",
            path.display()
        )
    }
}

pub fn config_invalid(error: &ConfigError) -> String {
    format!("Configuración no válida: {error}")
}

pub const NO_CONFIG_PATH: &str = "no hay ruta de configuración: define XDG_CONFIG_HOME o HOME";

// ---- views ----

use calisto_proto::{
    AreaState, DriftKind, Exposure, Mode, Proto, Scope, SensorKind, SensorVia, SetBy, Severity,
};

pub const SERVICE_STOPPED_NOTE: &str = "El servicio calisto-session está parado; lectura directa.";
pub const WATCH_NEEDS_SERVICE: &str = "watch necesita el servicio en marcha";
pub const JSON_NEEDS_SERVICE: &str = "--json necesita el servicio en marcha";
pub const UNKNOWN_APP: &str = "desconocida";
pub const NONE_CELL: &str = "-";
pub const OWN_ONLY_FOOTER: &str = "Solo se identifican tus procesos; el resto llega con calistod";
pub const ORPHAN_HEADING: &str = "Ajustes de aplicaciones no instaladas";
pub const BROAD_MARK: &str = "amplio";
pub const STATUS_FOOTER: &str =
    "Detalle: calisto vulns | sensors | permissions | listeners | services | drift";

pub const EMPTY_VULNS: &str = "Ningún paquete instalado tiene un fallo conocido.";
pub const EMPTY_SENSORS: &str = "Nada usa la cámara, el micrófono ni la pantalla.";
pub const EMPTY_PERMISSIONS: &str = "Ninguna aplicación tiene permisos concedidos.";
pub const EMPTY_PERMISSIONS_NARROW: &str =
    "Ninguna aplicación tiene permisos amplios ni ajustes huérfanos.";
pub const EMPTY_LISTENERS: &str = "Ningún puerto a la escucha.";
pub const EMPTY_SERVICES: &str = "No hay servicios que mostrar.";
pub const EMPTY_SERVICES_BOOT: &str = "Ningún servicio arranca al inicio.";
pub const EMPTY_DRIFT: &str = "Sin cambios desde la línea base.";

pub const HEAD_VULNS: [&str; 5] = ["Paquete", "Instalado", "Arreglo", "Gravedad", "Aviso"];
pub const HEAD_SENSORS: [&str; 4] = ["Qué", "Aplicación", "Desde", "Vía"];
pub const HEAD_PERMISSIONS: [&str; 4] = ["Aplicación", "Permiso", "Valor", "Puesto por"];
pub const HEAD_LISTENERS: [&str; 5] = ["Puerto", "Protocolo", "Dirección", "Alcance", "Aplicación"];
pub const HEAD_SERVICES: [&str; 6] = [
    "Unidad",
    "Ámbito",
    "Inicio",
    "Estado",
    "Paquete",
    "Qué hace",
];
pub const HEAD_DRIFT: [&str; 3] = ["Cuándo", "Qué", "Detalle"];

pub const NO_FIX: &str = "sin arreglo";

pub fn unavailable_area(reason: &str) -> String {
    format!("No disponible: {reason}")
}

pub fn unavailable_status(reason: &str) -> String {
    format!("no disponible: {reason}")
}

pub fn area_state_reason(state: AreaState, reason: Option<&str>) -> String {
    match (state, reason) {
        (_, Some(reason)) => reason.to_owned(),
        (AreaState::Starting, None) => "todavía arrancando".to_owned(),
        (AreaState::Disabled, None) => "desactivada en la configuración".to_owned(),
        _ => "sin datos".to_owned(),
    }
}

pub fn severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "crítica",
        Severity::High => "alta",
        Severity::Medium => "media",
        Severity::Low => "baja",
        Severity::Unknown => "desconocida",
    }
}

pub fn exposure(exposure: Exposure) -> &'static str {
    match exposure {
        Exposure::Loopback => "local",
        Exposure::Lan => "red local",
        Exposure::Any => "cualquiera",
    }
}

pub fn sensor_kind(kind: SensorKind) -> &'static str {
    match kind {
        SensorKind::Camera => "Cámara",
        SensorKind::Microphone => "Micrófono",
        SensorKind::Screen => "Pantalla",
    }
}

pub fn sensor_via(via: SensorVia) -> &'static str {
    match via {
        SensorVia::Pipewire => "PipeWire",
        SensorVia::V4l2 => "V4L2",
        SensorVia::Portal => "Portal",
    }
}

pub fn proto(proto: Proto) -> &'static str {
    match proto {
        Proto::Tcp => "TCP",
        Proto::Udp => "UDP",
    }
}

pub fn scope(scope: Scope) -> &'static str {
    match scope {
        Scope::System => "sistema",
        Scope::User => "usuario",
    }
}

pub fn set_by(set_by: SetBy) -> &'static str {
    match set_by {
        SetBy::App => "la aplicación",
        SetBy::User => "tú",
        SetBy::Global => "ajuste global",
    }
}

pub fn at_boot(at_boot: bool) -> &'static str {
    if at_boot { "al inicio" } else { "no" }
}

pub fn unit_active(active: &str) -> &str {
    match active {
        "active" => "activo",
        "inactive" => "inactivo",
        "failed" => "fallido",
        "activating" => "arrancando",
        "deactivating" => "parando",
        other => other,
    }
}

pub fn drift_kind(kind: DriftKind) -> &'static str {
    match kind {
        DriftKind::UnitAdded => "Servicio nuevo",
        DriftKind::UnitEnabled => "Servicio activado",
        DriftKind::ListenerAdded => "Puerto nuevo",
        DriftKind::AutostartAdded => "Inicio de sesión nuevo",
        DriftKind::ForeignPackageAdded => "Paquete ajeno",
        DriftKind::SetuidAdded => "Archivo setuid",
        DriftKind::PermissionGranted => "Permiso concedido",
    }
}

fn drift_phrase(kind: DriftKind, subject: &str) -> String {
    match kind {
        DriftKind::UnitAdded => format!("«{subject}» es un servicio nuevo"),
        DriftKind::UnitEnabled => format!("«{subject}» arranca al inicio"),
        DriftKind::ListenerAdded => format!("«{subject}» abre un puerto nuevo"),
        DriftKind::AutostartAdded => format!("«{subject}» arranca con la sesión"),
        DriftKind::ForeignPackageAdded => format!("«{subject}» es un paquete ajeno al repositorio"),
        DriftKind::SetuidAdded => format!("«{subject}» tiene setuid o setgid"),
        DriftKind::PermissionGranted => format!("«{subject}» recibe un permiso nuevo"),
    }
}

// ---- relative time ----

const MONTHS: [&str; 12] = [
    "ene", "feb", "mar", "abr", "may", "jun", "jul", "ago", "sep", "oct", "nov", "dic",
];

pub fn month_short(month: u32) -> Option<&'static str> {
    usize::try_from(month.checked_sub(1)?)
        .ok()
        .and_then(|i| MONTHS.get(i).copied())
}

pub fn date_short(day: u32, month: &str) -> String {
    format!("{day} {month}")
}

pub const JUST_NOW: &str = "ahora";
pub const YESTERDAY: &str = "ayer";

pub fn ago_minutes(minutes: u64) -> String {
    format!("hace {minutes} min")
}

pub fn ago_hours(hours: u64) -> String {
    format!("hace {hours} h")
}

pub fn since(when: &str) -> String {
    format!("desde {when}")
}

// ---- status ----

pub const LABEL_VULNS: &str = "Vulnerabilidades";
pub const LABEL_SENSORS: &str = "Cámara y micro";
pub const LABEL_PERMISSIONS: &str = "Permisos Flatpak";
pub const LABEL_LISTENERS: &str = "Puertos";
pub const LABEL_SERVICES: &str = "Inicio";
pub const LABEL_DRIFT: &str = "Cambios (24 h)";
pub const LABEL_WIDTH: usize = 19;

pub fn status_header(version: &str, mode: Mode, running: bool) -> String {
    let mode = match mode {
        Mode::Observe => "solo lectura",
        Mode::Disabled => "desactivado",
    };
    let service = if running {
        "servicio activo"
    } else {
        "servicio parado, lectura directa"
    };
    format!("Calisto {version} · {mode} · {service}")
}

pub fn status_vulns(fixable: u32, total: u32, as_of: Option<&str>) -> String {
    let body = if total == 0 {
        "ninguna con fallo conocido".to_owned()
    } else {
        format!(
            "{fixable} con arreglo disponible · {} sin arreglo",
            total.saturating_sub(fixable)
        )
    };
    match as_of {
        Some(date) => format!("{body} (datos del {date})"),
        None => body,
    }
}

pub const STATUS_NO_SENSORS: &str = "nada en uso";

pub fn status_sensor(kind: SensorKind, app: &str, when: &str) -> String {
    format!("{}: {app}, {}", sensor_kind(kind), since(when))
}

pub fn status_sensor_counts(kind: SensorKind, count: u32) -> String {
    format!("{}: {count}", sensor_kind(kind))
}

pub fn status_permissions(broad: u32, orphan: u32) -> String {
    let apps = if broad == 1 {
        "1 app con permisos amplios".to_owned()
    } else {
        format!("{broad} apps con permisos amplios")
    };
    let settings = if orphan == 1 {
        "1 ajuste huérfano".to_owned()
    } else {
        format!("{orphan} ajustes huérfanos")
    };
    format!("{apps} · {settings}")
}

/// A port whose process this user cannot read: it belongs to root or another account.
pub fn port_of_another_user(port: u16) -> String {
    format!("{port} de otro usuario")
}

pub fn status_listeners(exposed: u32, names: &[String], local: u32) -> String {
    let open = match (exposed, names.is_empty()) {
        (0, _) => "ninguno abierto a la red".to_owned(),
        (1, true) => "1 abierto a la red".to_owned(),
        (n, true) => format!("{n} abiertos a la red"),
        (1, false) => format!("1 abierto a la red ({})", names.join(", ")),
        (n, false) => format!("{n} abiertos a la red ({})", names.join(", ")),
    };
    format!("{open} · {local} locales")
}

pub fn status_services(system: u32, user: u32) -> String {
    let system = if system == 1 {
        "1 servicio de sistema".to_owned()
    } else {
        format!("{system} servicios de sistema")
    };
    format!("{system} · {user} de usuario")
}

pub fn status_drift(count: u32, newest: Option<(DriftKind, &str)>) -> String {
    if count == 0 {
        return "sin cambios".to_owned();
    }
    let phrase = newest.map(|(kind, subject)| drift_phrase(kind, subject));
    match (count, phrase) {
        (1, Some(phrase)) => format!("1 nuevo: {phrase}"),
        (1, None) => "1 nuevo".to_owned(),
        (n, Some(phrase)) => format!("{n} nuevos; el último: {phrase}"),
        (n, None) => format!("{n} nuevos"),
    }
}

pub const NO_STATE_DIR: &str = "no hay directorio de estado: define XDG_STATE_HOME o HOME";
pub const DRIFT_UNREADABLE: &str = "drift.json ilegible o demasiado grande";
