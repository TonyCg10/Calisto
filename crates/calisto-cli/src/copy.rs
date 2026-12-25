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
  connections            con quién habla cada aplicación; --app APP, --new
  sensors                micrófono, cámara y pantalla en uso
  permissions            permisos concedidos a las aplicaciones
  drift                  cambios respecto a la línea base
  flatpak                permisos de Flatpak por aplicación, con tus cambios
  journal                cambios hechos por Calisto, para deshacerlos
  undo ID | undo --all   deshace un cambio del diario, o todos
  scan                   antivirus: estado, carpetas vigiladas y firmas
  scan quick             examen rápido de lo que podría volver a arrancar
  scan RUTA | scan stop  analiza un archivo o carpeta; para el análisis en marcha
  scan watch RUTA        vigila una carpeta; --remove la deja de vigilar
  scan allow --revoke ID quita una excepción (el id sale de quarantine)
  quarantine             archivos en cuarentena y excepciones
  quarantine restore ID  devuelve un archivo; --no-allow no deja excepción
  watch [ÁREA…]          sigue los cambios de una o varias áreas
  check-config           comprueba el archivo de configuración
  aur gate               revisa el paquete AUR del directorio actual (lo llama paru)
  aur review DIR         revisa un paquete AUR sin preguntar ni guardar
  aur status             paquetes AUR instalados y su última aprobación
  aur log [PAQUETE]      historial de aprobaciones y compilaciones
  aur setup              muestra los ajustes de paru; --write los añade, --remove los quita
  aur allow-network PAQ  deja la red al compilar un paquete aprobado; --revoke la quita
  version                muestra la versión
  help                   muestra esta ayuda

Opciones:
  --all                  muestra también lo que no es amplio ni arranca al inicio
  --app CLAVE|NOMBRE     todos los destinos de una aplicación (solo connections)
  --new                  solo los destinos nuevos (solo connections)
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
    AreaState, DriftKind, Exposure, Mode, Proto, ReviewState, Scope, SensorKind, SensorVia, SetBy,
    Severity,
};

pub const SERVICE_STOPPED_NOTE: &str = "El servicio calisto-session está parado; lectura directa.";
pub const WATCH_NEEDS_SERVICE: &str = "watch necesita el servicio en marcha";
pub const JSON_NEEDS_SERVICE: &str = "--json necesita el servicio en marcha";
pub const UNKNOWN_APP: &str = "desconocida";
pub const NONE_CELL: &str = "-";
pub const OWN_ONLY_FOOTER: &str = "Solo se identifican tus procesos; el resto llega con calistod";
pub const ORPHAN_HEADING: &str = "Ajustes de aplicaciones no instaladas";
pub const BROAD_MARK: &str = "amplio";
pub const STATUS_FOOTER: &str = "Detalle: calisto vulns | sensors | permissions | reviews | listeners | connections | services | drift";

pub const EMPTY_VULNS: &str = "Ningún paquete instalado tiene un fallo conocido.";
pub const EMPTY_SENSORS: &str = "Nada usa la cámara, el micrófono ni la pantalla.";
pub const EMPTY_PERMISSIONS: &str = "Ninguna aplicación tiene permisos concedidos.";
pub const EMPTY_PERMISSIONS_NARROW: &str =
    "Ninguna aplicación tiene permisos amplios ni ajustes huérfanos.";
pub const EMPTY_LISTENERS: &str = "Ningún puerto a la escucha.";
pub const EMPTY_SERVICES: &str = "No hay servicios que mostrar.";
pub const EMPTY_SERVICES_BOOT: &str = "Ningún servicio arranca al inicio.";
pub const EMPTY_DRIFT: &str = "Sin cambios desde la línea base.";
pub const EMPTY_FLATPAK: &str = "No hay aplicaciones Flatpak ni cambios guardados.";
pub const EMPTY_JOURNAL: &str = "El diario está vacío: Calisto no ha hecho cambios.";
pub const NO_JOURNAL_DIR: &str =
    "no se encuentra el directorio de datos de Flatpak ni el de estado";
pub const NOTHING_TO_UNDO: &str = "No hay cambios que deshacer.";
pub const NO_SESSION_BUS: &str = "este cambio toca el almacén de permisos y no hay bus de sesión; vuelve a intentarlo en una sesión";

pub fn undone(id: &str, new_id: &str) -> String {
    format!("Deshecho {id} (anotado como {new_id}).")
}

pub fn undo_refused(id: &str, reason: Option<calisto_proto::Reason>) -> String {
    use calisto_proto::Reason;
    let why = match reason {
        Some(Reason::ChangedSince) => "el destino cambió después; no se toca nada",
        Some(Reason::InvalidTarget) => "no existe, ya está deshecho o su contenido ya no se guarda",
        Some(Reason::TooLarge) => "el archivo es demasiado grande",
        Some(Reason::Disabled) => "las acciones están desactivadas",
        Some(Reason::Busy) => "hay un análisis en marcha",
        Some(Reason::Bus) => NO_SESSION_BUS,
        Some(Reason::Changed) => "el paquete cambió; vuelve a revisarlo",
        Some(Reason::TypedMismatch) => "el nombre escrito no es el del paquete",
        Some(Reason::NotPending) => "no hay revisión pendiente de ese paquete",
        Some(Reason::Io) | None => "error de lectura o escritura",
    };
    format!("No se pudo deshacer {id}: {why}.")
}

pub const EMPTY_REVIEWS: &str = "No hay paquetes del AUR instalados.";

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
pub const HEAD_FLATPAK: [&str; 4] = ["Aplicación", "Estado", "Cambios tuyos", "Amplios"];
pub const HEAD_JOURNAL: [&str; 4] = ["Id", "Cuándo", "Qué", "Estado"];
pub const HEAD_REVIEWS: [&str; 4] = ["Paquete", "Instalado", "Aprobado", "Estado"];

#[must_use]
pub fn review_state(state: ReviewState) -> &'static str {
    match state {
        ReviewState::Approved => "aprobado",
        ReviewState::Stale => "instalado otro",
        ReviewState::Never => "nunca revisado",
    }
}

#[must_use]
pub fn status_reviews(never: u32, total: usize) -> String {
    match (never, total) {
        (_, 0) => "sin paquetes del AUR".to_owned(),
        (0, 1) => "1 paquete, revisado".to_owned(),
        (0, n) => format!("{n} paquetes, todos revisados"),
        (never, total) => format!("{never} de {total} paquetes sin revisar"),
    }
}

// ---- connections ----

pub const LABEL_CONNECTIONS: &str = "Conexiones";
pub const START_CALISTOD: &str = "sudo systemctl enable --now calistod";
pub const START_SESSION: &str = "systemctl --user start calisto-session";
pub const DISABLED_FILE: &str = "/etc/calisto/disabled";
pub const EMPTY_CONNECTIONS: &str = "\
Todavía no hay conexiones.
calistod acaba de arrancar. Las conexiones aparecen aquí en cuanto una aplicación abre la primera.";
pub const NO_NEW_DESTINATIONS: &str = "Ningún destino nuevo.";
pub const CONNECTIONS_DOWN_ABSENT: &str = "\
Falta el servicio de sistema de Calisto.
Las conexiones las ve calistod, que corre aparte con permisos del sistema. Las demás áreas no lo necesitan. Para arrancarlo:";
pub const CONNECTIONS_NEED_SESSION: &str = "\
Las conexiones necesitan calisto-session en marcha.\nSin él no hay a quién preguntar. Para arrancarlo:";
pub const CONNECTIONS_DOWN_DISABLED: &str = "\
La vista de red está desactivada.
El interruptor de emergencia está puesto: calistod no mira nada. Para volver a activarla, borra este archivo y reinicia el servicio:";
pub const CONNECTIONS_DOWN_REFUSED: &str = "\
Esta sesión no puede ver las conexiones.
Calisto solo las enseña a quien está sentado delante del equipo: una sesión local y activa. Por SSH o con la sesión bloqueada no responde.";
pub const CONNECTIONS_DOWN_OLD: &str = "\
Este calisto-session no conoce las conexiones.
Es anterior a la versión 0.4 del protocolo; actualiza Calisto y reinicia el servicio.";
pub const CONNECTIONS_NO_KERNEL: &str =
    "La red funciona igual: Calisto solo mira. Las demás áreas siguen funcionando.";
pub const STATUS_CONNECTIONS_ABSENT: &str =
    "calistod no está en marcha: sudo systemctl enable --now calistod";
pub const STATUS_CONNECTIONS_NEED_SESSION: &str =
    "necesitan calisto-session en marcha: systemctl --user start calisto-session";
pub const STATUS_CONNECTIONS_DISABLED: &str = "desactivadas (interruptor de emergencia)";
pub const STATUS_CONNECTIONS_REFUSED: &str = "calistod no deja ver las conexiones a esta sesión";
pub const STATUS_CONNECTIONS_STARTING: &str = "calistod está arrancando";
pub const STATUS_CONNECTIONS_OLD: &str = "este calisto-session no las conoce; actualízalo";

pub fn connections_unreadable(reason: &str) -> String {
    format!("No se pueden leer las conexiones.\nCalisto dice: {reason}\n{CONNECTIONS_NO_KERNEL}")
}

pub fn apps_count(n: usize) -> String {
    if n == 1 {
        "1 aplicación".to_owned()
    } else {
        format!("{n} aplicaciones")
    }
}

pub fn destinations_count(n: u64) -> String {
    if n == 1 {
        "1 destino".to_owned()
    } else {
        format!("{n} destinos")
    }
}

pub fn new_destinations_count(n: u64) -> String {
    if n == 1 {
        "1 nuevo".to_owned()
    } else {
        format!("{n} nuevos")
    }
}

pub fn connections_summary(
    apps: usize,
    destinations: u64,
    new: u64,
    learning: Option<&str>,
) -> String {
    let mut text = format!(
        "{} · {} hoy",
        apps_count(apps),
        destinations_count(destinations)
    );
    if let Some(date) = learning {
        text.push_str(" · aprendiendo hasta el ");
        text.push_str(date);
    }
    if new > 0 {
        text.push_str(" · ");
        text.push_str(&new_destinations_count(new));
    }
    text
}

pub fn status_connections(apps: u32, destinations: u32, new: u32, learning: bool) -> String {
    let mut text = format!(
        "{} · {} hoy",
        apps_count(apps as usize),
        destinations_count(u64::from(destinations))
    );
    if new > 0 {
        text.push_str(" · ");
        text.push_str(&new_destinations_count(u64::from(new)));
    } else if learning {
        text.push_str(" · aprendiendo");
    }
    text
}

pub fn new_summary(destinations: u64, apps: usize) -> String {
    let what = if destinations == 1 {
        "1 destino nuevo".to_owned()
    } else {
        format!("{destinations} destinos nuevos")
    };
    format!("{what} · {}", apps_count(apps))
}

pub fn app_group(name: &str, rule: &str) -> String {
    format!("{name}  ({rule})")
}

pub fn app_group_total(name: &str, rule: &str, destinations: u64) -> String {
    format!("{name}  ({rule}) · {}", destinations_count(destinations))
}

pub fn more_destinations(more: u64, hint: &str) -> String {
    format!("  … y {more} más: calisto connections --app {hint}")
}

pub const NEW_MARK: &str = "nuevo";
pub const RULE_FLATPAK: &str = "flatpak";
pub const RULE_APP: &str = "aplicación";
pub const RULE_USER_UNIT: &str = "servicio de usuario";
pub const RULE_SYSTEM_UNIT: &str = "servicio del sistema";
pub const RULE_EXE: &str = "por su ejecutable";

/// The service a port names, or `TCP 631` when it names none.
pub fn port_service(proto: Proto, port: u16) -> String {
    match (proto, port) {
        (Proto::Tcp, 443) => "HTTPS".to_owned(),
        (Proto::Udp, 443) => "HTTPS (QUIC)".to_owned(),
        (Proto::Tcp, 80) => "HTTP sin cifrar".to_owned(),
        (_, 53) => "DNS".to_owned(),
        (Proto::Udp, 5353) => "mDNS".to_owned(),
        (Proto::Tcp, 22) => "SSH".to_owned(),
        (proto, port) => format!("{} {port}", self::proto(proto)),
    }
}

pub fn app_unknown(query: &str) -> String {
    format!("ninguna aplicación se llama «{query}»; mira «calisto connections»")
}

pub fn app_ambiguous(query: &str, keys: &[String]) -> String {
    format!(
        "«{query}» coincide con varias aplicaciones; usa su clave: {}",
        keys.join(", ")
    )
}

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
pub const LABEL_AUR: &str = "AUR";
pub const LABEL_WIDTH: usize = 19;

pub fn status_header(version: &str, mode: Mode, running: bool) -> String {
    let mode = match mode {
        Mode::Observe => "solo lectura",
        Mode::Manage => "con cambios",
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
        "1 unidad de sistema".to_owned()
    } else {
        format!("{system} unidades de sistema")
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

/// Words of `calisto aur`.
pub mod aur {
    use calisto_core::aur::{LogEvent, RuleId, Severity};

    pub const LIMIT: &str = "Calisto revisa el empaquetado, no el programa.";
    pub const NETWORK_NOTE: &str = "Si aceptas, este paquete compilará con red.";
    pub const NOT_CHECKED: &str =
        "No se pudo consultar el AUR: mantenedor y antigüedad sin comprobar.";
    pub const NO_WARNINGS: &str = "  Sin avisos.";
    pub const WRONG_NAME: &str = "No coincide.";
    pub const DECLINED: &str = "No se compila.";
    pub const NO_TERMINAL: &str = "no hay terminal para preguntar; no se compila";
    pub const NEVER_REVIEWED: &str = "nunca revisado";
    pub const BUILDS_WITH_NETWORK: &str = "compila con red";
    pub const NO_FOREIGN: &str = "No hay paquetes AUR ni locales instalados.";
    pub const EMPTY_LOG: &str = "El historial está vacío.";
    pub const HEAD_STATUS: [&str; 5] = [
        "Paquete",
        "Instalado",
        "Aprobado",
        "Avisos aceptados",
        "Red",
    ];
    pub const HEAD_LOG: [&str; 4] = ["Cuándo", "Paquete", "Versión", "Qué"];
    pub const NO_PACMAN: &str = "no se pudo leer pacman -Qm";
    pub const MISSING_PKGBUILD: &str = "no hay PKGBUILD en el directorio";
    pub const MISSING_SRCINFO: &str = "no hay .SRCINFO en el directorio";
    pub const BAD_NAME: &str = "el nombre del paquete base no es válido";
    pub const NO_RECORD_PATH: &str = "no hay ruta del registro: define XDG_STATE_HOME o HOME";
    pub const NO_CONFIG_PATH: &str = "no hay ruta de paru.conf: define XDG_CONFIG_HOME o HOME";
    pub const NO_PREFIX: &str =
        "no hay ruta de calisto-makepkg: define CALISTO_PREFIX o HOME con una ruta absoluta";

    pub fn error(what: &str) -> String {
        format!("calisto aur: {what}")
    }

    pub fn pending_saved(pkgbase: &str) -> String {
        format!(
            "Calisto: no hay terminal; la revisión de «{pkgbase}» queda pendiente. Apruébala en Barita o con `calisto aur approve {pkgbase}` y vuelve a lanzar la instalación."
        )
    }

    pub const HEAD_PENDING: [&str; 5] = ["Paquete", "Versión", "Qué", "Avisos", "Desde"];
    pub const EMPTY_PENDING: &str = "No hay revisiones pendientes.";
    pub const NOT_APPROVED: &str = "No se aprueba; la revisión sigue pendiente.";
    pub const CHANGED: &str = "El paquete cambió, vuelve a revisarlo.";

    pub fn pending_kind(kind: calisto_proto::PendingKind) -> &'static str {
        match kind {
            calisto_proto::PendingKind::Gate => "revisión",
            calisto_proto::PendingKind::Payload => "carga privilegiada",
        }
    }

    pub fn pending_counts(serious: usize, mild: usize) -> String {
        let word =
            |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
        match (serious, mild) {
            (0, 0) => "ninguno".to_owned(),
            (s, 0) => word(s, "grave", "graves"),
            (0, m) => word(m, "leve", "leves"),
            (s, m) => format!(
                "{}, {}",
                word(s, "grave", "graves"),
                word(m, "leve", "leves")
            ),
        }
    }

    pub fn not_pending(pkgbase: &str) -> String {
        format!("no hay revisión pendiente de «{pkgbase}»")
    }

    pub fn approved(pkgbase: &str) -> String {
        format!("«{pkgbase}» aprobado. Vuelve a lanzar la instalación con paru.")
    }

    pub fn approve_failed(reason: Option<calisto_proto::Reason>) -> String {
        use calisto_proto::Reason;
        match reason {
            Some(Reason::NotPending) => "ya no hay revisión pendiente de ese paquete".to_owned(),
            Some(Reason::TypedMismatch) => "el nombre escrito no es el del paquete".to_owned(),
            Some(Reason::Disabled) => "las acciones están desactivadas".to_owned(),
            Some(Reason::InvalidTarget) => "la revisión no es válida".to_owned(),
            _ => "error de lectura o escritura".to_owned(),
        }
    }

    pub fn more_warnings(count: u32) -> String {
        format!("  … y {count} avisos más sin mostrar")
    }

    pub fn host(name: &str, new: bool) -> String {
        if new {
            format!("{name} (nuevo)")
        } else {
            name.to_owned()
        }
    }

    pub fn maintainer_line(name: &str) -> String {
        format!("Mantenedor: {name}")
    }

    pub fn payload_kinds_line(kinds: &[String]) -> String {
        format!("Carga privilegiada nueva: {}", kinds.join(", "))
    }

    pub fn payload_prompt(kinds: &[String]) -> String {
        format!(
            "El paquete instala carga privilegiada nueva ({}). ¿Aceptar? [s/N]: ",
            kinds.join(", ")
        )
    }

    pub fn gate_error(what: &str) -> String {
        format!("calisto aur gate: {what}")
    }

    pub fn header(pkgbase: &str, version: &str) -> String {
        format!("Calisto · revisión de {pkgbase} {version}")
    }

    pub const fn label(severity: Severity) -> &'static str {
        match severity {
            Severity::Serious => "GRAVE",
            Severity::Mild => "leve",
        }
    }

    pub const fn rule_title(rule: RuleId) -> &'static str {
        match rule {
            RuleId::MaintainerChanged => "mantenedor distinto",
            RuleId::SourceHostNew => "servidor de descarga nuevo",
            RuleId::InstallScriptChanged => "script de instalación cambiado",
            RuleId::Obfuscation => "código ofuscado",
            RuleId::NetworkAfterFetch => "usa la red al compilar",
            RuleId::WritesOutside => "escribe fuera del paquete",
            RuleId::SrcinfoMismatch => ".SRCINFO distinto del real",
            RuleId::UnverifiedSource => "fuente sin verificar",
            RuleId::Stale => "paquete abandonado o reciente",
            RuleId::FirstReview => "primera revisión",
        }
    }

    pub fn maintainer_change(old: Option<&str>, new: Option<&str>) -> String {
        let name =
            |m: Option<&str>| m.map_or_else(|| "sin mantenedor".to_owned(), |m| format!("«{m}»"));
        format!("antes {}, ahora {}", name(old), name(new))
    }

    pub const NO_PREVIOUS_APPROVAL: &str = "sin aprobación previa";
    pub const STALE_OUT_OF_DATE: &str = "marcado como desactualizado";
    pub const STALE_ORPHAN: &str = "sin mantenedor";
    pub const STALE_YOUNG: &str = "primera subida hace menos de 14 días";
    pub const NO_SANDBOX_SRCINFO: &str =
        "el PKGBUILD no dio su .SRCINFO en el sandbox; no se pudo comparar";

    pub fn mismatch(only_srcinfo: &str, only_sandbox: &str) -> String {
        format!("solo en .SRCINFO: [{only_srcinfo}]; solo en el sandbox: [{only_sandbox}]")
    }

    pub fn previous_line(version: &str, date: &str) -> String {
        format!("Aprobado antes: {version}, el {date}.")
    }

    pub fn changed_files(files: &[String]) -> String {
        let list = files.join(", ");
        if let [_] = files {
            format!("Cambia 1 archivo: {list}")
        } else {
            format!("Cambian {} archivos: {list}", files.len())
        }
    }

    pub fn downloads_from(hosts: &[String]) -> String {
        format!("Descarga de: {}", hosts.join(", "))
    }

    pub fn first_review_prompt(pkgbase: &str, version: &str) -> String {
        format!("Primera revisión de {pkgbase} {version}. Sin avisos. ¿Compilar? [s/N]: ")
    }

    pub fn serious_prompt(count: usize, pkgbase: &str) -> String {
        let noun = if count == 1 {
            "aviso grave"
        } else {
            "avisos graves"
        };
        format!("Hay {count} {noun}. Escribe «{pkgbase}» para compilar, o Enter para cancelar: ")
    }

    pub fn retype_prompt(pkgbase: &str) -> String {
        format!("Escribe «{pkgbase}» para compilar, o Enter para cancelar: ")
    }

    pub fn mild_prompt(count: usize) -> String {
        let noun = if count == 1 {
            "aviso leve"
        } else {
            "avisos leves"
        };
        format!("Hay {count} {noun}. ¿Compilar? [s/N]: ")
    }

    pub const fn event(event: LogEvent) -> &'static str {
        match event {
            LogEvent::Approved => "aprobado",
            LogEvent::Declined => "rechazado",
            LogEvent::Built => "compilado",
            LogEvent::Refused => "bloqueado",
            LogEvent::PayloadAccepted => "privilegios aceptados",
            LogEvent::NetworkAllowed => "red al compilar permitida",
            LogEvent::NetworkRevoked => "red al compilar retirada",
        }
    }

    // ---- allow-network ----
    pub fn not_approved(pkgbase: &str) -> String {
        format!("{pkgbase} no tiene aprobación; revísalo antes con paru")
    }

    pub fn allow_network_prompt(pkgbase: &str) -> String {
        format!(
            "La compilación de {pkgbase} tendrá red: podrá descargar y enviar lo que quiera.\n\
             Escribe «{pkgbase}» para permitirlo, o Enter para cancelar: "
        )
    }

    pub fn network_allowed(pkgbase: &str) -> String {
        format!(
            "{pkgbase} compilará con red. Para quitarla: calisto aur allow-network {pkgbase} --revoke"
        )
    }

    pub fn network_already(pkgbase: &str) -> String {
        format!("{pkgbase} ya compila con red.")
    }

    pub fn network_revoked(pkgbase: &str) -> String {
        format!("{pkgbase} vuelve a compilar sin red.")
    }

    pub fn network_not_allowed(pkgbase: &str) -> String {
        format!("{pkgbase} ya compilaba sin red.")
    }

    pub const NETWORK_CANCELLED: &str = "Cancelado; nada cambia.";
    pub const NETWORK_NO_TERMINAL: &str = "no hay terminal para preguntar; nada cambia";

    // ---- setup ----

    pub const SETUP_INTRO: &str = "Ajustes de paru para pasar por la revisión de Calisto:";
    pub const SETUP_HINT: &str =
        "Añádelos con «calisto aur setup --write» o a mano en ~/.config/paru/paru.conf.";
    pub const SETUP_DIRS_NOTE: &str = "Dentro de Calisto, BUILDDIR, PKGDEST, SRCDEST, SRCPKGDEST y LOGDEST \
         de makepkg.conf no cuentan: se compila en la carpeta del paquete. \
         Puestas en el entorno, sí cuentan.";
    pub const SETUP_REMOVE_NOTE: &str =
        "MinimumReleaseAge = 3d se queda; quítala a mano si no la quieres.";
    pub const SETUP_NOTHING_TO_REMOVE: &str = "No hay ajustes de Calisto que quitar.";
    pub const SETUP_NO_FILE: &str = "No hay paru.conf del usuario; nada que quitar.";
    pub const SETUP_UNCHANGED: &str = "paru.conf ya tiene los ajustes de Calisto.";

    pub fn setup_foreign(key: &str, value: &str) -> String {
        format!("paru.conf ya define {key} = {value}, que no es de Calisto; no se toca")
    }

    pub fn setup_written(path: &str) -> String {
        format!("Escrito {path}")
    }

    pub fn setup_backup(path: &str) -> String {
        format!("Copia del original: {path}")
    }

    pub fn setup_too_big(path: &str) -> String {
        format!("{path} es demasiado grande o no se puede leer")
    }
}

pub const JOURNAL_APPLIED: &str = "aplicado";
pub const JOURNAL_KEPT: &str = "aplicado, sin contenido previo";
pub const JOURNAL_UNDONE: &str = "deshecho";

pub fn action_kind(kind: calisto_proto::ActionKind) -> &'static str {
    use calisto_proto::ActionKind;
    match kind {
        ActionKind::FlatpakEntry => "Permiso Flatpak",
        ActionKind::FlatpakBus => "Bus Flatpak",
        ActionKind::FlatpakEnv => "Entorno Flatpak",
        ActionKind::FlatpakReset => "Restablecer Flatpak",
        ActionKind::PortalSet => "Permiso del portal",
        ActionKind::PortalDelete => "Quitar permiso del portal",
        ActionKind::DriftAck => "Cambio visto",
        ActionKind::ConnectionNotify => "Aviso de conexiones",
        ActionKind::DestinationAck => "Destinos vistos",
        ActionKind::QuarantineRestore => "Devolver de cuarentena",
        ActionKind::QuarantineMove => "Mover a cuarentena",
        ActionKind::ScanAllowRevoke => "Quitar excepción",
        ActionKind::ScanPathAdd => "Vigilar carpeta",
        ActionKind::ScanPathRemove => "Dejar de vigilar",
        ActionKind::AurApprove => "Aprobación de paquete AUR",
        ActionKind::AurReject => "Rechazo de paquete AUR",
    }
}

pub fn flatpak_state(item: &calisto_proto::FlatpakItem) -> &'static str {
    if item.key == "global" {
        "global"
    } else if item.installed {
        "instalada"
    } else {
        "sobrante"
    }
}

pub mod av {
    //! The antivirus: `calisto scan` and `calisto quarantine`. Lines of the preview's section 8 and of
    //! the Barita pages (sections 5 and 6) are word for word; the rest is marked `new`.

    use calisto_proto::{Reason, ScanKind};

    pub const LABEL: &str = "Antivirus";
    /// new: the engine lives in the session, so the stopped-service reading has nothing to show.
    pub const SCANS_NEED_SERVICE: &str =
        "el motor de análisis corre en calisto-session; arráncalo para verlo";
    /// new
    pub const SCAN_NEEDS_SERVICE: &str = "analizar necesita el servicio calisto-session en marcha";
    /// Barita section 6, empty state.
    pub const EMPTY_QUARANTINE: &str = "Nada en cuarentena. Cuando ClamAV reconoce algo, el archivo se mueve aquí y se puede devolver.";
    pub const EXEMPT_HEADING: &str = "No volver a avisar";
    /// Preview section 8.
    pub const QUICK_INTRO: &str = "\
Examen rápido: programas abiertos, lo que arranca contigo, ~/.local/bin, tus AppImage y /tmp.
No mira la memoria (ClamAV solo lo hace en Windows) ni /usr (para eso: pacman -Qkk).";
    /// Preview section 8.
    pub const APPIMAGE_LATER: &str = "La carpeta de AppImage llega con F5.";

    /// Not in the preview: folders past the inotify cap.
    pub fn unwatched(n: u64) -> String {
        if n == 1 {
            "1 carpeta sin vigilar al llegar: hay demasiadas. El repaso diario sí la mira."
                .to_owned()
        } else {
            format!(
                "{n} carpetas sin vigilar al llegar: hay demasiadas. El repaso diario sí las mira."
            )
        }
    }
    /// Barita section 6, `ClamAV` missing.
    pub const MISSING_TITLE: &str = "ClamAV no está instalado";
    pub const MISSING_BODY: &str = "Calisto usa ClamAV para buscar virus y no lo instala por su cuenta. Con estas dos órdenes queda instalado y con las firmas al día; la vigilancia empieza sola en cuanto estén:";
    pub const MISSING_COMMANDS: [&str; 2] = [
        "sudo pacman -S clamav",
        "sudo systemctl enable --now clamav-freshclam",
    ];
    /// Barita section 6, switched off.
    pub const OFF_TITLE: &str = "apagado en config.toml";
    pub const OFF_BODY: &str = "Lo apagaste en config.toml. Nada se vigila ni se analiza; lo que ya está en cuarentena sigue ahí y se puede devolver. Para encenderlo, quita esta línea:";
    pub const OFF_FILE: &str = "~/.config/calisto/config.toml";
    pub const OFF_LINE: &str = "[antivirus] enabled = false";
    /// Barita section 6, engine failing.
    pub const FAILED_TITLE: &str = "el escáner no arranca";
    pub const NO_WATCHED: &str = "ninguna carpeta vigilada";
    /// Barita section 6, old signatures.
    pub const OLD_COMMAND: &str = "systemctl status clamav-freshclam";
    pub const NOT_YET: &str = "todavía no se ha hecho";
    pub const STOP_NONE: &str = "No hay ningún análisis en marcha.";
    pub const STOPPED: &str = "Detenido. Lo analizado hasta ahora cuenta.";
    pub const NOTHING_FOUND: &str = "Nada encontrado.";
    pub const NOT_RESTORED: &str = "No se ha devuelto nada.";
    pub const NO_TERMINAL: &str = "no hay terminal para preguntar; nada cambia";
    pub const WAIT_LOST: &str = "No se pudo ver cómo acabó el análisis; mira calisto scan.";
    pub const BAD_PATH: &str = "no se puede leer esa ruta";

    pub fn watching(names: &str) -> String {
        format!("vigilando {names}")
    }

    pub fn calisto_says(reason: &str) -> String {
        format!("Calisto dice: {reason}")
    }

    /// `1 234 567` with a space between thousands, as the preview writes `10 137`.
    pub fn number(n: u64) -> String {
        let digits = n.to_string();
        let mut out = String::new();
        for (i, c) in digits.chars().enumerate() {
            if i > 0 && (digits.len() - i) % 3 == 0 {
                out.push(' ');
            }
            out.push(c);
        }
        out
    }

    pub fn files(n: u64) -> String {
        if n == 1 {
            "1 archivo".to_owned()
        } else {
            format!("{} archivos", number(n))
        }
    }

    pub fn detections(n: u32) -> String {
        if n == 1 {
            "1 detección".to_owned()
        } else {
            format!("{n} detecciones")
        }
    }

    pub fn in_quarantine(n: u32) -> String {
        match n {
            0 => "nada en cuarentena".to_owned(),
            1 => "1 archivo en cuarentena".to_owned(),
            n => format!("{n} archivos en cuarentena"),
        }
    }

    /// `3,6 millones` for a signature count; below a million the plain number.
    fn signature_count(count: u64) -> String {
        if count >= 1_000_000 {
            let tenths = (count + 50_000) / 100_000;
            format!("{},{} millones", tenths / 10, tenths % 10)
        } else {
            format!("{} firmas", number(count))
        }
    }

    /// `firmas de hoy (3,6 millones)`; `days` is the age of the database.
    pub fn signatures(days: Option<u64>, count: u64) -> String {
        let age = match days {
            None => "firmas sin fecha".to_owned(),
            Some(0) => "firmas de hoy".to_owned(),
            Some(1) => "firmas de ayer".to_owned(),
            Some(n) => format!("firmas de hace {n} días"),
        };
        if count > 0 {
            format!("{age} ({})", signature_count(count))
        } else {
            age
        }
    }

    /// Without the engine item the status line cannot know the age.
    pub const SIGNATURES_FRESH: &str = "firmas al día";
    pub const SIGNATURES_OLD: &str = "firmas viejas";

    pub fn old_signatures(days: Option<u64>, since: Option<&str>) -> String {
        let age = days.map_or_else(
            || "Las firmas están viejas".to_owned(),
            |n| format!("Las firmas tienen {n} días"),
        );
        let since = since.map_or_else(String::new, |d| format!(" desde el {d}"));
        format!(
            "{age}: freshclam no ha podido actualizarlas{since}. Lo que ha salido después no se reconoce. Para ver por qué: {OLD_COMMAND}"
        )
    }

    pub fn daily_late(days: Option<u64>) -> String {
        let how = match days {
            Some(n) => format!("lleva {n} días sin hacerse"),
            None => "no se ha hecho nunca".to_owned(),
        };
        format!("El repaso diario {how}: no has estado enchufado y sin usar el equipo a la vez.")
    }

    pub fn missing_folder(path: &str) -> String {
        format!("{path} no existe")
    }

    pub fn kind_name(kind: ScanKind) -> &'static str {
        match kind {
            ScanKind::Arrival => "Al llegar",
            ScanKind::Daily => "Repaso diario",
            ScanKind::Quick => "Examen rápido",
            ScanKind::Path => "Pedido por ti",
        }
    }

    /// `Repaso diario: hace 3 h, 30 archivos, nada.`
    pub fn history_line(kind: &str, when: &str, files_n: u64, found: u32, stopped: bool) -> String {
        let outcome = if found == 0 {
            "nada".to_owned()
        } else {
            detections(found)
        };
        let stop = if stopped { ", detenido" } else { "" };
        format!("{kind}: {when}, {}, {outcome}{stop}.", files(files_n))
    }

    pub fn last_only(kind: &str, when: &str) -> String {
        format!("{kind}: {when}.")
    }

    pub fn never(kind: &str) -> String {
        format!("{kind}: {NOT_YET}.")
    }

    pub fn running(
        kind: &str,
        done: u64,
        total: Option<u64>,
        current: Option<&str>,
        paused: bool,
    ) -> String {
        let mut line = match total {
            Some(total) => format!("En marcha: {kind}, {} de {}", number(done), files(total)),
            None => format!("En marcha: {kind}, {} contados", files(done)),
        };
        if paused {
            line.push_str(" · en pausa");
        }
        if let Some(current) = current {
            line.push_str(" · ");
            line.push_str(current);
        }
        line
    }

    /// `eicar.com`'s line after a scan found nothing: `10 137 archivos en 52 s. Nada encontrado.`
    pub fn scan_clean(files_n: u64, seconds: u32) -> String {
        format!("{} en {seconds} s. {NOTHING_FOUND}", files(files_n))
    }

    pub fn detection(path: &str, signature: &str) -> String {
        format!("{path}: {signature}")
    }

    pub fn moved(id: &str) -> String {
        format!("Movido a cuarentena como {id}. Para devolverlo: calisto quarantine restore {id}")
    }

    /// new: a detection in a file Calisto did not move.
    pub fn not_moved(id: &str) -> String {
        format!("No se ha movido; sigue donde estaba ({id}).")
    }

    pub fn exempt_ago(when: &str) -> String {
        format!("devuelto {when}")
    }

    pub fn from_dir(dir: &str) -> String {
        format!("de {dir}")
    }

    pub const HELD_MARK: &str = "sin mover";
    pub const GONE_MARK: &str = "el archivo ya no está";

    // ---- restore ----

    pub fn restore_intro(signature: &str, dest: &str) -> String {
        format!(
            "ClamAV reconoce en este archivo «{signature}».\nVuelve con los mismos bytes a {dest}.\n"
        )
    }

    /// Barita section 5.
    pub fn restore_busy(name: &str) -> String {
        format!(
            "Ya hay otro archivo llamado {name} ahí. Calisto no lo pisa: este vuelve con otro nombre.\n"
        )
    }

    pub fn restore_prompt() -> &'static str {
        "Escribe su nombre para devolverlo: "
    }

    pub const RESTORED: &str = "Devuelto.";
    pub const NO_MORE_NOTICES: &str = "No se volverá a avisar de él mientras no cambie.";

    pub fn revoke_hint(id: &str) -> String {
        format!("Para quitar la excepción: calisto scan allow --revoke {id}")
    }

    pub fn restored_as(dest: &str) -> String {
        format!("Devuelto como {dest}.")
    }

    pub fn no_such_item(id: &str) -> String {
        format!("no hay nada en cuarentena con el id {id}")
    }

    pub fn not_restorable(id: &str, held: bool) -> String {
        if held {
            format!("{id} no se movió: sigue donde estaba, no hay nada que devolver")
        } else {
            format!("{id} ya no tiene su archivo en la cuarentena")
        }
    }

    pub fn refused(reason: Option<Reason>) -> &'static str {
        match reason {
            Some(Reason::Disabled) => "las acciones están desactivadas",
            Some(Reason::InvalidTarget) => "ese destino no sirve o ya no existe",
            Some(Reason::ChangedSince) => "algo cambió desde que se vio; no se toca nada",
            Some(Reason::Busy) => {
                "hay un análisis en marcha o esperando; para pararlo: calisto scan stop"
            }
            Some(Reason::TooLarge) => "el archivo es demasiado grande",
            Some(Reason::Changed) => "el paquete cambió; vuelve a revisarlo",
            Some(Reason::TypedMismatch) => "el nombre escrito no es el del paquete",
            Some(Reason::NotPending) => "no hay revisión pendiente de ese paquete",
            Some(Reason::Bus | Reason::Io) | None => "error de lectura o escritura",
        }
    }

    pub fn scan_refused(reason: Option<Reason>) -> &'static str {
        match reason {
            Some(Reason::Busy) => {
                "Ya hay un análisis en marcha o esperando. Para pararlo: calisto scan stop"
            }
            Some(Reason::Disabled) => "El antivirus está apagado en config.toml.",
            Some(Reason::InvalidTarget) => "Esa ruta no se puede analizar.",
            _ => "No se pudo pedir el análisis.",
        }
    }

    pub fn failed(reason: Option<Reason>) -> String {
        format!("No se pudo hacerlo: {}.", refused(reason))
    }

    pub fn watch_added(name: &str) -> String {
        format!("{name} se vigila desde ahora y entra en el repaso diario.")
    }

    pub fn watch_removed(name: &str) -> String {
        format!("{name} ya no se vigila.")
    }

    pub fn watch_already(path: &str, added: bool) -> String {
        if added {
            format!("{path} ya se vigilaba.")
        } else {
            format!("{path} no estaba entre las carpetas añadidas.")
        }
    }

    pub fn allow_revoked(name: &str) -> String {
        format!("{name} vuelve a analizarse como cualquier otro.")
    }

    pub const ALLOW_ALREADY: &str = "Esa excepción no existe.";
    pub const BAD_ALLOW_ID: &str =
        "el id de una excepción es allow:SHA256:FIRMA; míralo con calisto quarantine";
}
