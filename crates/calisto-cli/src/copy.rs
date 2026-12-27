//! Spanish words the command line shows: usage, errors and notices.

use std::fmt::Write as _;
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
  undo ID | undo --all   deshace un cambio del diario, o todos; undo ID --print da las órdenes a mano
  services disable|mask|stop UNIDAD
                         desactiva, enmascara o para una unidad de systemd
  net                    bloqueos de red; net block APP [DESTINO] [--subdomains],
                         net unblock ID, net revert, net resume, net protected
  perfil                 aplicaciones que se abren aisladas
  perfil crear|ver|quitar|editar|buscar NOMBRE
  perfil retirar NOMBRE RUTA|--todo
                         quita a una aplicación aislada los archivos que le entregaste
  appimage               AppImage instalados
  appimage ver RUTA|NOMBRE | instalar RUTA | buscar [NOMBRE]
  appimage actualizar|atras|quitar|revisar NOMBRE
  panic [--off]          quita los bloqueos de red (pide la contraseña) y abre sin perfil
                         las aplicaciones aisladas; --off vuelve a aislarlas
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
  --subdomains           el bloqueo cubre también los subdominios (solo net block)
  --json                 imprime cada mensaje del servicio tal como llegó
  --config RUTA          archivo de configuración (solo check-config)
  --user                 la unidad es de usuario, no del sistema (services)
  --now                  desactivar o enmascarar también la para ahora (services)
  --only                 no incluye lo que la vuelve a arrancar (services)
  --todo                 todos los archivos entregados (perfil retirar)
  --dry-run              enseña qué cambiaría y no cambia nada (services, perfil, appimage, panic)
  --yes                  no pregunta antes de aplicar (services, perfil, appimage)";

pub const VERSION_LINE: &str = concat!("calisto ", env!("CARGO_PKG_VERSION"));

pub fn args_error(error: &ArgsError) -> String {
    match error {
        ArgsError::UnknownCommand(word) => format!("orden desconocida: {word}"),
        ArgsError::UnknownArea(word) => format!("área desconocida: {word}"),
        ArgsError::UnknownFlag(flag) => format!("opción desconocida: {flag}"),
        ArgsError::MissingValue(flag) => format!("a {flag} le falta su valor"),
        ArgsError::UnexpectedArgument(word) => format!("argumento inesperado: {word}"),
        ArgsError::InvalidUnit(unit) => format!(
            "«{unit}» no es una unidad que Calisto pueda tocar: su nombre acaba en .service, .socket o .timer"
        ),
        ArgsError::JsonNeedsYes => {
            "--json no pregunta nada: añade --yes para aplicar o --dry-run para probar".to_owned()
        }
        ArgsError::NowOnStop => "stop ya la para: no admite --now".to_owned(),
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
        Some(Reason::Protected) => "es una unidad protegida o la necesita una protegida",
        Some(Reason::Io) | None => "error de lectura o escritura",
        Some(
            Reason::X11Required
            | Reason::ShellExec
            | Reason::FlatpakId
            | Reason::ForbiddenPath
            | Reason::NotOffered
            | Reason::Exists
            | Reason::NotAppimage
            | Reason::Type1
            | Reason::WrongArch
            | Reason::PayloadUnsupported
            | Reason::BadSignature
            | Reason::ReviewNeeded
            | Reason::Detected
            | Reason::NoUpdate
            | Reason::DownloadFailed
            | Reason::Mismatch
            | Reason::Appimage,
        ) => "el destino no admite este cambio",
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

pub fn status_header(version: &str, mode: Mode, running: bool, profiles: Option<u32>) -> String {
    let mode = match mode {
        Mode::Observe => "solo lectura",
        Mode::Manage => "con cambios",
        Mode::Enforce => "con bloqueo",
        Mode::Disabled => "desactivado",
    };
    let service = if running {
        "servicio activo"
    } else {
        "servicio parado, lectura directa"
    };
    let profiles = match profiles {
        None | Some(0) => String::new(),
        Some(1) => " · 1 perfil".to_owned(),
        Some(n) => format!(" · {n} perfiles"),
    };
    format!("Calisto {version} · {mode} · {service}{profiles}")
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
        ActionKind::UnitDisable => "Desactivar",
        ActionKind::UnitMask => "Enmascarar",
        ActionKind::UnitStop => "Parar",
        ActionKind::ProfileCreate => "Crear perfil",
        ActionKind::ProfileSet => "Ajuste de perfil",
        ActionKind::ProfilePath => "Carpeta de perfil",
        ActionKind::ProfilePortal => "Portal de perfil",
        ActionKind::ProfileBus => "Bus de perfil",
        ActionKind::ProfileRemove => "Quitar perfil",
        ActionKind::Panic => "Pánico",
        ActionKind::AppimageInstall => "Instalar AppImage",
        ActionKind::AppimageUpdate => "Actualizar AppImage",
        ActionKind::AppimageRollback => "Volver a la versión anterior",
        ActionKind::AppimageRemove => "Quitar AppImage",
        ActionKind::AppimageKeyAccept => "Aceptar firma",
        ActionKind::AppimageKeyReject => "Rechazar firma",
        ActionKind::AppimageCancel => "Cancelar AppImage",
        ActionKind::AppimageDismiss => "Descartar fallo",
        ActionKind::HandedWithdraw => "Retirar entregados",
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

// ---- network rules: `calisto net`, `block`, `panic` ----

pub const LABEL_BLOCKS: &str = "Bloqueos";
pub const NET_DOWN: &str =
    "calistod no está en marcha: no hay ningún bloqueo activo. Tus reglas vuelven cuando arranque.";
pub const NET_NEED_SESSION: &str =
    "calisto-session no está en marcha: no puedo saber qué bloqueos hay. Arráncalo con:";
pub const NET_OLD_SERVICE: &str = "El servicio no conoce los bloqueos de red (protocolo 6).";
pub const NET_DISABLED: &str = "Calisto está desactivado: no hay ningún bloqueo activo. Para volver a activarlo, borra este archivo y reinicia el servicio:";
pub const NET_PAUSED: &str = "Los bloqueos están en pausa: calistod no arrancó bien varias veces seguidas y no aplica ninguna regla. Para volver a aplicarlas:\n\n  calisto net resume";
pub const NET_BAD_FILE: &str = "El archivo de reglas no se pudo leer y se guardó aparte: las reglas de antes no se aplican; las añadidas desde entonces, sí.";
pub const NET_REMOVE_DISABLED: &str =
    "sudo rm /etc/calisto/disabled && sudo systemctl restart calistod";
pub const NET_NONE: &str = "No hay ningún bloqueo.";
pub const NET_NEVER: &str = "Nunca se bloquean: lo que no sale del equipo, el DNS, el DHCP y {n} servicios protegidos (calisto net protected).";
pub const NET_IF_WRONG: &str =
    "Si algo va mal: sudo systemctl stop calistod quita todos los bloqueos al momento.";
pub const NET_PENDING_MARK: &str = "sin confirmar";
/// A name rule whose address sets are empty.
pub const NET_IDLE_MARK: &str = "todavía no corta nada: Calisto busca sus direcciones";
pub const NET_HITS_HEADER: &str = "intentos hoy";
pub const NET_UNDONE_HEADER: &str = "Deshechos hace poco:";
pub const NET_WHOLE_NETWORK: &str = "toda su red";
pub const NET_KEEP_ELSEWHERE: &str = "Un bloqueo solo se mantiene desde donde se hizo: responde «s» a la pregunta de «calisto net block», o pulsa Mantener en Barita o en el aviso «Bloqueo sin confirmar». «calisto net revert» sí lo deshace desde aquí.";
pub const NET_NOTHING_PENDING: &str = "No hay ningún bloqueo esperando confirmación.";
pub const NET_BAD_RULE_ID: &str =
    "el id de una regla es una n y un número (n1, n2…); míralo con «calisto net»";
pub const NET_WINDOW_ENDED: &str = "El plazo ya había terminado: el bloqueo se deshizo solo.";
pub const NET_NEEDS_SERVICE: &str =
    "las órdenes de bloqueo necesitan calisto-session y calistod en marcha";
pub const NET_PROTECTED_HEAD: &str = "Calisto nunca bloquea la red de estos servicios (el sistema se quedaría sin red, sin sesión o sin forma de deshacerlo):";
pub const NET_PROTECTED_TAIL: &str = "Tampoco bloquea, para ninguna aplicación: el propio equipo (loopback), el DNS (puertos 53 y 853) ni el DHCP (67, 68, 546 y 547). La red local sí se puede bloquear.\nTampoco bloquea el programa desde el que lanzas la orden.";

/// Units no rule may name, as `calisto net protected` lists them (DESIGN §8 plus the link daemons).
pub const PROTECTED_UNITS: [(&str, &str); 23] = [
    ("greetd.service", "pantalla de inicio de sesión"),
    ("systemd-logind.service", "sesiones"),
    ("dbus.service", "bus del sistema"),
    ("dbus-broker.service", "bus del sistema"),
    ("polkit.service", "permisos de administración"),
    ("NetworkManager.service", "red"),
    ("systemd-resolved.service", "DNS"),
    ("systemd-journald.service", "registro del sistema"),
    ("niri.service", "escritorio"),
    ("celestina.service", "Celestina"),
    ("calistod.service", "Calisto"),
    ("calisto-session.service", "Calisto"),
    ("systemd-udevd.service", "dispositivos"),
    ("systemd-user-sessions.service", "inicio de sesión"),
    ("getty@tty1.service", "consola de texto"),
    ("polkit-agent-helper.socket", "permisos de administración"),
    ("wpa_supplicant.service", "Wi-Fi"),
    ("iwd.service", "Wi-Fi"),
    ("systemd-networkd.service", "red"),
    ("systemd-timesyncd.service", "hora"),
    ("chronyd.service", "hora"),
    ("dhcpcd.service", "DHCP"),
    ("ModemManager.service", "módem"),
];

pub fn net_never() -> String {
    NET_NEVER.replace("{n}", &(PROTECTED_UNITS.len() + 1).to_string())
}

pub fn net_blocks_header(count: usize) -> String {
    format!("{LABEL_BLOCKS} ({count})")
}

pub fn net_dest(dest: Option<&calisto_proto::RuleDest>) -> String {
    use calisto_proto::RuleDest;
    match dest {
        None => NET_WHOLE_NETWORK.to_owned(),
        Some(RuleDest::Name(d)) if d.subdomains => format!("{} y subdominios", d.name),
        Some(RuleDest::Name(d)) => d.name.clone(),
        Some(RuleDest::Addr(d)) => d.addr.clone(),
    }
}

pub fn net_undone_row(name: &str, dest: &str, why: calisto_proto::RevertWhy) -> String {
    let why = match why {
        calisto_proto::RevertWhy::Timeout => "no lo mantuviste",
        calisto_proto::RevertWhy::Reverted => "lo deshiciste",
    };
    format!("  {name} · {dest} ({why})")
}

pub fn net_down_reason(reason: &str) -> String {
    format!("Los bloqueos no están disponibles: {reason}")
}

pub fn status_blocks(rules: usize, pending: bool) -> String {
    let base = match rules {
        0 => "ninguno".to_owned(),
        1 => "1 regla".to_owned(),
        n => format!("{n} reglas"),
    };
    if pending {
        format!("{base} · hay un cambio sin confirmar")
    } else {
        base
    }
}

pub const STATUS_BLOCKS_DOWN: &str = "sin bloqueos activos (calistod parado)";
pub const STATUS_BLOCKS_PAUSED: &str = "en pausa (calisto net resume)";
pub const STATUS_BLOCKS_OLD: &str = "no disponible con este servicio";

pub const MARK_BLOCKED: &str = "bloqueado";
pub const MARK_NO_NETWORK: &str = "sin red";

/// What the person is told a rule will cut.
pub fn block_will_cut(name: &str, dest: Option<&calisto_proto::RuleDest>) -> String {
    match dest {
        None => format!("{name} no podrá conectarse a nada fuera de este equipo."),
        Some(_) => format!("{name} no podrá conectarse a {}.", net_dest(dest)),
    }
}

pub fn block_applied(secs: u64) -> String {
    format!("Aplicado. Se deshace solo en {secs} s si no lo mantienes.")
}

pub fn block_resolved(addresses: u32) -> String {
    match addresses {
        0 => "Por nombre; todavía sin direcciones: no corta nada hasta que Calisto las averigüe."
            .to_owned(),
        1 => "Por nombre; hoy 1 dirección.".to_owned(),
        n => format!("Por nombre; hoy {n} direcciones."),
    }
}

pub fn keep_prompt(secs: u64) -> String {
    format!("¿Mantenerlo? [s/N] ({secs} s) ")
}

pub fn block_kept(rule: &str) -> String {
    format!("Mantenido: regla {rule}.")
}

pub fn block_undone(
    name: &str,
    dest: Option<&calisto_proto::RuleDest>,
    answer: crate::views::net::Answer,
    window: u64,
) -> String {
    use crate::views::net::Answer;
    let back = match dest {
        None => format!("{name} vuelve a tener red."),
        Some(_) => format!("{name} vuelve a conectarse a {}.", net_dest(dest)),
    };
    match answer {
        Answer::Undo => format!("Lo has deshecho. {back}"),
        Answer::NoTerminal => {
            format!("Deshecho: no hay terminal donde preguntarte si lo mantienes. {back}")
        }
        Answer::Expired | Answer::Keep => {
            format!("Deshecho: no lo mantuviste en {window} s. {back}")
        }
    }
}

pub fn rule_removed(id: &str) -> String {
    format!("Quitado: regla {id}.")
}

pub fn pending_reverted(id: &str) -> String {
    format!("Deshecho: regla {id} quitada.")
}

pub const RESUMED: &str = "Bloqueos reanudados.";

pub fn resume_applied(secs: u64) -> String {
    format!("Reglas aplicadas otra vez. Vuelven a la pausa en {secs} s si no las mantienes.")
}

pub const RESUME_UNDONE: &str =
    "Siguen en pausa: no lo mantuviste. Para intentarlo otra vez: calisto net resume";
pub const NET_RESUME_PENDING: &str = "Hay una reanudación esperando confirmación: se confirma en la pregunta de «calisto net resume», en Barita o en el aviso, y vuelve sola a la pausa si nadie la mantiene.";

/// Spanish text of a `refused` reason; `None` for a reason this version does not know.
pub fn net_refusal(reason: &str, name: &str, dest: &str) -> Option<String> {
    Some(match reason {
        "protected" => {
            format!("{name} está protegido: sin él te quedarías sin red. Calisto nunca lo bloquea.")
        }
        "self" => format!(
            "{name} es el programa desde el que lanzas esta orden: bloquearlo te dejaría sin forma de deshacerlo."
        ),
        "unblockable_kind" => format!(
            "{name} no se puede bloquear: comparte su grupo con otros programas. Ábrela desde el lanzador de Celestina."
        ),
        "never_destination" => format!(
            "{dest} no se bloquea: es el propio equipo, el DNS o el DHCP, y sin ellos nada funcionaría."
        ),
        "bad_name" => {
            format!("«{dest}» no es un nombre ni una dirección que Calisto pueda bloquear.")
        }
        "limit" => {
            "Ya hay demasiadas reglas: quita alguna con «calisto net unblock ID».".to_owned()
        }
        "duplicate" => format!("Esa regla ya existe para {name}: míralo con «calisto net»."),
        _ => return None,
    })
}

pub fn not_blockable(why: Option<calisto_proto::BlockWhy>, name: &str) -> String {
    match why {
        Some(calisto_proto::BlockWhy::Protected) => net_refusal("protected", name, ""),
        _ => net_refusal("unblockable_kind", name, ""),
    }
    .unwrap_or_default()
}

pub const NET_BUSY: &str = "Hay otro cambio esperando confirmación: mantenlo o deshazlo (calisto net revert) y vuelve a intentarlo.";
pub const NET_UNAUTHORIZED: &str = "No se autorizó el cambio: la contraseña no se dio, no hay agente de polkit o la orden no es de esta conexión.";
pub const NET_CALISTOD_DOWN: &str =
    "calistod no está en marcha: no se puede cambiar ningún bloqueo.";

pub fn net_failed(why: &str) -> String {
    format!("el cambio de red falló: {why}")
}

// ---- panic ----

pub const PANIC_ASK: &str = "\nQuitar también los bloqueos de red necesita tu contraseña. Si la cancelas, los bloqueos siguen.";
pub const PANIC_NEEDS_ROOT: &str =
    "\nLos bloqueos de red siguen puestos: quitarlos necesita ser root. Corre estas dos órdenes:";
pub const PANIC_CMD_STOP: &str = "sudo systemctl stop calistod";
pub const PANIC_CMD_DISABLE: &str = "sudo install -D -m 0644 /dev/null /etc/calisto/disabled";
pub const PANIC_NO_CALISTOD: &str =
    "calistod no está instalado: no hay bloqueos de red que quitar.";
pub const PANIC_STOPPED: &str =
    "calistod parado: la tabla de bloqueos murió con él y no queda ningún bloqueo.";
pub const PANIC_MARKED: &str = "Escrito /etc/calisto/disabled: calistod no aplicará reglas al arrancar y Calisto no hará cambios (tampoco en los perfiles) hasta que lo quites.";
pub const PANIC_UNDO: &str = "Para volver: calisto panic --off (pide tu contraseña).";
pub const PANIC_ASK_OFF: &str = "\nVolver a poner los bloqueos de red necesita tu contraseña. Si la cancelas, las aplicaciones aisladas ya han vuelto, pero los bloqueos siguen quitados.";
pub const PANIC_CMD_CLEAR: &str = "sudo rm -f /etc/calisto/disabled /etc/calisto/panic-left-off";
pub const PANIC_CMD_START: &str = "sudo systemctl restart calistod";
pub const PANIC_CLEARED: &str = "Quitado /etc/calisto/disabled: Calisto vuelve a hacer cambios.";
pub const PANIC_STARTED: &str = "calistod en marcha: tus bloqueos de red vuelven a aplicarse.";
pub const PANIC_LEFT_OFF: &str = "calistod sigue parado, como estaba antes del pánico.";
pub const PANIC_OFF_ROOT_DRY: &str = "Prueba hecha: se quitaría /etc/calisto/disabled y se arrancaría calistod. No se ha cambiado nada.";
pub const PANIC_OFF_ROOT_DRY_LEFT_OFF: &str = "Prueba hecha: se quitaría /etc/calisto/disabled; calistod seguiría parado, como estaba antes del pánico. No se ha cambiado nada.";

pub fn panic_clear_failed(why: &str) -> String {
    format!("no se pudo quitar /etc/calisto/disabled: {why}; prueba: {PANIC_CMD_CLEAR}")
}

pub fn panic_start_failed(why: &str) -> String {
    format!("no se pudo arrancar calistod ({why}); prueba: {PANIC_CMD_START}")
}

pub fn panic_mark_failed(why: &str) -> String {
    format!("no se pudo escribir /etc/calisto/disabled: {why}")
}

pub fn panic_stop_failed(why: &str) -> String {
    format!("no se pudo parar calistod ({why}); prueba: {PANIC_CMD_STOP}")
}
pub const PANIC_ROOT_DRY: &str = "Prueba hecha: se escribiría /etc/calisto/disabled y se pararía calistod. No se ha cambiado nada.";
pub const PANIC_NETWORK_STILL_OFF: &str = "\nLas aplicaciones aisladas ya han vuelto. La red sigue sin los bloqueos y Calisto no hace cambios: /etc/calisto/disabled está puesto. Para terminar, corre:";
pub const PANIC_NO_PERSON: &str = "No está claro qué usuario pidió esto (SUDO_UID falta o no vale): sus aplicaciones aisladas no se han tocado. Corre como ese usuario calisto panic, sin sudo.";
pub const PANIC_PARTIAL: &str = "panic no terminó: queda por hacer lo que se dice arriba";

/// `home` names the flag's default place, where it goes without the service: `sudo` hides an `XDG_STATE_HOME` of the person's own.
pub fn panic_apps_done(on: bool, name: &str, home: &str) -> String {
    if on {
        format!(
            "Las aplicaciones aisladas de {name} arrancan ahora sin perfil (marca en {home}/.local/state/calisto/panic). Para volver: calisto panic --off"
        )
    } else {
        format!(
            "Las aplicaciones de {name} con perfil vuelven a arrancar aisladas (quitada la marca {home}/.local/state/calisto/panic)."
        )
    }
}

pub fn panic_apps_dry(on: bool, name: &str) -> String {
    let what = if on { "sin perfil" } else { "aisladas" };
    format!("Prueba hecha: las aplicaciones de {name} con perfil arrancarían {what}.")
}

pub fn panic_apps_failed(why: &str) -> String {
    format!("Las aplicaciones aisladas siguen igual ({why}). Corre calisto panic, sin sudo.")
}

// ---------------------------------------------------------------- unit actions (F6)

pub const CONFIRM_PROMPT: &str = "¿Seguir? Escribe «s» para confirmar: ";
pub const NOT_CONFIRMED: &str = "No se ha cambiado nada.";
pub const DRY_RUN_NOTE: &str = "(Prueba: no se ha cambiado nada.)";
pub const ALREADY_SO: &str = "Ya estaba así: no hay nada que cambiar.";
pub const NOTHING_DEPENDS: &str = "Nada más depende de ella.";
pub const DENIED: &str = "No autorizado: polkit no dejó hacer el cambio. Nada ha cambiado.";
pub const NO_AGENT: &str = "Nadie pidió la contraseña: no hay ningún programa que pida contraseñas ahora mismo, así que systemd no pudo preguntarte. Nada ha cambiado.";
pub const BY_HAND: &str = "Lo mismo a mano:";
pub const STOPPING: &str =
    "Aviso: la parada sigue en curso; Calisto anotó cómo volver a arrancarla.";
/// Before the `ln -s` lines of the links a disable removed.
pub const LINKS_TO_REMAKE: &str = "Enlaces que quitó el cambio; crea a mano los que no volvieron:";
pub const INSTALL_DIFFERS: &str =
    "Aviso: systemd volvió a crear enlaces distintos de los que había; revisa con systemctl.";
pub const NO_CONFIG: &str = "no se encuentra el archivo de configuración ni su directorio";

pub fn unit_header(unit: &str, description: &str, scope: calisto_proto::Scope) -> String {
    let place = match scope {
        calisto_proto::Scope::System => "del sistema",
        calisto_proto::Scope::User => "de usuario",
    };
    if description.is_empty() {
        format!("{unit} · {place}")
    } else {
        format!("{unit} · {description} · {place}")
    }
}

/// The words of `systemctl is-enabled`, as the person reads them.
pub fn enabled_es(word: &str) -> &str {
    match word {
        "enabled" => "activada",
        "enabled-runtime" => "activada hasta reiniciar",
        "disabled" => "desactivada",
        "static" => "estática",
        "indirect" => "indirecta",
        "masked" => "enmascarada",
        "masked-runtime" => "enmascarada hasta reiniciar",
        "generated" => "generada",
        "alias" => "alias",
        "linked" => "enlazada",
        other => other,
    }
}

pub fn plan_heading(op: calisto_proto::UnitOp) -> &'static str {
    use calisto_proto::UnitOp;
    match op {
        UnitOp::Disable => "Se desactiva:",
        UnitOp::Mask => "Se enmascara:",
        UnitOp::Stop => "Se para ahora:",
    }
}

pub const TRIGGER_NOTE: &str = "la vuelve a arrancar cuando alguien la usa";

/// `a, b y 3 más`.
pub fn unit_list(names: &[String], more: u32) -> String {
    let mut text = names.join(", ");
    if more > 0 {
        let _ = write!(text, " y {more} más");
    }
    text
}

pub fn also_stops(list: &str) -> String {
    format!("Se paran con ella: {list}.")
}

pub fn cannot_start(list: &str) -> String {
    format!("No podrán arrancar: {list}.")
}

pub fn wanted_by(list: &str) -> String {
    format!("La pedían al arrancar, y ya no la tendrán: {list}.")
}

pub fn comes_back(list: &str) -> String {
    format!("Ojo: {list} la volverá a arrancar si alguien la usa (no entra en este cambio).")
}

pub fn left_out(unit: &str, by: &[String]) -> String {
    if by.is_empty() {
        format!("No se toca {unit}: no se pudo comprobar qué la necesita.")
    } else {
        format!(
            "No se toca {unit}: está protegida (la necesitan {}).",
            by.join(", ")
        )
    }
}

/// `a, b y c`, for a sentence.
fn spoken(items: &[String]) -> String {
    match items.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} y {last}", rest.join(", ")),
        Some((last, _)) => last.clone(),
        None => String::new(),
    }
}

pub fn protected_refusal(unit: &str, by: &[String]) -> String {
    let others: Vec<String> = by.iter().filter(|name| *name != unit).cloned().collect();
    if others.is_empty() {
        format!("No: {unit} está protegida.\nCalisto nunca actúa sobre ella.")
    } else {
        format!(
            "No: {unit} está protegida.\nLa necesitan {}; tocarla las dejaría sin lo que usan. Calisto no la toca.",
            spoken(&others)
        )
    }
}

pub fn refusal(reason: Option<calisto_proto::Reason>, unit: &str, by: &[String]) -> String {
    use calisto_proto::Reason;
    match reason {
        Some(Reason::Protected) => protected_refusal(unit, by),
        Some(Reason::InvalidTarget) => format!(
            "No: {unit} no admite esa acción tal como está ahora (por ejemplo, una unidad estática no se desactiva)."
        ),
        Some(Reason::Disabled) => {
            "No: las acciones están desactivadas en la configuración de Calisto.".to_owned()
        }
        Some(Reason::TooLarge) => {
            format!(
                "No: {unit} tiene tantas dependientes que no se pudo comprobar la regla de protección."
            )
        }
        Some(Reason::ChangedSince) => {
            format!("No: {unit} cambió mientras se preparaba. Vuelve a intentarlo.")
        }
        Some(Reason::Bus) => "No: no se pudo hablar con systemd.".to_owned(),
        // The AUR, scan and profile reasons never come back for a unit action.
        Some(
            Reason::Io
            | Reason::Changed
            | Reason::TypedMismatch
            | Reason::NotPending
            | Reason::Busy
            | Reason::X11Required
            | Reason::ShellExec
            | Reason::FlatpakId
            | Reason::ForbiddenPath
            | Reason::NotOffered
            | Reason::Exists
            | Reason::NotAppimage
            | Reason::Type1
            | Reason::WrongArch
            | Reason::PayloadUnsupported
            | Reason::BadSignature
            | Reason::ReviewNeeded
            | Reason::Detected
            | Reason::NoUpdate
            | Reason::DownloadFailed
            | Reason::Mismatch
            | Reason::Appimage,
        )
        | None => "No: error de lectura o escritura en el diario.".to_owned(),
    }
}

pub fn failed(reason: Option<calisto_proto::Reason>) -> String {
    let word = match reason {
        Some(calisto_proto::Reason::Bus) => "bus",
        Some(calisto_proto::Reason::Io) => "io",
        Some(_) | None => "otro",
    };
    format!(
        "No se pudo ({word}): systemd rechazó el cambio. Calisto deshizo lo que alcanzó a hacer."
    )
}

pub fn partly_done(id: &str) -> String {
    format!("Quedó hecha una parte del cambio. Para deshacerla: calisto undo {id}")
}

pub fn failed_partly(reason: Option<calisto_proto::Reason>) -> String {
    let word = match reason {
        Some(calisto_proto::Reason::Bus) => "bus",
        Some(calisto_proto::Reason::Io) => "io",
        Some(_) | None => "otro",
    };
    format!("No se pudo del todo ({word}): systemd rechazó una parte del cambio.")
}

pub fn done_undo(id: &str) -> String {
    format!("Hecho. Para deshacerlo: calisto undo {id}")
}

pub fn undo_failed(
    id: &str,
    status: calisto_proto::ResultStatus,
    reason: Option<calisto_proto::Reason>,
) -> String {
    use calisto_proto::ResultStatus;
    match status {
        ResultStatus::Denied => format!("No se pudo deshacer {id}: {DENIED}"),
        ResultStatus::NoAgent => format!("No se pudo deshacer {id}: {NO_AGENT}"),
        ResultStatus::Failed if reason == Some(calisto_proto::Reason::Bus) => {
            format!("No se pudo deshacer {id}: systemd rechazó el cambio.")
        }
        _ => undo_refused(id, reason),
    }
}

pub fn already_undone(id: &str) -> String {
    format!("{id} ya estaba como antes: no hay nada que deshacer.")
}

pub fn print_head(id: &str, what: &str) -> String {
    format!("# {id} · {what}\n# Lo mismo a mano, sin Calisto:")
}

pub fn withdrawal_kept(id: &str) -> String {
    format!(
        "No se pudo deshacer {id}: retirar entregados no se deshace. Vuelve a entregar el archivo desde la aplicación."
    )
}

pub fn print_refused(id: &str) -> String {
    format!("{id} no es un cambio de unidades aplicado y que se pueda deshacer")
}

/// The second line under a unit changed with Calisto.
pub fn changed_mark(kind: calisto_proto::ActionKind) -> &'static str {
    use calisto_proto::ActionKind;
    match kind {
        ActionKind::UnitMask => "enmascarada con Calisto",
        ActionKind::UnitStop => "parada con Calisto",
        _ => "desactivada con Calisto",
    }
}

pub fn protected_mark(named: bool, by: &[String], more: u32) -> String {
    if named {
        "protegida: Calisto nunca actuará sobre ella".to_owned()
    } else {
        format!("protegida: la necesitan {}", unit_list(by, more))
    }
}

/// A journal entry's unit as the person reads it: no scope word for the system.
pub fn journal_unit(key: &str) -> String {
    match key.split_once(':') {
        Some(("system", unit)) => unit.to_owned(),
        Some(("user", unit)) => format!("{unit} (usuario)"),
        _ => key.to_owned(),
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
            if i > 0 && (digits.len() - i).is_multiple_of(3) {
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

    pub fn restore_intro(name: &str, signature: &str, dest: &str) -> String {
        format!(
            "Archivo: {name}\nClamAV reconoce en él «{signature}».\nVuelve con los mismos bytes a {dest}.\n"
        )
    }

    /// Barita section 5.
    pub fn restore_busy(name: &str) -> String {
        format!(
            "Ya hay otro archivo llamado {name} ahí. Calisto no lo pisa: este vuelve con otro nombre.\n"
        )
    }

    pub fn restore_prompt(name: &str) -> String {
        format!("Para devolverlo, escribe el nombre del archivo ({name}): ")
    }

    pub fn not_restored(name: &str) -> String {
        format!("No se ha devuelto nada: había que escribir el nombre del archivo, {name}.")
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
            // `protected` and the profile reasons never come back for these actions.
            Some(
                Reason::Bus
                | Reason::Io
                | Reason::Protected
                | Reason::X11Required
                | Reason::ShellExec
                | Reason::FlatpakId
                | Reason::ForbiddenPath
                | Reason::NotOffered
                | Reason::Exists
                | Reason::NotAppimage
                | Reason::Type1
                | Reason::WrongArch
                | Reason::PayloadUnsupported
                | Reason::BadSignature
                | Reason::ReviewNeeded
                | Reason::Detected
                | Reason::NoUpdate
                | Reason::DownloadFailed
                | Reason::Mismatch
                | Reason::Appimage,
            )
            | None => "error de lectura o escritura",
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

/// Words of `calisto perfil` and `calisto panic`.
pub mod profiles {
    use calisto_proto::{PathMode, PortalKey, ProfileBusPolicy, Reason, X11Rule};

    pub const NEEDS_SERVICE: &str = "perfil necesita el servicio en marcha";
    pub const JSON_NEEDS_YES: &str = "--json no pregunta: añade --yes, o --dry-run para probar";
    pub const EMPTY: &str =
        "No hay perfiles. Para aislar una aplicación: calisto perfil crear NOMBRE";
    pub const HEAD_LIST: [&str; 4] = ["Perfil", "Aplicación", "Red", "Estado"];
    pub const NETWORK_NONE: &str = "no";
    pub const NETWORK_YES: &str = "sí";
    pub const STATE_OK: &str = "-";
    pub const STATE_HAND_EDITED: &str = "editado a mano";
    pub const SEGMENT_SEPARATOR: &str = " · ";

    pub const CREATE_HEADING: &str = "Se crea:";
    pub const CREATE_SUMMARY: &str = "sin red, sin GPU, sin sonido, sin tus archivos";
    pub const CREATE_MENU: &str = "la entrada del menú, aislada";
    pub const CREATE_HIDES: &str = "oculta la del sistema";
    pub const CREATE_HIDES_OWN: &str = "sustituye la tuya; al quitar el perfil vuelve";
    pub const CREATE_HOME: &str = "su casa propia";
    pub const CREATE_PORTALS: &str = "Portales: elegir archivos, notificaciones.";
    pub const CONFIRM: &str = "¿Seguir? Escribe «s» para confirmar: ";
    pub const CANCELLED: &str = "No se ha cambiado nada.";
    pub const DRY_RUN_DONE: &str = "Prueba hecha: no se ha cambiado nada.";
    pub const X11_UNKNOWN: &str = "calisto-session no dice si puede darle uno propio: es anterior a la versión 0.12 o aún no está listo. Reinícialo: systemctl --user restart calisto-session";
    pub const X11_SECOND_LINE: &str = "Falta «xwayland-satellite», que le daría uno propio. Instálalo y vuelve a intentarlo. Calisto no le da el X11 de tu sesión.";

    pub const ALREADY: &str = "Ya estaba así: no se ha cambiado nada.";
    pub const REMOVE_HEADING: &str = "Se borra:";

    pub const VIEW_NETWORK: &str = "Red";
    pub const VIEW_WINDOWS: &str = "Ventanas";
    pub const VIEW_SOUND: &str = "Sonido";
    pub const VIEW_GPU: &str = "Gráfica (GPU)";
    pub const VIEW_FILES: &str = "Archivos";
    pub const VIEW_PORTALS: &str = "Portales";
    pub const VIEW_BUS: &str = "Bus";
    pub const VIEW_NETWORK_NO: &str = "no (su propia red, vacía)";
    pub const VIEW_WINDOWS_WAYLAND: &str = "Wayland restringida";
    pub const VIEW_WINDOWS_X11: &str = "X11 propio · solo para ella";
    pub const VIEW_SOUND_YES: &str = "sí · también puede usar el micrófono";
    /// The box gets the render nodes only, whatever their number on this machine.
    pub const VIEW_GPU_DEVICE: &str = "solo el nodo de render (/dev/dri/renderD*)";
    pub const VIEW_NONE: &str = "ninguno";
    pub const VIEW_OWN_HOME: &str = "su casa propia";
    pub const VIEW_LABEL_WIDTH: usize = 16;

    pub const HANDED_NONE: &str = "  ninguno";
    pub const HANDED_FILE: &str = "archivo";
    pub const HANDED_FOLDER: &str = "carpeta";
    pub const HANDED_MISSING: &str = "ya no existe";
    pub const HANDED_SILENT: &str =
        "Entregados: el portal de documentos no responde; no se pueden ver ahora.";
    pub const HANDED_OLD: &str = "Entregados: calisto-session es anterior a la versión 0.11; reinícialo: systemctl --user restart calisto-session";
    pub const HANDED_UNREAD: &str = "Entregados: no se pudieron leer.";
    pub const WITHDRAW_NO_UNDO: &str =
        "No se puede deshacer: para devolver el acceso, elige el archivo otra vez desde la app.";
    pub const WITHDRAWN: &str = "Hecho.";
    pub const WITHDRAW_STILL_OPEN: &str = "Si lo tiene abierto ahora, lo conserva hasta cerrarlo.";
    pub const WITHDRAW_PARTIAL: &str = "No se retiró todo. Sí se retiró:";
    pub const WITHDRAW_UNCONFIRMED: &str = "No se pudo confirmar que se retirara nada.";

    pub fn handed_heading(count: usize) -> String {
        format!("Entregados ({count})")
    }

    pub fn handed_more(more: u32) -> String {
        format!("  … y {more} más")
    }

    pub fn withdraw_heading(name: &str) -> String {
        format!("Se retira a {name}:")
    }

    pub fn nothing_handed(name: &str) -> String {
        format!("«{name}» no tiene archivos entregados: no se ha cambiado nada.")
    }

    pub fn not_handed(name: &str, path: &str, cut: bool) -> String {
        let rest = if cut {
            "La lista está cortada; para retirarlo todo: --todo".to_owned()
        } else {
            format!("Mira la lista: calisto perfil ver {name}")
        };
        format!("«{name}» no tiene entregado «{path}»: no se ha cambiado nada. {rest}")
    }

    pub fn withdraw_needs_service() -> String {
        format!(
            "calisto-session no está en marcha; arráncalo: {}",
            super::START_SESSION
        )
    }

    pub fn look_again(name: &str) -> String {
        format!("Vuelve a mirar: calisto perfil ver {name}")
    }

    pub const EDIT_VALID: &str = "Guardado. El perfil es válido.";
    pub const EDIT_AGAIN: &str = "¿Volver a editar? [S/n] ";
    pub const EDIT_LEFT_INVALID: &str =
        "El perfil se queda como está y no arrancará hasta que lo corrijas.";

    pub const PANIC_ON: &str = "Modo pánico puesto. Desde ahora todas las aplicaciones aisladas arrancan sin perfil.\nLos perfiles siguen guardados. Para volver: calisto panic --off";
    pub const PANIC_OFF: &str =
        "Modo pánico quitado. Las aplicaciones con perfil vuelven a arrancar aisladas.";
    pub const PANIC_ON_DRY: &str =
        "Prueba hecha: el modo pánico se pondría. No se ha cambiado nada.";
    pub const PANIC_OFF_DRY: &str =
        "Prueba hecha: el modo pánico se quitaría. No se ha cambiado nada.";
    pub const FIND_NOTHING_NOTE: &str = "Calisto no mueve ni borra estas carpetas.";

    pub fn panic_status(since: &str) -> String {
        format!("Modo pánico: las aplicaciones aisladas arrancan sin perfil (desde {since}).")
    }

    pub fn panic_failed(why: &str) -> String {
        format!("no se pudo cambiar el modo pánico: {why}")
    }

    fn x11_why(rule: &X11Rule) -> String {
        match rule {
            X11Rule::LoadsX11Only => {
                "el programa carga libX11 y ninguna biblioteca Wayland".to_owned()
            }
            X11Rule::ExecForces(word) => format!("su orden fuerza X11 con {word}"),
        }
    }

    /// `ready` is what the service says of its own X servers; `None` when it says nothing.
    pub fn x11_refusal(name: &str, rule: &X11Rule, ready: Option<bool>) -> String {
        let second = if ready.is_none() {
            X11_UNKNOWN
        } else {
            X11_SECOND_LINE
        };
        format!("No: {name} necesita X11 ({}).\n{second}", x11_why(rule))
    }

    pub fn x11_own(rule: &X11Rule) -> String {
        format!(
            "Necesita X11 ({}): tendrá un servidor X11 solo para ella, sin ver las demás ventanas.",
            x11_why(rule)
        )
    }

    pub fn chromium_warning(name: &str, sign: &str, stem: &str) -> String {
        format!(
            "Aviso: {name} lleva Chromium dentro ({sign}) y probablemente no se abrirá aislada: Chromium monta su propia caja, y la de Calisto no se lo permite.\nSi no se abre, quita el perfil: calisto perfil quitar {stem}"
        )
    }

    pub fn shell_refusal(name: &str) -> String {
        format!(
            "No: la orden de {name} es una línea de shell, y un perfil necesita un programa y sus argumentos."
        )
    }

    pub fn no_such_entry(entry: &str) -> String {
        format!("No hay ninguna aplicación visible con la entrada «{entry}».")
    }

    pub fn already_has(name: &str) -> String {
        format!("«{name}» ya tiene perfil: calisto perfil ver {name}")
    }

    pub fn no_such_profile(name: &str) -> String {
        format!("No hay ningún perfil llamado «{name}».")
    }

    pub fn create_header(stem: &str, name: &str, source: Option<&str>) -> String {
        match source {
            Some(path) => format!("{stem} · {name} · {path}"),
            None => format!("{stem} · {name}"),
        }
    }

    pub fn created(undo_id: &str, name: &str) -> String {
        format!(
            "Hecho. Para deshacerlo: calisto undo {undo_id}\nPara darle lo que necesite: calisto perfil editar {name}"
        )
    }

    pub fn removed(name: &str, undo_id: &str) -> String {
        format!(
            "Hecho. {name} vuelve a abrirse sin aislar. Para deshacerlo: calisto undo {undo_id}"
        )
    }

    pub fn remove_restores(path: &str) -> String {
        format!("Se restaura: {path} (la tuya)")
    }

    pub fn remove_keeps(home: &str) -> String {
        format!("Se queda: {home}")
    }

    pub fn view_header(
        name: &str,
        id: &str,
        entry: &str,
        created: Option<&str>,
        hand_edited: bool,
    ) -> String {
        let mut line = format!("{name} · {id} · tapa {entry}");
        if let Some(created) = created {
            line.push_str(" · ");
            line.push_str(created);
        }
        if hand_edited {
            line.push_str(" · ");
            line.push_str(STATE_HAND_EDITED);
        }
        line
    }

    /// `creado el 24 dic, 23:10`, or `creado hoy, 23:10`.
    pub fn created_at(day: &str, relative: bool, clock: &str) -> String {
        if relative {
            format!("creado {day}, {clock}")
        } else {
            format!("creado el {day}, {clock}")
        }
    }

    pub fn view_error(line: Option<u32>, text: &str, name: &str) -> String {
        let place = line.map_or_else(String::new, |n| format!(" en la línea {n}"));
        format!(
            "Error{place}: {text}\nNo arranca hasta que lo corrijas: calisto perfil editar {name}"
        )
    }

    pub fn view_failure(at: &str, reason: &str) -> String {
        format!("Último fallo: {at} · {reason}")
    }

    pub fn view_running(count: u32) -> String {
        format!("En marcha: {count}")
    }

    pub fn path_mode(mode: PathMode) -> &'static str {
        match mode {
            PathMode::Ro => "solo lectura",
            PathMode::Rw => "lectura y escritura",
        }
    }

    pub fn xdg_dir(word: &str) -> Option<&'static str> {
        Some(match word {
            "xdg-videos" => "~/Vídeos",
            "xdg-music" => "~/Música",
            "xdg-documents" => "~/Documentos",
            "xdg-download" => "~/Descargas",
            "xdg-pictures" => "~/Imágenes",
            "xdg-desktop" => "~/Escritorio",
            _ => return None,
        })
    }

    pub fn portal(key: PortalKey) -> &'static str {
        match key {
            PortalKey::FileChooser => "elegir archivos",
            PortalKey::Camera => "cámara",
            PortalKey::Screenshot => "capturas de pantalla",
            PortalKey::Screencast => "grabar la pantalla",
            PortalKey::Notifications => "notificaciones",
            PortalKey::OpenUri => "abrir enlaces",
        }
    }

    pub fn bus(name: &str, policy: ProfileBusPolicy) -> String {
        match policy {
            ProfileBusPolicy::Own => format!("dueño de {name}"),
            ProfileBusPolicy::Talk => format!("puede hablar con {name}"),
        }
    }

    pub fn running_state(count: u32) -> String {
        format!("en marcha ({count})")
    }

    pub fn error_state(line: Option<u32>) -> String {
        line.map_or_else(|| "error".to_owned(), |n| format!("error en la línea {n}"))
    }

    pub fn find_heading(name: &str) -> String {
        format!("Carpetas que parece guardar {name}:")
    }

    pub fn find_nothing(name: &str) -> String {
        format!("No se encontró ninguna carpeta de {name}.")
    }

    pub fn edit_missing(name: &str) -> String {
        format!("No hay perfil «{name}»: calisto perfil crear {name}")
    }

    pub fn edit_error(line: Option<u32>, text: &str) -> String {
        match line {
            Some(n) => format!("Error en la línea {n}: {text}"),
            None => format!("Error: {text}"),
        }
    }

    pub fn editor_failed(program: &str, why: &str) -> String {
        format!("no se pudo abrir el editor {program}: {why}")
    }

    pub fn refusal(reason: Option<Reason>) -> &'static str {
        match reason {
            Some(Reason::X11Required) => "necesita X11 y falta «xwayland-satellite»",
            Some(Reason::ShellExec) => "su orden es una línea de shell",
            Some(Reason::FlatpakId) => "ya hay una aplicación Flatpak con ese identificador",
            Some(Reason::ForbiddenPath) => "esa carpeta no se puede dar a un perfil",
            Some(Reason::NotOffered) => "eso no se ofrece",
            Some(Reason::Exists) => "el perfil o uno de sus archivos ya existe",
            Some(Reason::Disabled) => "las acciones están desactivadas",
            Some(Reason::ChangedSince) => "un archivo cambió después; no se toca nada",
            Some(Reason::InvalidTarget) => "no existe o no es válido",
            Some(Reason::TooLarge) => "el archivo es demasiado grande",
            Some(Reason::Bus) => super::NO_SESSION_BUS,
            Some(
                Reason::Io
                | Reason::Changed
                | Reason::TypedMismatch
                | Reason::NotPending
                | Reason::Protected
                | Reason::Busy
                | Reason::NotAppimage
                | Reason::Type1
                | Reason::WrongArch
                | Reason::PayloadUnsupported
                | Reason::BadSignature
                | Reason::ReviewNeeded
                | Reason::Detected
                | Reason::NoUpdate
                | Reason::DownloadFailed
                | Reason::Mismatch
                | Reason::Appimage,
            )
            | None => "error de lectura o escritura",
        }
    }

    pub fn not_done(why: &str) -> String {
        format!("No se hizo: {why}.")
    }
}

/// Words of `calisto appimage`, those of the approved preview where it has them.
pub mod appimage {
    use calisto_proto::{AppimageItem, OverviewAppimages, ProfileKey, Reason};
    use std::fmt::Write as _;

    pub const HEAD_LIST: [&str; 4] = ["AppImage", "versión", "firma", "actualización"];
    pub const EMPTY: &str =
        "No hay AppImage instalados. Para instalar uno: calisto appimage instalar RUTA";
    pub const UNSIGNED: &str = "sin firma";
    pub const UP_TO_DATE: &str = "al día";
    pub const NO_UPDATE_INFO: &str = "sin actualizaciones";
    pub const NOT_CHECKED: &str = "sin comprobar";
    pub const CHECK_FAILED: &str = "no se pudo comprobar";
    pub const INSTALLING: &str = "instalando…";
    pub const ALL_UP_TO_DATE: &str = "Todo al día.";
    pub const NEEDS_DIRS: &str = "no hay un directorio donde leer: define HOME";

    pub const PIN_NEW: &str = "  Es la primera vez: Calisto fijará esta clave.";
    pub const PIN_SAME: &str = "  Es la clave que Calisto ya fijó.";
    pub const PIN_CHANGED: &str =
        "  No es la clave que Calisto fijó: quedará esperando tu revisión.";
    pub const PIN_UNSIGNED_AFTER_SIGNED: &str =
        "  Las anteriores venían firmadas: quedará esperando tu revisión.";
    pub const SHEET_UNSIGNED: &str = "Sin firma. El archivo no trae firma, como la mayoría de los AppImage. Calisto no puede saber quién lo hizo: solo comprueba que cada descarga coincide con lo que publica su servidor.";
    pub const SHEET_ELECTRON: &str = "Es una app de Electron. Arranca con --no-sandbox: el aislamiento propio de Chromium no funciona dentro de una caja de Calisto. La caja sigue siendo la barrera: no ve tus archivos, ni tus otras ventanas, ni lo que no le des aquí.";
    pub const SHEET_NO_UPDATES: &str = "Actualizaciones: no trae información.";
    pub const SCAN_ON_INSTALL: &str = "Antivirus: se analiza al instalar.";
    pub const SCAN_STOPPED: &str = "Antivirus: sin análisis, el servicio está parado.";
    pub const SCAN_CLEAN: &str = "Antivirus: limpio.";
    pub const SCAN_NOT_DONE: &str = "Antivirus: sin análisis.";
    pub const CREATE_TREE_HEADING: &str = "Se crea:";
    pub const CREATE_PROFILE: &str = "sin red, sin GPU, sin sonido, sin tus archivos";
    pub const CREATE_MENU: &str = "la entrada del menú, aislada";
    pub const CREATE_HOME: &str = "su casa propia";
    pub const SAME_INSTALLED: &str = "Esa misma imagen ya está instalada.";

    pub const MATCHES_SIGNED: &str =
        "Coincide con lo publicado (SHA-1 del .zsync) y con la clave fijada.";
    pub const MATCHES_UNSIGNED: &str = "Coincide con lo publicado (SHA-1 del .zsync).";
    pub const DONE: &str = "Hecho.";
    pub const CANCELLED_JOB: &str = "Cancelado: no se ha cambiado nada.";
    pub const OUTCOME_UNKNOWN: &str = "No se pudo saber cómo acabó: mira calisto appimage.";

    pub const REVIEW_CHANGED: &str = "Las versiones anteriores venían firmadas con la clave que Calisto fijó. Esta viene firmada con otra. Puede ser que hayan cambiado de clave, o un archivo que no es suyo.";
    pub const REVIEW_UNSIGNED: &str = "Las versiones anteriores venían firmadas con la clave que Calisto fijó. Esta no trae firma. Puede ser un descuido de quien la publica, o un archivo que no es suyo.";
    pub const REVIEW_CHECK: &str = "Compruébalo en la web del proyecto antes de aceptar. Si aceptas, la clave nueva queda fijada y la vieja deja de valer. Si no, todo sigue como está y Calisto volverá a preguntarte con la siguiente versión.";
    pub const REVIEW_TYPING: &str = "Escribir el nombre evita aceptar sin querer. No para a un programa tuyo que ya actúe como tú.";
    pub const FINGERPRINT_PINNED: &str = "fijada   ";
    pub const FINGERPRINT_NEW: &str = "nueva    ";
    pub const FINGERPRINT_INDENT: &str = "         ";
    pub const FINGERPRINT_NONE: &str = "(sin firma)";

    pub const VIEW_SIGNATURE: &str = "Firma";
    pub const VIEW_UPDATES: &str = "Actualizaciones";
    pub const VIEW_PREVIOUS: &str = "Anterior";
    pub const VIEW_SCAN: &str = "Antivirus";
    pub const VIEW_CONTENT: &str = "Contenido";
    pub const VIEW_RUNNING: &str = "En marcha";
    pub const VIEW_NONE: &str = "ninguna";
    pub const VIEW_LABEL_WIDTH: usize = 17;

    pub const LABEL: &str = "AppImage";

    pub fn no_such(name: &str) -> String {
        format!("No hay ningún AppImage llamado «{name}».")
    }

    pub fn key_short(groups: &str) -> String {
        format!("clave … {groups}")
    }

    pub fn update_offered(version: &str) -> String {
        format!("hay {version}")
    }

    pub fn waits_review(version: &str, unsigned: bool) -> String {
        let why = if unsigned { "sin firma" } else { "otra clave" };
        format!("{version} espera revisión: {why}")
    }

    pub fn not_installed(why: &str) -> String {
        format!("no se instaló: {why}")
    }

    pub fn github(repository: &str) -> String {
        format!("GitHub · {repository}")
    }

    pub fn sheet_header(name: &str, version: Option<&str>, size: &str) -> String {
        match version {
            Some(version) => format!("{name} {version} · AppImage tipo 2 · {size}"),
            None => format!("{name} · AppImage tipo 2 · {size}"),
        }
    }

    pub fn sheet_signed(uid: &str, fingerprint: &str) -> String {
        format!("Firmado: «{uid}», huella {fingerprint}")
    }

    pub fn sheet_updates(line: &str, host: Option<&str>) -> String {
        match host {
            Some(host) => format!("Actualizaciones: {line} (desde {host})"),
            None => format!("Actualizaciones: {line}"),
        }
    }

    pub fn replaces(version: Option<&str>, older: bool) -> String {
        let installed = version.map_or_else(
            || "una versión".to_owned(),
            |version| format!("la {version}"),
        );
        if older {
            format!("Ya está instalada {installed}, más nueva: esta la sustituye.")
        } else {
            format!("Ya está instalada {installed}: esta la sustituye.")
        }
    }

    pub fn extracted(size: &str) -> String {
        format!("{size} extraídos, sin ejecutar nada")
    }

    fn grant(key: ProfileKey) -> (&'static str, &'static str) {
        match key {
            ProfileKey::Dri => ("GPU", "la GPU"),
            ProfileKey::Pulseaudio => ("sonido", "el sonido"),
            ProfileKey::Network => ("red", "la red"),
            ProfileKey::Look => ("aspecto", "el aspecto"),
            ProfileKey::X11 => ("X11", "X11"),
        }
    }

    /// `trae libGL` from a proposal's `why` (`usr/lib/x: libGL.so`, `Electron: …`).
    fn brings(why: &str) -> String {
        if why.starts_with("Electron:") {
            return "es de Electron".to_owned();
        }
        let word = why.rsplit_once(": ").map_or(why, |(_, word)| word);
        let word = word.rsplit('/').next().unwrap_or(word);
        let word = word.split_once(".so").map_or(word, |(stem, _)| stem);
        format!("trae {word}")
    }

    pub fn proposed(proposals: &[(ProfileKey, &str)]) -> String {
        let listed: Vec<String> = proposals
            .iter()
            .map(|(key, why)| format!("{} ({})", grant(*key).0, brings(why)))
            .collect();
        format!("Calisto propone (no marcado): {}.", listed.join(", "))
    }

    pub fn ask_grant(key: ProfileKey, why: &str) -> String {
        let brings = brings(why);
        let mut chars = brings.chars();
        let brings: String = chars
            .next()
            .map(|first| first.to_uppercase().chain(chars).collect())
            .unwrap_or_default();
        format!("¿Darle {}? {brings} (s/N) ", grant(key).1)
    }

    pub fn installed_done(undo_id: &str) -> String {
        format!("Hecho. Para deshacerlo: calisto undo {undo_id}")
    }

    pub fn check_offered(name: &str, version: &str) -> String {
        format!("{name}: hay {version}.")
    }

    pub fn check_review(display: &str, version: &str, name: &str, unsigned: bool) -> String {
        let what = if unsigned {
            "llega sin firma"
        } else {
            "firmada con otra clave"
        };
        format!(
            "{display}: {version} {what}, revísala en Barita o con «calisto appimage revisar {name}»."
        )
    }

    pub fn check_failed(name: &str, why: &str) -> String {
        format!("{name}: no se pudo comprobar ({why}).")
    }

    pub fn check_current(name: &str) -> String {
        format!("{name}: al día.")
    }

    pub fn check_no_info(name: &str) -> String {
        format!("{name}: no trae información de actualización.")
    }

    pub fn downloading(name: &str, version: Option<&str>, host: &str, size: &str) -> String {
        match version {
            Some(version) => format!("Descargando {name} {version} de {host} … {size}"),
            None => format!("Descargando {name} de {host} … {size}"),
        }
    }

    pub fn kept_previous(version: Option<&str>, undo_id: &str) -> String {
        let old = version.map_or_else(
            || "versión de antes".to_owned(),
            std::borrow::ToOwned::to_owned,
        );
        format!(
            "La {old} se guarda como versión anterior. Hecho. Para deshacerlo: calisto undo {undo_id}"
        )
    }

    pub fn rolls_back(name: &str, to: &str, from: &str) -> String {
        format!(
            "{name} vuelve a la {to} (se extrae de nuevo, unos segundos). La {from} queda como anterior."
        )
    }

    pub fn removes(size: &str) -> String {
        format!("Se borran su contenido extraído ({size}), su perfil y su entrada del menú.")
    }

    pub fn removes_files(versions: &[&str], files: usize) -> String {
        let listed = if versions.is_empty() {
            String::new()
        } else {
            format!(" ({})", versions.join(" y "))
        };
        if files > 1 {
            format!(
                "Sus dos archivos .AppImage{listed} van a la papelera: deshacer los saca de ahí."
            )
        } else {
            format!("Su archivo .AppImage{listed} va a la papelera: deshacer lo saca de ahí.")
        }
    }

    pub fn keeps_home(home: &str) -> String {
        format!("Su casa propia se queda: {home}")
    }

    pub fn nothing_to_review(name: &str) -> String {
        format!("{name} no tiene nada que revisar.")
    }

    pub fn review_title(name: &str, version: Option<&str>, unsigned: bool) -> String {
        let named = match version {
            Some(version) => format!("{name} {version}"),
            None => name.to_owned(),
        };
        if unsigned {
            format!("{named} llega sin firma")
        } else {
            format!("{named}: otra clave")
        }
    }

    pub fn pinned_since(date: &str) -> String {
        format!("desde el {date}")
    }

    pub fn ask_typed(name: &str) -> String {
        format!("Escribe «{name}» para aceptar: ")
    }

    pub fn accepted(name: &str, version: Option<&str>, unsigned: bool, undo_id: &str) -> String {
        let what = if unsigned {
            "aceptada sin firma"
        } else {
            "clave nueva aceptada"
        };
        let installed = version.map_or_else(String::new, |v| format!(" Instalada la {v}."));
        format!("{name}: {what}.{installed} Para deshacerlo: calisto undo {undo_id}")
    }

    pub fn view_header(item: &AppimageItem, installed: Option<&str>) -> String {
        let mut line = format!("{} · {}", item.name, item.key);
        if let Some(version) = &item.version {
            let _ = write!(line, " · AppImage {version}");
        }
        if let Some(installed) = installed {
            let _ = write!(line, " · instalado {installed}");
        }
        line
    }

    pub fn view_content(tree: &str, file: &str) -> String {
        format!("{tree} extraídos de su archivo de {file}")
    }

    pub fn status(counts: &OverviewAppimages) -> String {
        let mut parts = vec![match counts.count {
            1 => "1 instalado".to_owned(),
            n => format!("{n} instalados"),
        }];
        match counts.updates {
            0 => {}
            1 => parts.push("1 con versión nueva".to_owned()),
            n => parts.push(format!("{n} con versión nueva")),
        }
        match counts.reviews {
            0 => {}
            1 => parts.push("1 espera revisión".to_owned()),
            n => parts.push(format!("{n} esperan revisión")),
        }
        parts.join(" · ")
    }

    pub fn refusal(reason: Option<Reason>) -> &'static str {
        match reason {
            Some(Reason::NotAppimage) => "el archivo no es un AppImage",
            Some(Reason::Type1) => "es un AppImage de tipo 1, que Calisto no instala",
            Some(Reason::WrongArch) => "no es para este procesador",
            Some(Reason::PayloadUnsupported) => "Calisto no puede leer su contenido",
            Some(Reason::TooLarge) => "es demasiado grande",
            Some(Reason::BadSignature) => "su firma no es válida",
            Some(Reason::ReviewNeeded) => {
                "su firma no coincide con la fijada y queda esperando tu revisión"
            }
            Some(Reason::Detected) => "el antivirus encontró algo",
            Some(Reason::NoUpdate) => "no hay una versión más nueva",
            Some(Reason::DownloadFailed) => "la descarga falló",
            Some(Reason::Mismatch) => "el archivo no coincide con lo esperado",
            Some(Reason::X11Required) => "necesita X11 y falta «xwayland-satellite»",
            Some(Reason::ShellExec) => "su orden es una línea de shell",
            Some(Reason::FlatpakId) => "ya hay una aplicación Flatpak con ese identificador",
            Some(Reason::Exists) => "ya está instalado o uno de sus archivos ya existe",
            Some(Reason::TypedMismatch) => "el nombre escrito no es el de la aplicación",
            Some(Reason::Busy) => "hay otro trabajo de AppImage en marcha",
            Some(Reason::ChangedSince) => "un archivo cambió después; no se toca nada",
            Some(Reason::Disabled) => "las acciones están desactivadas",
            Some(Reason::InvalidTarget) => "no existe o no es válido",
            Some(Reason::NotPending) => "no hay nada esperando revisión",
            Some(Reason::Bus) => super::NO_SESSION_BUS,
            Some(
                Reason::Io
                | Reason::Changed
                | Reason::Protected
                | Reason::ForbiddenPath
                | Reason::NotOffered
                | Reason::Appimage,
            )
            | None => "error de lectura o escritura",
        }
    }

    pub const NO_PREVIOUS: &str = "no hay versión anterior";

    pub fn not_done(why: &str, detail: Option<&str>) -> String {
        match detail {
            Some(detail) => format!("No se hizo: {why} ({detail})."),
            None => format!("No se hizo: {why}."),
        }
    }
}
