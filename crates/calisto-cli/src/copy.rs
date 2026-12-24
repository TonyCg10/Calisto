//! Spanish words the command line shows: usage, errors and notices.

use std::path::Path;

use calisto_core::ConfigError;

use crate::args::ArgsError;
use crate::client::ClientError;

pub const USAGE: &str = "\
Uso: calisto [--json] [--config RUTA] [ORDEN]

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
