//! Spanish words `calisto-run` shows: the notice when a box cannot start and the terminal lines.

pub const APP_NAME: &str = "Calisto";
pub const UNPROFILED_ACTION: &str = "Abrir sin perfil esta vez";
pub const BARITA_ACTION: &str = "Ver en Barita";

/// Summary of the notice: «mpv no se abrió aislada».
#[must_use]
pub fn notice_summary(app: &str) -> String {
    format!("{app} no se abrió aislada")
}

/// Title of the warning for an X11 program opened on Wayland alone: it would show no window.
#[must_use]
pub fn wayland_only_summary(app: &str) -> String {
    format!("{app} puede no mostrar ventana")
}

pub const WAYLAND_ONLY_BODY: &str = "Parece que solo sabe usar X11 y está puesta en Wayland. Cambia «Ventanas» a «X11 propio» en su perfil.";

pub const NO_COMPOSITOR: &str = "No hay conexión con el compositor Wayland.";
pub const NO_SECURITY_CONTEXT: &str =
    "El compositor no ofrece la conexión restringida (wp_security_context_v1).";
pub const MISMATCH: &str =
    "La entrada y el perfil no coinciden: la orden no empieza por la del perfil.";
pub const NO_PROFILE: &str = "No tiene perfil de Calisto.";
pub const INHERITED: &str = "calisto-run: no se pudo leer /proc/self/fd; no se abre nada\n";
pub const PROXY_NOT_READY: &str = "El filtro del bus de sesión no arrancó a tiempo.";
pub const NO_FREE_DISPLAY: &str = "No queda ningún número de pantalla libre para su servidor X11.";
pub const X_SERVER_NOT_READY: &str = "Su servidor X11 no arrancó a tiempo.";
pub const DOCUMENTS_DOWN: &str = "El portal de documentos no responde; sin él, la aplicación no podría abrir los archivos que elijas.";
/// Only a profile with network asks for it.
pub const NO_LANDLOCK: &str = "Con red, este sistema no puede impedirle ver las ventanas X11: hace falta Linux 6.12 o posterior con Landlock. Quítale la red en su perfil para abrirla aislada.";
pub const TOO_MANY_FILES: &str = "Se le pasaron demasiados archivos de una vez.";

#[must_use]
pub fn profile_error(line: Option<u32>, text: &str) -> String {
    match line {
        Some(line) => format!("Su perfil tiene un error en la línea {line}: {text}."),
        None => format!("Su perfil tiene un error: {text}."),
    }
}

#[must_use]
pub fn missing_tool(what: &str, path: &str) -> String {
    format!("No se encontró {what} ({path}).")
}

#[must_use]
pub fn missing_program(path: &str) -> String {
    format!("No se encontró el programa {path} dentro de la caja.")
}

#[must_use]
pub fn document_refused(file: &str) -> String {
    format!("No se pudo compartir «{file}» con la aplicación.")
}

/// A folder, or anything else the document portal does not forward.
#[must_use]
pub fn not_shared(path: &str) -> String {
    format!("La aplicación no ve «{path}»: añade esa carpeta a su perfil para abrirla.")
}

/// The argument is a link that leads out of what the person can be taken to have chosen.
#[must_use]
pub fn astray(path: &str) -> String {
    format!("«{path}» es un enlace que lleva a otro sitio: abre el archivo original.")
}

#[must_use]
pub fn box_failed(detail: &str) -> String {
    format!("La caja no pudo arrancar: {detail}.")
}

#[must_use]
pub fn chromium_failed(sign: &str, name: &str) -> String {
    format!(
        "Lleva Chromium dentro ({sign}) y se cerró al arrancar: Chromium monta su propia caja, y la de Calisto no se lo permite. Para volver a su entrada normal: calisto perfil quitar {name}."
    )
}

/// An `AppImage` that ended at once inside its profile; the cause is in its own output, which Calisto does not read.
#[must_use]
pub fn appimage_failed(code: i32) -> String {
    format!(
        "Se cerró nada más arrancar dentro de su perfil (código {code}). Puede que necesite algo que el perfil no le da."
    )
}

/// Q1: an `AppImage` the antivirus found something in opens only without its profile, chosen on the notice.
#[must_use]
pub fn detected(signature: Option<&str>) -> String {
    match signature {
        Some(signature) => format!("El antivirus encontró {signature} en sus archivos."),
        None => "El antivirus encontró algo en sus archivos.".to_owned(),
    }
}

#[must_use]
pub fn host_failed(detail: &str) -> String {
    format!("No se pudo preparar la caja: {detail}.")
}

/// The terminal lines of a refusal, with the command that opens it unprofiled once.
#[must_use]
pub fn terminal_refusal(name: &str, reason: &str, command: &str) -> String {
    let mut reason = plain(reason.trim_end_matches('.'));
    let command = plain(command);
    if let Some(first) = reason.chars().next() {
        let lower: String = first.to_lowercase().collect();
        reason.replace_range(..first.len_utf8(), &lower);
    }
    format!(
        "calisto-run: no se pudo aislar {name}: {reason}.\nNo se ha abierto. Para abrirla sin perfil esta vez:\n  calisto-run --sin-perfil {name} -- {command}\n"
    )
}

/// `text` for a terminal: a file's name may carry escape sequences or line breaks.
#[must_use]
pub fn plain(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

pub const USAGE: &str = "uso: calisto-run [--sin-perfil] <perfil> -- <orden> [argumentos…]\n";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_name_cannot_drive_the_terminal() {
        let text = terminal_refusal(
            "mpv",
            &document_refused("/a\u{1b}[2J\nb"),
            "/usr/bin/mpv /a\u{9b}2J",
        );
        assert!(!text.chars().any(|c| c.is_control() && c != '\n'));
        assert_eq!(text.lines().count(), 3);
    }

    #[test]
    fn terminal_refusal_lowers_the_reason() {
        assert_eq!(
            terminal_refusal("mpv", NO_SECURITY_CONTEXT, "/usr/bin/mpv video.mkv"),
            "calisto-run: no se pudo aislar mpv: el compositor no ofrece la conexión restringida (wp_security_context_v1).\n\
             No se ha abierto. Para abrirla sin perfil esta vez:\n  calisto-run --sin-perfil mpv -- /usr/bin/mpv video.mkv\n"
        );
    }
}
