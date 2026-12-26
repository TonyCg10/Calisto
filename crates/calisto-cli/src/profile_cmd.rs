//! `calisto perfil` and `calisto panic`: ask the service, show the plan, confirm, apply.

use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use calisto_proto::{
    Action, ActionResult, CandidateItem, Message, ProfileItem, Request, ResultStatus,
};
use serde_json::Value;

use crate::client::ClientError;
use crate::copy::{self, profiles as words};
use crate::profile_edit::{self, Edited};
use crate::views::{self, RenderOptions};

/// Where things live and what time it is; tests point it at temporary directories.
pub struct Env {
    pub home: PathBuf,
    pub config_home: PathBuf,
    pub data_home: PathBuf,
    /// `$XDG_STATE_HOME/calisto`.
    pub state_dir: PathBuf,
    /// The system `XDG_DATA_DIRS`, to name the entry a profile covers.
    pub data_dirs: Vec<PathBuf>,
    pub now: SystemTime,
    /// Seconds east of UTC on the person's clock.
    pub utc_offset: i64,
}

impl Env {
    /// The person's own directories; `None` without `$HOME`.
    pub fn from_process() -> Option<Env> {
        let absolute = |name: &str| {
            std::env::var_os(name)
                .map(PathBuf::from)
                .filter(|p| p.is_absolute())
        };
        let home = absolute("HOME")?;
        let xdg = |name: &str, suffix: &str| absolute(name).unwrap_or_else(|| home.join(suffix));
        let data_dirs = std::env::var("XDG_DATA_DIRS")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| "/usr/local/share:/usr/share".to_owned())
            .split(':')
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .collect();
        Some(Env {
            config_home: xdg("XDG_CONFIG_HOME", ".config"),
            data_home: xdg("XDG_DATA_HOME", ".local/share"),
            state_dir: xdg("XDG_STATE_HOME", ".local/state").join("calisto"),
            data_dirs,
            now: SystemTime::now(),
            utc_offset: utc_offset(),
            home,
        })
    }

    fn profile_file(&self, name: &str) -> PathBuf {
        self.config_home
            .join("calisto/profiles")
            .join(format!("{name}.toml"))
    }

    fn applications(&self) -> PathBuf {
        self.data_home.join("applications")
    }

    pub fn tilde(&self, path: &Path) -> String {
        match path.strip_prefix(&self.home) {
            Ok(rest) if rest.as_os_str().is_empty() => "~".to_owned(),
            Ok(rest) => format!("~/{}", rest.display()),
            Err(_) => path.display().to_string(),
        }
    }
}

/// The local clock's offset from `date +%z` (`+0100`); UTC when it cannot be read.
fn utc_offset() -> i64 {
    let Ok(output) = Command::new("/usr/bin/date")
        .arg("+%z")
        .stdin(std::process::Stdio::null())
        .output()
    else {
        return 0;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let text = text.trim();
    let (sign, digits) = match text.split_at_checked(1) {
        Some(("+", digits)) => (1, digits),
        Some(("-", digits)) => (-1, digits),
        _ => return 0,
    };
    let number = |range: std::ops::Range<usize>| {
        digits
            .get(range)
            .and_then(|d| d.parse::<i64>().ok())
            .unwrap_or(0)
    };
    sign * (number(0..2) * 3600 + number(2..4) * 60)
}

/// Why a command stopped before it could say how it went.
#[derive(Debug)]
pub enum Stop {
    Client(ClientError),
    Say(String),
}

impl From<ClientError> for Stop {
    fn from(error: ClientError) -> Self {
        Stop::Client(error)
    }
}

impl From<io::Error> for Stop {
    fn from(error: io::Error) -> Self {
        Stop::Say(error.to_string())
    }
}

/// How a command ended once it spoke: done, or refused (already explained, exit status 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Done {
    Ok,
    Refused,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Flags {
    pub json: bool,
    pub yes: bool,
    pub dry_run: bool,
}

pub type Ask<'a> = dyn FnMut(&Request) -> Result<Message, ClientError> + 'a;

pub struct Cmd<'a> {
    /// `None` when there is no socket path at all.
    pub ask: Option<&'a mut Ask<'a>>,
    pub input: &'a mut dyn BufRead,
    pub out: &'a mut dyn Write,
    pub env: &'a Env,
    pub flags: Flags,
    pub options: &'a RenderOptions,
}

impl Cmd<'_> {
    fn say(&mut self, text: &str) -> Result<(), Stop> {
        writeln!(self.out, "{text}")?;
        Ok(())
    }

    fn send(&mut self, request: &Request) -> Result<Message, Stop> {
        let ask = self
            .ask
            .as_mut()
            .ok_or_else(|| Stop::Say(words::NEEDS_SERVICE.to_owned()))?;
        Ok(ask(request)?)
    }

    fn fetch(&mut self, area: calisto_proto::Area) -> Result<Vec<Value>, Stop> {
        match self.send(&Request::Get { area, app: None })? {
            Message::Snapshot { items, .. } => Ok(items),
            Message::Unavailable { reason, .. } => Err(Stop::Say(copy::unavailable_area(&reason))),
            Message::Error(e) => Err(ClientError::Protocol(e).into()),
            _ => Err(ClientError::BadMessage("unexpected message".to_owned()).into()),
        }
    }

    fn profiles(&mut self) -> Result<Vec<ProfileItem>, Stop> {
        Ok(views::decode(&self.fetch(calisto_proto::Area::Profiles)?))
    }

    fn print_json(&mut self, value: &impl serde::Serialize) -> Result<(), Stop> {
        let text = serde_json::to_string(value).map_err(|e| Stop::Say(e.to_string()))?;
        self.say(&text)
    }

    /// `¿Seguir? Escribe «s» para confirmar:`; `--yes` and `--dry-run` skip it.
    fn confirmed(&mut self) -> Result<bool, Stop> {
        if self.flags.yes || self.flags.dry_run {
            return Ok(true);
        }
        write!(self.out, "{}", words::CONFIRM)?;
        self.out.flush()?;
        let mut answer = String::new();
        self.input.read_line(&mut answer)?;
        if matches!(answer.trim(), "s" | "S") {
            return Ok(true);
        }
        self.say(words::CANCELLED)?;
        Ok(false)
    }

    fn check_json_asks_nothing(&self) -> Result<(), Stop> {
        let asks = !self.flags.yes && !self.flags.dry_run;
        if self.flags.json && asks {
            return Err(Stop::Say(words::JSON_NEEDS_YES.to_owned()));
        }
        Ok(())
    }

    /// Applies one action and prints how it went; `success` is the text for a real change.
    fn apply(
        &mut self,
        action: Action,
        success: impl FnOnce(&str) -> String,
    ) -> Result<Done, Stop> {
        let request = Request::Act {
            dry_run: self.flags.dry_run,
            actions: vec![action],
        };
        let result = match self.send(&request)? {
            Message::Result(result) => result,
            Message::Error(e) => return Err(ClientError::Protocol(e).into()),
            _ => return Err(ClientError::BadMessage("unexpected message".to_owned()).into()),
        };
        if self.flags.json {
            self.print_json(&result)?;
            return Ok(done_of(&result));
        }
        match result.status {
            ResultStatus::Applied | ResultStatus::Already if result.dry_run => {
                self.say(words::DRY_RUN_DONE)?;
            }
            ResultStatus::Applied => {
                let id = result.undo_id.as_deref().unwrap_or("-");
                self.say(&success(id))?;
            }
            ResultStatus::Already => self.say(words::ALREADY)?,
            _ => {
                self.say(&words::not_done(words::refusal(result.reason)))?;
                return Ok(Done::Refused);
            }
        }
        Ok(Done::Ok)
    }

    pub fn list(&mut self) -> Result<Done, Stop> {
        let values = self.fetch(calisto_proto::Area::Profiles)?;
        if self.flags.json {
            self.print_json(&Value::Array(values))?;
        } else {
            let text = views::render_profiles(&views::decode(&values), self.options);
            self.say(&text)?;
        }
        Ok(Done::Ok)
    }

    pub fn view(&mut self, name: &str) -> Result<Done, Stop> {
        let values = self.fetch(calisto_proto::Area::Profiles)?;
        let Some(value) = values
            .iter()
            .find(|v| v.get("key").and_then(Value::as_str) == Some(name))
        else {
            self.say(&words::no_such_profile(name))?;
            return Ok(Done::Refused);
        };
        if self.flags.json {
            self.print_json(value)?;
            return Ok(Done::Ok);
        }
        let Ok(item) = serde_json::from_value::<ProfileItem>(value.clone()) else {
            return Err(ClientError::BadMessage("profile item".to_owned()).into());
        };
        // The time Calisto wrote it first; the file's own time moves with every edit.
        let created = calisto_core::created_at(&self.env.state_dir.join("profiles.json"), name)
            .map(|secs| UNIX_EPOCH + Duration::from_secs(secs))
            .and_then(|time| views::stamp(time, self.env.now, self.env.utc_offset))
            .map(|s| words::created_at(&s.day, s.relative, &s.clock));
        let text = views::render_profile(&item, created.as_deref());
        self.say(&text)?;
        Ok(Done::Ok)
    }

    fn system_entry(&self, entry: &str) -> Option<PathBuf> {
        self.env
            .data_dirs
            .iter()
            .map(|dir| dir.join("applications").join(entry))
            .find(|path| path.is_file())
    }

    pub fn create(&mut self, entry: &str) -> Result<Done, Stop> {
        self.check_json_asks_nothing()?;
        // The service names the profile this way too: every later command takes this name.
        let stem = calisto_core::profile::name_of_entry(entry)
            .unwrap_or_else(|| entry.strip_suffix(".desktop").unwrap_or(entry).to_owned());
        let candidates: Vec<CandidateItem> =
            views::decode(&self.fetch(calisto_proto::Area::ProfileCandidates)?);
        let Some(candidate) = candidates.into_iter().find(|c| c.key == entry) else {
            let has = self.profiles()?.iter().any(|p| p.entry == entry);
            let text = if has {
                words::already_has(&stem)
            } else {
                words::no_such_entry(entry)
            };
            self.say(&text)?;
            return Ok(Done::Refused);
        };
        if let Some(rule) = &candidate.x11 {
            self.say(&words::x11_refusal(&candidate.name, rule))?;
            return Ok(Done::Refused);
        }
        if candidate.shell_exec {
            self.say(&words::shell_refusal(&candidate.name))?;
            return Ok(Done::Refused);
        }
        if !self.flags.json {
            self.show_plan(&stem, &candidate)?;
        }
        if let Some(sign) = &candidate.chromium {
            let warning = words::chromium_warning(&candidate.name, sign, &stem);
            if self.flags.json {
                eprintln!("{warning}");
            } else {
                self.say(&format!("{warning}\n"))?;
            }
        }
        if !self.confirmed()? {
            return Ok(Done::Ok);
        }
        let action = Action::ProfileCreate {
            entry: entry.to_owned(),
        };
        self.apply(action, |id| words::created(id, &stem))
    }

    fn show_plan(&mut self, stem: &str, candidate: &CandidateItem) -> Result<(), Stop> {
        let source = self
            .system_entry(&candidate.entry)
            .map(|path| path.display().to_string());
        let apps = self.env.applications();
        let id = calisto_core::profile::id_of(stem);
        let hides = if candidate.own_entry {
            words::CREATE_HIDES_OWN
        } else {
            words::CREATE_HIDES
        };
        let rows = [
            (self.env.profile_file(stem), words::CREATE_SUMMARY),
            (apps.join(format!("{id}.desktop")), words::CREATE_MENU),
            (apps.join(&candidate.entry), hides),
            (
                self.env.data_home.join("calisto/homes").join(&id),
                words::CREATE_HOME,
            ),
        ];
        let shown: Vec<(String, &str)> = rows
            .iter()
            .map(|(path, what)| {
                let mut text = self.env.tilde(path);
                if what == &words::CREATE_HOME {
                    text.push('/');
                }
                (text, *what)
            })
            .collect();
        let width = shown
            .iter()
            .map(|(p, _)| p.chars().count())
            .max()
            .unwrap_or(0);
        let mut lines = vec![
            words::create_header(stem, &candidate.name, source.as_deref()),
            String::new(),
            words::CREATE_HEADING.to_owned(),
        ];
        for (path, what) in &shown {
            lines.push(format!("  {path:<width$}   {what}"));
        }
        lines.push(words::CREATE_PORTALS.to_owned());
        lines.push(String::new());
        self.say(&lines.join("\n"))
    }

    pub fn remove(&mut self, name: &str) -> Result<Done, Stop> {
        self.check_json_asks_nothing()?;
        let Some(item) = self.profiles()?.into_iter().find(|p| p.key == name) else {
            self.say(&words::no_such_profile(name))?;
            return Ok(Done::Refused);
        };
        if !self.flags.json {
            let file = self.env.tilde(&self.env.profile_file(name));
            let menu = self.env.tilde(Path::new(&item.launcher.menu));
            let hides = self.env.tilde(Path::new(&item.launcher.hides));
            let mut lines = vec![words::REMOVE_HEADING.to_owned(), format!("  {file}")];
            lines.push(format!("  {menu}"));
            if item.launcher.prior {
                lines.push(words::remove_restores(&hides));
            } else {
                lines.push(format!("  {hides}"));
            }
            lines.push(words::remove_keeps(&self.env.tilde(Path::new(&item.home))));
            self.say(&lines.join("\n"))?;
        }
        if !self.confirmed()? {
            return Ok(Done::Ok);
        }
        let action = Action::ProfileRemove {
            name: name.to_owned(),
        };
        self.apply(action, |id| words::removed(name, id))
    }

    pub fn find(&mut self, name: &str) -> Result<Done, Stop> {
        let folders = match self.send(&Request::ProfileFind {
            name: name.to_owned(),
        })? {
            Message::FoundFolders { folders } => folders,
            Message::Error(e) => return Err(ClientError::Protocol(e).into()),
            _ => return Err(ClientError::BadMessage("unexpected message".to_owned()).into()),
        };
        if self.flags.json {
            self.print_json(&folders)?;
        } else if folders.is_empty() {
            self.say(&words::find_nothing(name))?;
        } else {
            let mut lines = vec![words::find_heading(name)];
            for folder in &folders {
                lines.push(format!("  {}", folder.path));
                lines.push(format!("    {}", folder.why));
            }
            lines.push(words::FIND_NOTHING_NOTE.to_owned());
            self.say(&views::clean_text(&lines.join("\n")))?;
        }
        Ok(Done::Ok)
    }

    /// The person's own hand edit: no service and no journal.
    pub fn edit(
        &mut self,
        name: &str,
        open: &mut dyn FnMut(&Path) -> io::Result<()>,
    ) -> Result<Done, Stop> {
        let path = self.env.profile_file(name);
        if !path.is_file() {
            self.say(&words::edit_missing(name))?;
            return Ok(Done::Refused);
        }
        let mut env = calisto_core::profile::Env::new(
            &self.env.home,
            &std::env::var_os("XDG_RUNTIME_DIR")
                .map_or_else(|| PathBuf::from("/run"), PathBuf::from),
        );
        env.config_home.clone_from(&self.env.config_home);
        env.data_home.clone_from(&self.env.data_home);
        if let Some(state) = self.env.state_dir.parent() {
            state.clone_into(&mut env.state_home);
        }
        env.read_user_dirs();
        env.read_flatpak_ids(&[
            env.data_home.join("flatpak/app"),
            PathBuf::from("/var/lib/flatpak/app"),
        ]);
        let check = |path: &Path| profile_edit::check_with(path, &env);
        match profile_edit::edit_loop(&path, open, &check, self.input, self.out)? {
            Edited::Valid => {
                self.say(words::EDIT_VALID)?;
                Ok(Done::Ok)
            }
            Edited::LeftInvalid => {
                self.say(words::EDIT_LEFT_INVALID)?;
                Ok(Done::Refused)
            }
        }
    }

    /// Through the service when it answers (journalled), else straight on the flag file. `network` is how
    /// the other half stands, for `--json`.
    pub fn panic(&mut self, on: bool, network: &str) -> Result<Done, Stop> {
        let dry_run = self.flags.dry_run;
        let request = Request::Act {
            dry_run,
            actions: vec![Action::Panic { on }],
        };
        let by_service = match self.ask.as_mut().map(|ask| ask(&request)) {
            Some(Ok(Message::Result(result))) => {
                matches!(result.status, ResultStatus::Applied | ResultStatus::Already)
            }
            _ => false,
        };
        if !by_service && !dry_run {
            let flag = calisto_core::panic::flag_in(&self.env.state_dir);
            calisto_core::panic::write_flag(&flag, on)
                .map_err(|e| Stop::Say(words::panic_failed(&e.to_string())))?;
        }
        if self.flags.json {
            let via = if by_service { "service" } else { "direct" };
            let status = if dry_run { "dry_run" } else { "applied" };
            let value =
                serde_json::json!({"status": status, "panic": on, "via": via, "network": network});
            self.print_json(&value)?;
            return Ok(Done::Ok);
        }
        let text = match (on, dry_run) {
            (true, false) => words::PANIC_ON,
            (false, false) => words::PANIC_OFF,
            (true, true) => words::PANIC_ON_DRY,
            (false, true) => words::PANIC_OFF_DRY,
        };
        self.say(text)?;
        Ok(Done::Ok)
    }
}

fn done_of(result: &ActionResult) -> Done {
    match result.status {
        ResultStatus::Applied | ResultStatus::Already => Done::Ok,
        _ => Done::Refused,
    }
}

/// The time the panic flag was raised, on the person's clock, for `calisto status`.
pub fn panic_since(env: &Env) -> Option<String> {
    let flag = calisto_core::panic::flag_in(&env.state_dir);
    let modified = std::fs::symlink_metadata(flag).ok()?.modified().ok()?;
    views::stamp(modified, env.now, env.utc_offset).map(|s| s.text())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use calisto_proto::{ActionResult, Area, Reason};
    use serde_json::json;

    use super::*;

    struct Tmp(PathBuf);

    impl Tmp {
        fn new(label: &str) -> Tmp {
            let dir =
                std::env::temp_dir().join(format!("calisto-pcmd-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Tmp(dir)
        }

        fn env(&self) -> Env {
            let home = self.0.join("home");
            Env {
                config_home: home.join(".config"),
                data_home: home.join(".local/share"),
                state_dir: home.join(".local/state/calisto"),
                data_dirs: vec![self.0.join("usr/share")],
                // 2026-12-24T12:00:00Z
                now: UNIX_EPOCH + Duration::from_secs(1_798_113_600),
                utc_offset: 3600,
                home,
            }
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mpv_candidate() -> Value {
        json!({"key":"mpv.desktop","entry":"mpv.desktop","name":"mpv Media Player","icon":null,
               "exec":["/usr/bin/mpv"],"x11":null,"shell_exec":false,"own_entry":false})
    }

    fn mpv_profile(home: &Path) -> Value {
        let apps = home.join(".local/share/applications");
        json!({"key":"mpv","id":"org.calisto.run.mpv","name":"mpv","entry":"mpv.desktop",
               "exec":["/usr/bin/mpv"],
               "values":{"network":false,"pulseaudio":true,"dri":true,"look":true},
               "paths":[{"path":"xdg-videos","mode":"ro"},{"path":"~/Música","mode":"ro"}],
               "portals":["file-chooser","notifications"],
               "bus":[{"name":"org.mpris.MediaPlayer2.mpv","policy":"own"}],
               "home":home.join(".local/share/calisto/homes/org.calisto.run.mpv"),
               "hand_edited":false,"error":null,"running":0,"last_failure":null,
               "launcher":{"menu":apps.join("org.calisto.run.mpv.desktop"),
                           "hides":apps.join("mpv.desktop"),"prior":false},
               "mime":[]})
    }

    fn result(status: ResultStatus, dry_run: bool, undo: Option<&str>) -> ActionResult {
        ActionResult {
            status,
            dry_run,
            undo_id: undo.map(str::to_owned),
            reason: None,
            warnings: Vec::new(),
            effects: Vec::new(),
            protected_by: Vec::new(),
            job: None,
        }
    }

    /// A fake service: the areas it holds, the answer to `act`, and every request it saw.
    struct Fake {
        candidates: Vec<Value>,
        profiles: Vec<Value>,
        answer: ActionResult,
        seen: RefCell<Vec<Request>>,
    }

    impl Fake {
        fn new(candidates: Vec<Value>, profiles: Vec<Value>, answer: ActionResult) -> Fake {
            Fake {
                candidates,
                profiles,
                answer,
                seen: RefCell::new(Vec::new()),
            }
        }

        fn ask(&self, request: &Request) -> Result<Message, ClientError> {
            self.seen.borrow_mut().push(request.clone());
            Ok(match request {
                Request::Get { area, .. } => {
                    let items = match area {
                        Area::Profiles => self.profiles.clone(),
                        Area::ProfileCandidates => self.candidates.clone(),
                        _ => Vec::new(),
                    };
                    Message::Snapshot {
                        area: *area,
                        revision: 1,
                        truncated: false,
                        items,
                    }
                }
                Request::Act { .. } => Message::Result(self.answer.clone()),
                Request::ProfileFind { .. } => Message::FoundFolders {
                    folders: vec![calisto_proto::FoundFolder {
                        path: "/home/u/.config/mpv".to_owned(),
                        why: "name matches the entry name in ~/.config".to_owned(),
                    }],
                },
                _ => return Err(ClientError::Closed),
            })
        }

        fn acts(&self) -> Vec<(bool, Action)> {
            self.seen
                .borrow()
                .iter()
                .filter_map(|r| match r {
                    Request::Act { dry_run, actions } => Some((*dry_run, actions[0].clone())),
                    _ => None,
                })
                .collect()
        }
    }

    fn run(
        env: &Env,
        fake: Option<&Fake>,
        flags: Flags,
        input: &str,
        go: impl FnOnce(&mut Cmd<'_>) -> Result<Done, Stop>,
    ) -> (Result<Done, Stop>, String) {
        let mut ask = |req: &Request| match fake {
            Some(f) => f.ask(req),
            None => Err(ClientError::NotRunning),
        };
        let mut input = input.as_bytes();
        let mut out = Vec::new();
        let options = RenderOptions {
            width: 80,
            colour: false,
            now: env.now,
            all: false,
        };
        let result = {
            let mut cmd = Cmd {
                ask: Some(&mut ask),
                input: &mut input,
                out: &mut out,
                env,
                flags,
                options: &options,
            };
            go(&mut cmd)
        };
        (result, String::from_utf8(out).unwrap())
    }

    fn yes() -> Flags {
        Flags {
            yes: true,
            ..Flags::default()
        }
    }

    #[test]
    fn create_shows_the_plan_asks_and_names_the_undo() {
        let tmp = Tmp::new("create");
        let env = tmp.env();
        std::fs::create_dir_all(tmp.0.join("usr/share/applications")).unwrap();
        std::fs::write(tmp.0.join("usr/share/applications/mpv.desktop"), "").unwrap();
        let fake = Fake::new(
            vec![mpv_candidate()],
            Vec::new(),
            result(ResultStatus::Applied, false, Some("j-000051")),
        );
        let (done, out) = run(&env, Some(&fake), Flags::default(), "s\n", |c| {
            c.create("mpv.desktop")
        });
        assert!(matches!(done, Ok(Done::Ok)));
        let source = tmp.0.join("usr/share/applications/mpv.desktop");
        let expected = format!(
            "mpv · mpv Media Player · {}

Se crea:
  ~/.config/calisto/profiles/mpv.toml                       sin red, sin GPU, sin sonido, sin tus archivos
  ~/.local/share/applications/org.calisto.run.mpv.desktop   la entrada del menú, aislada
  ~/.local/share/applications/mpv.desktop                   oculta la del sistema
  ~/.local/share/calisto/homes/org.calisto.run.mpv/         su casa propia
Portales: elegir archivos, notificaciones.

¿Seguir? Escribe «s» para confirmar: Hecho. Para deshacerlo: calisto undo j-000051
Para darle lo que necesite: calisto perfil editar mpv
",
            source.display()
        );
        assert_eq!(out, expected);
        assert_eq!(
            fake.acts(),
            [(
                false,
                Action::ProfileCreate {
                    entry: "mpv.desktop".to_owned()
                }
            )]
        );
    }

    #[test]
    fn any_answer_but_s_changes_nothing() {
        let tmp = Tmp::new("cancel");
        let env = tmp.env();
        let fake = Fake::new(
            vec![mpv_candidate()],
            Vec::new(),
            result(ResultStatus::Applied, false, Some("j-1")),
        );
        let (done, out) = run(&env, Some(&fake), Flags::default(), "no\n", |c| {
            c.create("mpv.desktop")
        });
        assert!(matches!(done, Ok(Done::Ok)));
        assert!(out.ends_with("¿Seguir? Escribe «s» para confirmar: No se ha cambiado nada.\n"));
        assert!(fake.acts().is_empty());
    }

    #[test]
    fn dry_run_asks_the_service_to_check_and_never_prompts() {
        let tmp = Tmp::new("dry");
        let env = tmp.env();
        let fake = Fake::new(
            vec![mpv_candidate()],
            Vec::new(),
            result(ResultStatus::Applied, true, None),
        );
        let flags = Flags {
            dry_run: true,
            ..Flags::default()
        };
        let (done, out) = run(&env, Some(&fake), flags, "", |c| c.create("mpv.desktop"));
        assert!(matches!(done, Ok(Done::Ok)));
        assert!(out.ends_with(
            "Portales: elegir archivos, notificaciones.\n\nPrueba hecha: no se ha cambiado nada.\n"
        ));
        assert!(!out.contains("¿Seguir?"));
        assert!(fake.acts()[0].0);
    }

    #[test]
    fn chromium_is_warned_about_before_anything_is_applied_and_never_refused() {
        let tmp = Tmp::new("chromium");
        let env = tmp.env();
        let mut code = mpv_candidate();
        code["chromium"] = json!("/opt/code/chrome-sandbox");
        let warning = "\nAviso: mpv Media Player lleva Chromium dentro (/opt/code/chrome-sandbox) y probablemente no se abrirá aislada: Chromium monta su propia caja, y la de Calisto no se lo permite.\nSi no se abre, quita el perfil: calisto perfil quitar mpv\n";
        let dry = Flags {
            dry_run: true,
            ..Flags::default()
        };
        for (flags, input, end, acts) in [
            (yes(), "", "Hecho.", 1),
            (dry, "", "Prueba hecha", 1),
            (Flags::default(), "n\n", "¿Seguir?", 0),
        ] {
            let fake = Fake::new(
                vec![code.clone()],
                Vec::new(),
                result(ResultStatus::Applied, flags.dry_run, Some("j-1")),
            );
            let (done, out) = run(&env, Some(&fake), flags, input, |c| c.create("mpv.desktop"));
            assert!(matches!(done, Ok(Done::Ok)));
            assert!(out.find(warning).unwrap() < out.find(end).unwrap(), "{out}");
            assert_eq!(fake.acts().len(), acts);
        }
    }

    #[test]
    fn an_x11_entry_gets_the_two_line_refusal_and_no_action() {
        let tmp = Tmp::new("x11");
        let env = tmp.env();
        let mut sampler = mpv_candidate();
        sampler["key"] = json!("decent-sampler.desktop");
        sampler["entry"] = json!("decent-sampler.desktop");
        sampler["name"] = json!("Decent Sampler");
        sampler["x11"] = json!("loads_x11_only");
        let fake = Fake::new(
            vec![sampler],
            Vec::new(),
            result(ResultStatus::Applied, false, None),
        );
        let (done, out) = run(&env, Some(&fake), yes(), "", |c| {
            c.create("decent-sampler.desktop")
        });
        assert!(matches!(done, Ok(Done::Refused)));
        assert_eq!(
            out,
            "No: Decent Sampler necesita X11 (el programa carga libX11 y ninguna biblioteca Wayland).
Dentro de un perfil su ventana podría ver y teclear en las demás ventanas X11; Calisto no lo aísla.
"
        );
        assert!(fake.acts().is_empty());
    }

    #[test]
    fn an_unknown_entry_and_an_existing_profile_are_told_apart() {
        let tmp = Tmp::new("unknown");
        let env = tmp.env();
        let fake = Fake::new(
            Vec::new(),
            vec![mpv_profile(&env.home)],
            result(ResultStatus::Applied, false, None),
        );
        let (_, out) = run(&env, Some(&fake), yes(), "", |c| c.create("mpv.desktop"));
        assert_eq!(out, "«mpv» ya tiene perfil: calisto perfil ver mpv\n");
        let (_, out) = run(&env, Some(&fake), yes(), "", |c| c.create("zzz.desktop"));
        assert_eq!(
            out,
            "No hay ninguna aplicación visible con la entrada «zzz.desktop».\n"
        );
    }

    #[test]
    fn a_service_refusal_is_said_in_spanish_with_status_one() {
        let tmp = Tmp::new("refused");
        let env = tmp.env();
        let mut answer = result(ResultStatus::Refused, false, None);
        answer.reason = Some(Reason::Exists);
        let fake = Fake::new(vec![mpv_candidate()], Vec::new(), answer);
        let (done, out) = run(&env, Some(&fake), yes(), "", |c| c.create("mpv.desktop"));
        assert!(matches!(done, Ok(Done::Refused)));
        assert!(
            out.ends_with("No se hizo: el perfil o uno de sus archivos ya existe.\n"),
            "{out}"
        );
    }

    #[test]
    fn json_creates_without_a_prompt_only_with_yes() {
        let tmp = Tmp::new("json");
        let env = tmp.env();
        let fake = Fake::new(
            vec![mpv_candidate()],
            Vec::new(),
            result(ResultStatus::Applied, false, Some("j-000051")),
        );
        let flags = Flags {
            json: true,
            ..Flags::default()
        };
        let (done, _) = run(&env, Some(&fake), flags, "", |c| c.create("mpv.desktop"));
        assert!(matches!(done, Err(Stop::Say(_))));
        let flags = Flags {
            json: true,
            yes: true,
            dry_run: false,
        };
        let (_, out) = run(&env, Some(&fake), flags, "", |c| c.create("mpv.desktop"));
        let value: Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(value["status"], "applied");
        assert_eq!(value["undo_id"], "j-000051");
    }

    #[test]
    fn remove_lists_what_goes_and_what_stays() {
        let tmp = Tmp::new("remove");
        let env = tmp.env();
        let fake = Fake::new(
            Vec::new(),
            vec![mpv_profile(&env.home)],
            result(ResultStatus::Applied, false, Some("j-000058")),
        );
        let (done, out) = run(&env, Some(&fake), Flags::default(), "s\n", |c| {
            c.remove("mpv")
        });
        assert!(matches!(done, Ok(Done::Ok)));
        assert_eq!(
            out,
            "Se borra:
  ~/.config/calisto/profiles/mpv.toml
  ~/.local/share/applications/org.calisto.run.mpv.desktop
  ~/.local/share/applications/mpv.desktop
Se queda: ~/.local/share/calisto/homes/org.calisto.run.mpv
¿Seguir? Escribe «s» para confirmar: Hecho. mpv vuelve a abrirse sin aislar. Para deshacerlo: calisto undo j-000058
"
        );
        assert_eq!(
            fake.acts(),
            [(
                false,
                Action::ProfileRemove {
                    name: "mpv".to_owned()
                }
            )]
        );
        let (done, out) = run(&env, Some(&fake), yes(), "", |c| c.remove("nope"));
        assert!(matches!(done, Ok(Done::Refused)));
        assert_eq!(out, "No hay ningún perfil llamado «nope».\n");
    }

    #[test]
    fn view_prints_the_block_with_the_recorded_creation_time() {
        let tmp = Tmp::new("view");
        let env = tmp.env();
        let file = env.profile_file("mpv");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::File::create(&file).unwrap();
        // 2026-12-23T22:10:00Z is 23:10 local one hour east.
        let record = env.state_dir.join("profiles-created.json");
        std::fs::create_dir_all(&env.state_dir).unwrap();
        let at = 1_798_113_600 - 13 * 3600 - 50 * 60;
        std::fs::write(&record, format!("{{\"mpv\":{at}}}")).unwrap();
        let fake = Fake::new(
            Vec::new(),
            vec![mpv_profile(&env.home)],
            result(ResultStatus::Applied, false, None),
        );
        let (done, out) = run(&env, Some(&fake), Flags::default(), "", |c| c.view("mpv"));
        assert!(matches!(done, Ok(Done::Ok)));
        assert!(
            out.starts_with("mpv · org.calisto.run.mpv · tapa mpv.desktop · creado ayer, 23:10\n"),
            "{out}"
        );
        assert!(out.contains("  Sonido          sí · también puede usar el micrófono\n"));
    }

    #[test]
    fn view_says_no_creation_time_it_does_not_know() {
        let tmp = Tmp::new("view-unknown");
        let env = tmp.env();
        let file = env.profile_file("mpv");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::File::create(&file).unwrap();
        let fake = Fake::new(
            Vec::new(),
            vec![mpv_profile(&env.home)],
            result(ResultStatus::Applied, false, None),
        );
        let (_, out) = run(&env, Some(&fake), Flags::default(), "", |c| c.view("mpv"));
        assert!(
            out.starts_with("mpv · org.calisto.run.mpv · tapa mpv.desktop\n"),
            "{out}"
        );
    }

    #[allow(clippy::redundant_closure_for_method_calls)] // `Cmd::list` as a path fails higher-ranked lifetimes
    #[test]
    fn list_and_find_print_and_json_passes_items_through() {
        let tmp = Tmp::new("list");
        let env = tmp.env();
        let fake = Fake::new(
            Vec::new(),
            vec![mpv_profile(&env.home)],
            result(ResultStatus::Applied, false, None),
        );
        let (_, out) = run(&env, Some(&fake), Flags::default(), "", |c| c.list());
        assert_eq!(
            out,
            "Perfil  Aplicación   Red  Estado\nmpv     mpv.desktop  no   -\n"
        );
        let flags = Flags {
            json: true,
            ..Flags::default()
        };
        let (_, out) = run(&env, Some(&fake), flags, "", |c| c.list());
        let items: Vec<Value> = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(items[0]["id"], "org.calisto.run.mpv");
        let (_, out) = run(&env, Some(&fake), Flags::default(), "", |c| c.find("mpv"));
        assert_eq!(
            out,
            "Carpetas que parece guardar mpv:
  /home/u/.config/mpv
    name matches the entry name in ~/.config
Calisto no mueve ni borra estas carpetas.
"
        );
    }

    #[test]
    fn panic_without_a_service_writes_and_removes_the_flag_in_the_temp_state_dir() {
        let tmp = Tmp::new("panic");
        let env = tmp.env();
        let flag = env.state_dir.join("panic");
        let (done, out) = run(&env, None, Flags::default(), "", |c| c.panic(true, ""));
        assert!(matches!(done, Ok(Done::Ok)));
        assert_eq!(
            out,
            "Modo pánico puesto. Desde ahora todas las aplicaciones aisladas arrancan sin perfil.
Los perfiles siguen guardados. Para volver: calisto panic --off
"
        );
        assert!(flag.exists());
        assert!(panic_since(&env).is_some());
        let (_, out) = run(&env, None, Flags::default(), "", |c| c.panic(false, ""));
        assert_eq!(
            out,
            "Modo pánico quitado. Las aplicaciones con perfil vuelven a arrancar aisladas.\n"
        );
        assert!(!flag.exists());
        assert_eq!(panic_since(&env), None);
    }

    #[test]
    fn panic_through_a_live_service_leaves_the_flag_to_it_and_dry_run_touches_nothing() {
        let tmp = Tmp::new("panic-live");
        let env = tmp.env();
        let fake = Fake::new(
            Vec::new(),
            Vec::new(),
            result(ResultStatus::Applied, false, Some("j-7")),
        );
        let (_, out) = run(&env, Some(&fake), Flags::default(), "", |c| {
            c.panic(true, "")
        });
        assert!(out.starts_with("Modo pánico puesto."));
        assert_eq!(fake.acts(), [(false, Action::Panic { on: true })]);
        assert!(!env.state_dir.join("panic").exists());

        // A service that refuses (actions disabled) does not keep the person from the flag.
        let mut refused = result(ResultStatus::Refused, false, None);
        refused.reason = Some(Reason::Disabled);
        let fake = Fake::new(Vec::new(), Vec::new(), refused);
        let (_, _) = run(&env, Some(&fake), Flags::default(), "", |c| {
            c.panic(true, "")
        });
        assert!(env.state_dir.join("panic").exists());
        let dry = Flags {
            dry_run: true,
            ..Flags::default()
        };
        let (_, out) = run(&env, None, dry, "", |c| c.panic(false, ""));
        assert_eq!(
            out,
            "Prueba hecha: el modo pánico se quitaría. No se ha cambiado nada.\n"
        );
        assert!(env.state_dir.join("panic").exists());
    }

    #[test]
    fn edit_validates_after_the_editor_and_does_not_touch_the_service() {
        let tmp = Tmp::new("edit");
        let env = tmp.env();
        let file = env.profile_file("gimp");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "format = 1\n").unwrap();
        let good = "format = 1\nid = \"org.calisto.run.gimp\"\nname = \"gimp\"\nentry = \"gimp.desktop\"\nexec = [\"/usr/bin/gimp\"]\n";
        let bad = format!("{good}filesystem = 1\n");
        let mut saves = vec![good.to_owned(), bad].into_iter().rev();
        let fake = Fake::new(
            Vec::new(),
            Vec::new(),
            result(ResultStatus::Applied, false, None),
        );
        let (done, out) = run(&env, Some(&fake), Flags::default(), "\n", |c| {
            c.edit("gimp", &mut |p| std::fs::write(p, saves.next().unwrap()))
        });
        assert!(matches!(done, Ok(Done::Ok)));
        assert!(out.starts_with("Error en la línea 6: "), "{out}");
        assert!(
            out.ends_with("¿Volver a editar? [S/n] Guardado. El perfil es válido.\n"),
            "{out}"
        );
        assert!(fake.seen.borrow().is_empty());
        let (done, out) = run(&env, None, Flags::default(), "", |c| {
            c.edit("nope", &mut |_| Ok(()))
        });
        assert!(matches!(done, Ok(Done::Refused)));
        assert_eq!(out, "No hay perfil «nope»: calisto perfil crear nope\n");
    }
}
