//! `calisto panic`: network blocks off (root) and isolated applications opened without their profile (the person).
//! It says what it did and what it did not, and needs no Calisto service.

use std::io::IsTerminal;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use calisto_core::{ChildError, ChildSpec, RunAs, run_child_as, run_child_output};

use crate::copy;

const DISABLED_PATH: &str = "/etc/calisto/disabled";
const STOP_ARGV: [&str; 3] = ["/usr/bin/systemctl", "stop", "calistod"];
/// Also creates `/etc/calisto`; `install` sets the modes whatever the umask, so the person can see the file.
const MARK_ARGV: [&str; 6] = [
    "/usr/bin/install",
    "-D",
    "-m",
    "0644",
    "/dev/null",
    DISABLED_PATH,
];
/// Written by panic when `calistod` was not running before it: `--off` then leaves it stopped.
const LEFT_OFF_PATH: &str = "/etc/calisto/panic-left-off";
const LEFT_OFF_ARGV: [&str; 6] = [
    "/usr/bin/install",
    "-D",
    "-m",
    "0644",
    "/dev/null",
    LEFT_OFF_PATH,
];
const FORGET_ARGV: [&str; 3] = ["/usr/bin/rm", "-f", LEFT_OFF_PATH];
const CLEAR_ARGV: [&str; 4] = ["/usr/bin/rm", "-f", DISABLED_PATH, LEFT_OFF_PATH];
/// Not `start`: `calistod` reads the switch only as it starts, and one that came up with it (a reboot
/// during the panic) is active and idle until it starts again.
const START_ARGV: [&str; 3] = ["/usr/bin/systemctl", "restart", "calistod"];
const ACTIVE_ARGV: [&str; 4] = ["/usr/bin/systemctl", "is-active", "--quiet", "calistod"];
const SUDO: &str = "/usr/bin/sudo";
const UNIT_FILES: [&str; 2] = [
    "/etc/systemd/system/calistod.service",
    "/usr/lib/systemd/system/calistod.service",
];
/// systemd kills a service that does not stop after 90 s.
const STOP_DEADLINE: Duration = Duration::from_secs(100);
const MARK_DEADLINE: Duration = Duration::from_secs(5);
/// More than the 20 s the person's half may wait for a service that hangs: 7 for its start, 3 to connect
/// and 10 for the answer.
const APPS_DEADLINE: Duration = Duration::from_secs(30);
/// Set for the person's half when root runs it: root does the network and reads the exit code.
const APPS_ONLY: &str = "CALISTO_PANIC_APPS_ONLY";
const GETENT_DEADLINE: Duration = Duration::from_secs(5);
const OUTPUT_CAP: usize = 4096;

/// The person behind `sudo`, from the user database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    pub uid: u32,
    pub gid: u32,
    pub name: String,
    pub home: String,
}

/// What panic changes on the system; a test replaces it so nothing runs.
pub trait Runner {
    fn mark_disabled(&mut self) -> Result<(), String>;
    fn stop_calistod(&mut self) -> Result<(), String>;
    /// Whether `calistod` is installed: without it there is no block to remove.
    fn calistod_installed(&self) -> bool;
    /// Whether the kill switch is there.
    fn is_disabled(&self) -> bool;
    /// Whether `calistod` runs now; asked before panic stops it.
    fn calistod_active(&mut self) -> bool;
    /// Whether panic found `calistod` stopped ([`LEFT_OFF_PATH`]).
    fn left_off(&self) -> bool;
    /// `argv` with root's rights, when this process has them.
    fn root(&mut self, argv: &[&str]) -> Result<(), String>;
    /// Who ran `sudo`; `None` when that is not clear.
    fn person(&mut self) -> Option<Person>;
    /// The person's half, run as that person: root never writes in their home.
    fn apps_as(&mut self, person: &Person, on: bool) -> Result<(), String>;
    /// Asks for the password on the terminal.
    fn authorise(&mut self) -> bool;
    /// `argv` through `sudo`, on the terminal.
    fn sudo(&mut self, argv: &[&str]) -> Result<(), String>;
}

pub struct System;

impl Runner for System {
    fn mark_disabled(&mut self) -> Result<(), String> {
        run_as_root(&MARK_ARGV, MARK_DEADLINE)
    }

    fn stop_calistod(&mut self) -> Result<(), String> {
        run_as_root(&STOP_ARGV, STOP_DEADLINE)
    }

    fn calistod_installed(&self) -> bool {
        UNIT_FILES
            .iter()
            .any(|p| std::fs::symlink_metadata(p).is_ok())
    }

    fn is_disabled(&self) -> bool {
        calisto_session::kill_switch_present(Path::new(DISABLED_PATH))
    }

    fn calistod_active(&mut self) -> bool {
        run_as_root(&ACTIVE_ARGV, MARK_DEADLINE).is_ok()
    }

    fn left_off(&self) -> bool {
        std::fs::symlink_metadata(LEFT_OFF_PATH).is_ok()
    }

    fn root(&mut self, argv: &[&str]) -> Result<(), String> {
        run_as_root(argv, STOP_DEADLINE)
    }

    fn person(&mut self) -> Option<Person> {
        let uid = sudo_uid(std::env::var("SUDO_UID").ok().as_deref())?;
        let wanted = uid.to_string();
        let spec = ChildSpec {
            argv: &["/usr/bin/getent", "passwd", &wanted],
            stdout_cap: OUTPUT_CAP,
            deadline: GETENT_DEADLINE,
        };
        let output = run_child_output(&spec, &AtomicBool::new(false)).ok()?;
        let person = person_of(uid, std::str::from_utf8(&output.stdout).ok()?)?;
        let owner = std::fs::metadata(&person.home).ok()?.uid();
        (owner == uid).then_some(person)
    }

    fn apps_as(&mut self, person: &Person, on: bool) -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let exe = exe.to_str().ok_or("ruta del programa ilegible")?;
        let runtime = format!("/run/user/{}", person.uid);
        let mut env = vec![
            ("HOME", person.home.as_str()),
            ("USER", &person.name),
            ("LOGNAME", &person.name),
            ("PATH", "/usr/bin"),
            (APPS_ONLY, "1"),
        ];
        if std::fs::metadata(&runtime).is_ok_and(|m| m.uid() == person.uid) {
            env.push(("XDG_RUNTIME_DIR", &runtime));
        }
        let mut argv = vec![exe, "panic", "--json"];
        if !on {
            argv.push("--off");
        }
        let spec = ChildSpec {
            argv: &argv,
            stdout_cap: OUTPUT_CAP,
            deadline: APPS_DEADLINE,
        };
        let who = RunAs {
            uid: person.uid,
            gid: person.gid,
            env: &env,
        };
        match run_child_as(&spec, &who, &AtomicBool::new(false)) {
            Ok(output) => ended(output.code),
            Err(e) => Err(child_failed(&e)),
        }
    }

    fn authorise(&mut self) -> bool {
        on_terminal(&[SUDO, "-v"]).is_ok()
    }

    fn sudo(&mut self, argv: &[&str]) -> Result<(), String> {
        on_terminal(&[&[SUDO], argv].concat())
    }
}

fn run_as_root(argv: &[&str], deadline: Duration) -> Result<(), String> {
    let spec = ChildSpec {
        argv,
        stdout_cap: OUTPUT_CAP,
        deadline,
    };
    match run_child_output(&spec, &AtomicBool::new(false)) {
        Ok(output) => ended(output.code),
        Err(e) => Err(child_failed(&e)),
    }
}

fn child_failed(error: &ChildError) -> String {
    match error {
        ChildError::Missing => "falta el programa".to_owned(),
        ChildError::TimedOut => "no terminó a tiempo".to_owned(),
        other => other.to_string(),
    }
}

/// Runs `argv` on the person's terminal and waits as long as they take: `sudo` asks them there, so neither
/// `/dev/null` on stdin, an own process group nor a deadline fits.
fn on_terminal(argv: &[&str]) -> Result<(), String> {
    let (program, rest) = argv.split_first().ok_or("orden vacía")?;
    let status = Command::new(program)
        .args(rest)
        .status()
        .map_err(|e| e.to_string())?;
    ended(status.code())
}

fn ended(code: Option<i32>) -> Result<(), String> {
    match code {
        Some(0) => Ok(()),
        Some(code) => Err(format!("estado {code}")),
        None => Err("señal".to_owned()),
    }
}

/// `SUDO_UID` when it names a person: a number other than root's.
fn sudo_uid(value: Option<&str>) -> Option<u32> {
    let value = value?;
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|uid| *uid != 0)
}

/// The one `passwd` line of `uid`.
fn person_of(uid: u32, passwd: &str) -> Option<Person> {
    let mut lines = passwd.lines();
    let fields: Vec<&str> = lines.next()?.split(':').collect();
    let &[name, _, found, gid, _, home, _] = fields.as_slice() else {
        return None;
    };
    let person = Person {
        uid: found.parse().ok()?,
        gid: gid.parse().ok()?,
        name: name.to_owned(),
        home: home.to_owned(),
    };
    let fine = person.uid == uid
        && person.gid != 0
        && !name.is_empty()
        && PathBuf::from(home).is_absolute()
        && home != "/"
        && lines.next().is_none();
    fine.then_some(person)
}

/// The user id of this process; a failed read counts as not root.
pub fn effective_uid() -> u32 {
    std::fs::metadata("/proc/self").map_or(u32::MAX, |m| m.uid())
}

/// Whether `sudo` can ask here.
pub fn can_ask() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal() && Path::new(SUDO).exists()
}

/// How each half ended, as `--json` prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Report {
    pub apps: &'static str,
    pub network: &'static str,
}

impl Report {
    pub fn complete(self) -> bool {
        [self.apps, self.network]
            .iter()
            .all(|half| matches!(*half, "applied" | "dry_run" | "absent" | "unchanged"))
    }
}

/// Both halves with root's rights. The applications first, as the person who ran `sudo`: the network's file
/// also stops Calisto's own changes, and the service would no longer put the flag in its journal.
pub fn as_root(
    on: bool,
    dry_run: bool,
    runner: &mut dyn Runner,
    say: &mut dyn FnMut(&str),
) -> Report {
    let person = runner.person();
    if dry_run {
        if on {
            say(copy::PANIC_ROOT_DRY);
        } else if runner.is_disabled() {
            say(if brings_calistod_back(runner) {
                copy::PANIC_OFF_ROOT_DRY
            } else {
                copy::PANIC_OFF_ROOT_DRY_LEFT_OFF
            });
        }
        let apps = if let Some(person) = &person {
            say(&copy::panic_apps_dry(on, &person.name));
            "dry_run"
        } else {
            say(copy::PANIC_NO_PERSON);
            "unknown_user"
        };
        return Report {
            apps,
            network: "dry_run",
        };
    }
    let apps = match &person {
        None => {
            say(copy::PANIC_NO_PERSON);
            "unknown_user"
        }
        Some(person) => match runner.apps_as(person, on) {
            Ok(()) => {
                say(&copy::panic_apps_done(on, &person.name, &person.home));
                "applied"
            }
            Err(why) => {
                say(&copy::panic_apps_failed(&why));
                "failed"
            }
        },
    };
    let network = if on {
        network_as_root(runner, say)
    } else {
        network_back_as_root(runner, say)
    };
    if on && matches!(network, "applied" | "failed") && runner.is_disabled() {
        say(copy::PANIC_UNDO);
    }
    Report { apps, network }
}

/// Whether `--off` starts `calistod` again: not if panic found it stopped, unless it runs now.
fn brings_calistod_back(runner: &mut dyn Runner) -> bool {
    runner.calistod_installed() && (!runner.left_off() || runner.calistod_active())
}

/// `--off` as root: the switch goes, and `calistod` starts again (see [`brings_calistod_back`]).
fn network_back_as_root(runner: &mut dyn Runner, say: &mut dyn FnMut(&str)) -> &'static str {
    if !runner.is_disabled() {
        return "unchanged";
    }
    let restart = brings_calistod_back(runner);
    let cleared = runner.root(&CLEAR_ARGV);
    tell_cleared(&cleared, say);
    let started = if cleared.is_ok() && restart {
        let started = runner.root(&START_ARGV);
        tell_started(&started, say);
        started
    } else {
        if cleared.is_ok() && runner.calistod_installed() {
            say(copy::PANIC_LEFT_OFF);
        }
        Ok(())
    };
    if cleared.is_ok() && started.is_ok() {
        "applied"
    } else {
        "failed"
    }
}

fn tell_cleared(cleared: &Result<(), String>, say: &mut dyn FnMut(&str)) {
    match cleared {
        Ok(()) => say(copy::PANIC_CLEARED),
        Err(why) => say(&copy::panic_clear_failed(why)),
    }
}

fn tell_started(started: &Result<(), String>, say: &mut dyn FnMut(&str)) {
    match started {
        Ok(()) => say(copy::PANIC_STARTED),
        Err(why) => say(&copy::panic_start_failed(why)),
    }
}

/// Before the switch: how `calistod` stood, so `--off` puts it back only as it was. A panic already in
/// force stopped it itself, so a second one keeps what the first found; outside one, an old mark that
/// survived a switch removed by hand is put right.
fn remember_calistod(runner: &mut dyn Runner, sudo: bool) {
    if runner.is_disabled() {
        return;
    }
    let argv: &[&str] = match (runner.calistod_active(), runner.left_off()) {
        (true, true) => &FORGET_ARGV,
        (false, false) => &LEFT_OFF_ARGV,
        _ => return,
    };
    let _ = if sudo {
        runner.sudo(argv)
    } else {
        runner.root(argv)
    };
}

/// Root writes the switch first, so a failed stop still keeps the rules off at the next start.
fn network_as_root(runner: &mut dyn Runner, say: &mut dyn FnMut(&str)) -> &'static str {
    if !runner.calistod_installed() {
        say(copy::PANIC_NO_CALISTOD);
        return "absent";
    }
    remember_calistod(runner, false);
    let marked = runner.mark_disabled();
    match &marked {
        Ok(()) => say(copy::PANIC_MARKED),
        Err(why) => say(&copy::panic_mark_failed(why)),
    }
    let stopped = runner.stop_calistod();
    tell_stopped(&stopped, say);
    if marked.is_ok() && stopped.is_ok() {
        "applied"
    } else {
        "failed"
    }
}

fn tell_stopped(stopped: &Result<(), String>, say: &mut dyn FnMut(&str)) {
    match stopped {
        Ok(()) => say(copy::PANIC_STOPPED),
        Err(why) => say(&copy::panic_stop_failed(why)),
    }
}

/// How the network half stands, for the person's `--json`: it asks for nothing and changes nothing.
pub fn for_json(on: bool, dry_run: bool, runner: &mut dyn Runner) -> &'static str {
    if std::env::var_os(APPS_ONLY).is_some() {
        return "untouched";
    }
    network_as_person(on, dry_run, false, runner, &mut |_| {})
}

/// The network half after the person's own: asks for the password on a terminal (`ask`), or prints the orders.
pub fn network_as_person(
    on: bool,
    dry_run: bool,
    ask: bool,
    runner: &mut dyn Runner,
    say: &mut dyn FnMut(&str),
) -> &'static str {
    if !on {
        return network_back_as_person(dry_run, ask, runner, say);
    }
    if !runner.calistod_installed() {
        say(copy::PANIC_NO_CALISTOD);
        return "absent";
    }
    if dry_run {
        say(copy::PANIC_ROOT_DRY);
        return "dry_run";
    }
    if ask {
        say(copy::PANIC_ASK);
        if runner.authorise() {
            remember_calistod(runner, true);
            let marked = runner.sudo(&MARK_ARGV);
            match &marked {
                Ok(()) => say(copy::PANIC_MARKED),
                Err(why) => say(&copy::panic_mark_failed(why)),
            }
            let stopped = runner.sudo(&STOP_ARGV);
            tell_stopped(&stopped, say);
            let network = if marked.is_ok() && stopped.is_ok() {
                "applied"
            } else {
                "failed"
            };
            if runner.is_disabled() {
                say(copy::PANIC_UNDO);
            }
            return network;
        }
    }
    say(copy::PANIC_NEEDS_ROOT);
    say("");
    say(&format!("  {}", copy::PANIC_CMD_DISABLE));
    say(&format!("  {}", copy::PANIC_CMD_STOP));
    "needs_root"
}

/// `--off` without root: the isolated applications are already back; the network half asks for the password.
fn network_back_as_person(
    dry_run: bool,
    ask: bool,
    runner: &mut dyn Runner,
    say: &mut dyn FnMut(&str),
) -> &'static str {
    if !runner.is_disabled() {
        return "unchanged";
    }
    let restart = brings_calistod_back(runner);
    if dry_run {
        say(if restart {
            copy::PANIC_OFF_ROOT_DRY
        } else {
            copy::PANIC_OFF_ROOT_DRY_LEFT_OFF
        });
        return "dry_run";
    }
    if ask {
        say(copy::PANIC_ASK_OFF);
        if runner.authorise() {
            let cleared = runner.sudo(&CLEAR_ARGV);
            tell_cleared(&cleared, say);
            let started = if cleared.is_ok() && restart {
                let started = runner.sudo(&START_ARGV);
                tell_started(&started, say);
                started
            } else {
                if cleared.is_ok() && runner.calistod_installed() {
                    say(copy::PANIC_LEFT_OFF);
                }
                Ok(())
            };
            return if cleared.is_ok() && started.is_ok() {
                "applied"
            } else {
                "failed"
            };
        }
    }
    say(copy::PANIC_NETWORK_STILL_OFF);
    say("");
    say(&format!("  {}", copy::PANIC_CMD_CLEAR));
    if restart {
        say(&format!("  {}", copy::PANIC_CMD_START));
    }
    "needs_root"
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent switches of a fake.
    #[allow(clippy::struct_excessive_bools)]
    #[derive(Default)]
    struct Fake {
        calls: Vec<String>,
        absent: bool,
        disabled: bool,
        fail_stop: bool,
        fail_apps: bool,
        wrong_password: bool,
        person: Option<Person>,
        inactive: bool,
        left_off: bool,
    }

    impl Fake {
        fn apply(&mut self, argv: &[&str]) -> Result<(), String> {
            if argv == STOP_ARGV {
                return self.stop();
            }
            if argv == MARK_ARGV {
                self.disabled = true;
            } else if argv == LEFT_OFF_ARGV {
                self.left_off = true;
            } else if argv == FORGET_ARGV {
                self.left_off = false;
            } else if argv == CLEAR_ARGV {
                self.disabled = false;
                self.left_off = false;
            } else if argv == START_ARGV {
                self.inactive = false;
            }
            Ok(())
        }

        fn stop(&mut self) -> Result<(), String> {
            if self.fail_stop {
                Err("estado 5".to_owned())
            } else {
                self.inactive = true;
                Ok(())
            }
        }

        /// Panic twice, then `--off`: does calistod come back?
        fn twice_then_off(&mut self, as_root: bool) -> bool {
            for on in [true, true, false] {
                if as_root {
                    root(on, false, self);
                } else {
                    person(on, false, true, self);
                }
            }
            !self.inactive && !self.disabled
        }
    }

    impl Runner for Fake {
        fn mark_disabled(&mut self) -> Result<(), String> {
            self.calls.push("mark".to_owned());
            self.disabled = true;
            Ok(())
        }
        fn stop_calistod(&mut self) -> Result<(), String> {
            self.calls.push("stop".to_owned());
            self.stop()
        }
        fn calistod_installed(&self) -> bool {
            !self.absent
        }
        fn is_disabled(&self) -> bool {
            self.disabled
        }
        fn calistod_active(&mut self) -> bool {
            !self.inactive
        }
        fn left_off(&self) -> bool {
            self.left_off
        }
        fn root(&mut self, argv: &[&str]) -> Result<(), String> {
            self.calls.push(format!("root {}", argv.join(" ")));
            self.apply(argv)
        }
        fn person(&mut self) -> Option<Person> {
            self.person.clone()
        }
        fn apps_as(&mut self, person: &Person, on: bool) -> Result<(), String> {
            self.calls.push(format!("apps {} {on}", person.uid));
            if self.fail_apps {
                Err("estado 1".to_owned())
            } else {
                Ok(())
            }
        }
        fn authorise(&mut self) -> bool {
            self.calls.push("password".to_owned());
            !self.wrong_password
        }
        fn sudo(&mut self, argv: &[&str]) -> Result<(), String> {
            self.calls.push(format!("sudo {}", argv.join(" ")));
            self.apply(argv)
        }
    }

    fn ana() -> Option<Person> {
        person_of(1000, "ana:x:1000:1000:Ana:/home/ana:/bin/zsh\n")
    }

    fn root(on: bool, dry_run: bool, fake: &mut Fake) -> (String, Report) {
        let mut said = String::new();
        let report = as_root(on, dry_run, fake, &mut |l| {
            said.push_str(l);
            said.push('\n');
        });
        (said, report)
    }

    fn person(on: bool, dry_run: bool, ask: bool, fake: &mut Fake) -> (String, &'static str) {
        let mut said = String::new();
        let network = network_as_person(on, dry_run, ask, fake, &mut |l| {
            said.push_str(l);
            said.push('\n');
        });
        (said, network)
    }

    #[test]
    fn with_sudo_one_order_does_both_the_applications_first() {
        let mut fake = Fake {
            person: ana(),
            ..Fake::default()
        };
        let (said, report) = root(true, false, &mut fake);
        assert_eq!(fake.calls, ["apps 1000 true", "mark", "stop"]);
        assert!(report.complete());
        assert!(said.contains(copy::PANIC_UNDO));
        assert!(said.contains("no queda ningún bloqueo"));
        assert!(said.contains("Las aplicaciones aisladas de ana arrancan ahora sin perfil"));
        assert!(said.contains("/home/ana/.local/state/calisto/panic"));
    }

    #[test]
    fn without_a_clear_person_only_the_network_and_it_says_so() {
        let mut fake = Fake::default();
        let (said, report) = root(true, false, &mut fake);
        assert_eq!(fake.calls, ["mark", "stop"]);
        assert!(!report.complete());
        assert_eq!(report.network, "applied");
        assert!(said.contains(copy::PANIC_NO_PERSON));
    }

    #[test]
    fn a_failed_half_does_not_stop_the_other() {
        let mut fake = Fake {
            person: ana(),
            fail_stop: true,
            ..Fake::default()
        };
        let (said, report) = root(true, false, &mut fake);
        assert_eq!(fake.calls, ["apps 1000 true", "mark", "stop"]);
        assert_eq!((report.apps, report.network), ("applied", "failed"));
        assert!(said.contains(copy::PANIC_CMD_STOP) && said.contains(copy::PANIC_UNDO));
        let mut fake = Fake {
            person: ana(),
            fail_apps: true,
            ..Fake::default()
        };
        let (said, report) = root(true, false, &mut fake);
        assert_eq!((report.apps, report.network), ("failed", "applied"));
        assert!(said.contains("calisto panic, sin sudo"));
    }

    #[test]
    fn off_with_sudo_undoes_both_halves() {
        let mut fake = Fake {
            person: ana(),
            disabled: true,
            ..Fake::default()
        };
        let (said, report) = root(false, false, &mut fake);
        assert_eq!(
            fake.calls,
            [
                "apps 1000 false",
                "root /usr/bin/rm -f /etc/calisto/disabled /etc/calisto/panic-left-off",
                "root /usr/bin/systemctl restart calistod"
            ]
        );
        assert!(report.complete() && !fake.disabled);
        assert!(said.contains(copy::PANIC_STARTED));
    }

    #[test]
    fn a_calistod_stopped_before_panic_stays_stopped_after_it() {
        let mut fake = Fake {
            person: ana(),
            inactive: true,
            ..Fake::default()
        };
        root(true, false, &mut fake);
        assert!(fake.left_off && fake.disabled);
        fake.calls.clear();
        let (said, report) = root(false, false, &mut fake);
        assert!(report.complete());
        assert!(
            !fake.calls.iter().any(|c| c.contains("restart")),
            "{:?}",
            fake.calls
        );
        assert!(said.contains(copy::PANIC_LEFT_OFF) && !fake.left_off);
    }

    #[test]
    fn off_as_the_person_asks_once_and_says_what_is_left_when_cancelled() {
        let mut fake = Fake {
            disabled: true,
            ..Fake::default()
        };
        let (said, network) = person(false, false, true, &mut fake);
        assert_eq!(network, "applied");
        assert_eq!(
            fake.calls,
            [
                "password",
                "sudo /usr/bin/rm -f /etc/calisto/disabled /etc/calisto/panic-left-off",
                "sudo /usr/bin/systemctl restart calistod"
            ]
        );
        assert!(said.contains(copy::PANIC_STARTED));

        let mut fake = Fake {
            disabled: true,
            wrong_password: true,
            ..Fake::default()
        };
        let (said, network) = person(false, false, true, &mut fake);
        assert_eq!(network, "needs_root");
        assert!(fake.disabled);
        assert!(said.contains(copy::PANIC_NETWORK_STILL_OFF));
        assert!(said.contains(copy::PANIC_CMD_CLEAR) && said.contains(copy::PANIC_CMD_START));

        let mut fake = Fake {
            disabled: true,
            ..Fake::default()
        };
        let (said, network) = person(false, true, true, &mut fake);
        assert_eq!(network, "dry_run");
        assert!(fake.calls.is_empty() && said.contains(copy::PANIC_OFF_ROOT_DRY));
    }

    #[test]
    fn a_dry_run_touches_nothing() {
        let mut fake = Fake {
            person: ana(),
            ..Fake::default()
        };
        for on in [true, false] {
            root(on, true, &mut fake);
            person(on, true, true, &mut fake);
        }
        assert!(fake.calls.is_empty(), "{:?}", fake.calls);
    }

    #[test]
    fn the_person_is_asked_on_a_terminal_and_gets_the_orders_otherwise() {
        let mut fake = Fake::default();
        let (said, network) = person(true, false, true, &mut fake);
        assert_eq!(network, "applied");
        assert_eq!(
            fake.calls,
            [
                "password",
                "sudo /usr/bin/install -D -m 0644 /dev/null /etc/calisto/disabled",
                "sudo /usr/bin/systemctl stop calistod"
            ]
        );
        assert!(said.contains(copy::PANIC_STOPPED));

        for (ask, wrong) in [(false, false), (true, true)] {
            let mut fake = Fake {
                wrong_password: wrong,
                ..Fake::default()
            };
            let (said, network) = person(true, false, ask, &mut fake);
            assert_eq!(network, "needs_root");
            assert!(!fake.calls.iter().any(|c| c.starts_with("sudo")));
            assert!(said.contains(copy::PANIC_CMD_STOP) && said.contains(copy::PANIC_CMD_DISABLE));
        }
    }

    #[test]
    fn without_calistod_nobody_asks_for_a_password() {
        let mut fake = Fake {
            absent: true,
            ..Fake::default()
        };
        let (said, network) = person(true, false, true, &mut fake);
        assert_eq!(network, "absent");
        assert!(fake.calls.is_empty());
        assert!(said.contains(copy::PANIC_NO_CALISTOD));
        // Root neither: the file would only stop Calisto's own changes.
        fake.person = ana();
        let (_, report) = root(true, false, &mut fake);
        assert!(report.complete());
        assert_eq!(fake.calls, ["apps 1000 true"]);
    }

    #[test]
    fn a_second_panic_keeps_what_the_first_found() {
        for as_root in [true, false] {
            let mut fake = Fake {
                person: ana(),
                ..Fake::default()
            };
            assert!(
                fake.twice_then_off(as_root),
                "active before, root {as_root}"
            );
            let mut fake = Fake {
                person: ana(),
                inactive: true,
                ..Fake::default()
            };
            fake.twice_then_off(as_root);
            assert!(
                fake.inactive && !fake.disabled,
                "stopped before, root {as_root}"
            );
        }
    }

    /// A reboot during the panic starts an enabled `calistod` with the switch on: it runs and looks at
    /// nothing, so `--off` has to start it again, also when panic had found it stopped.
    #[test]
    fn off_after_a_reboot_in_panic_starts_calistod_again() {
        for as_root in [true, false] {
            for stopped_before in [false, true] {
                let mut fake = Fake {
                    person: ana(),
                    inactive: stopped_before,
                    ..Fake::default()
                };
                let turn = |on: bool, fake: &mut Fake| {
                    if as_root {
                        root(on, false, fake).0
                    } else {
                        person(on, false, true, fake).0
                    }
                };
                turn(true, &mut fake);
                fake.inactive = false;
                fake.calls.clear();
                let said = turn(false, &mut fake);
                assert!(
                    fake.calls
                        .last()
                        .is_some_and(|c| c.ends_with("systemctl restart calistod")),
                    "root {as_root}, stopped before {stopped_before}: {:?}",
                    fake.calls
                );
                assert!(said.contains(copy::PANIC_STARTED));
                assert!(!said.contains(copy::PANIC_LEFT_OFF));
            }
        }
    }

    #[test]
    fn a_stale_left_off_mark_goes_when_calistod_runs() {
        for as_root in [true, false] {
            // `disabled` removed by hand with the old order; the mark of that panic stayed.
            let mut fake = Fake {
                person: ana(),
                left_off: true,
                ..Fake::default()
            };
            assert!(fake.twice_then_off(as_root), "root {as_root}");
        }
    }

    #[test]
    fn the_person_behind_sudo_is_a_real_one_or_nobody() {
        assert_eq!(sudo_uid(Some("1000")), Some(1000));
        for bad in [
            None,
            Some(""),
            Some("0"),
            Some("-1"),
            Some("+1000"),
            Some("ana"),
            Some("99999999999"),
        ] {
            assert_eq!(sudo_uid(bad), None, "{bad:?}");
        }
        assert_eq!(ana().unwrap().home, "/home/ana");
        for bad in [
            "",
            "ana:x:1001:1000::/home/ana:/bin/sh",
            "ana:x:1000:0::/home/ana:/bin/sh",
            "ana:x:1000:1000::home:/bin/sh",
            "ana:x:1000:1000::/:/bin/sh",
            "ana:x:1000:1000:/home/ana",
            "ana:x:1000:1000::/home/ana:/bin/sh\nbob:x:1000:1000::/home/bob:/bin/sh",
        ] {
            assert_eq!(person_of(1000, bad), None, "{bad}");
        }
    }
}
