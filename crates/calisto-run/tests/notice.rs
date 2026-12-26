//! The refusal notice on a private bus: a forged `ActionInvoked` does not open the application unprofiled.
//! Skipped (and said) without `dbus-daemon`.

#![allow(clippy::used_underscore_binding)] // the zbus macro reads every argument, underscore or not

use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Sender};
use std::time::Duration;

use calisto_run::{Choice, notice};
use zbus::blocking::{Connection, connection::Builder};
use zbus::zvariant::OwnedValue;

const PATH: &str = "/org/freedesktop/Notifications";
const NAME: &str = "org.freedesktop.Notifications";

struct Server(Sender<Vec<String>>);

#[zbus::interface(name = "org.freedesktop.Notifications")]
impl Server {
    #[allow(clippy::too_many_arguments)] // the specification's signature
    #[allow(clippy::unused_self)]
    fn notify(
        &self,
        _app: String,
        _replaces: u32,
        _icon: String,
        _summary: String,
        _body: String,
        actions: Vec<String>,
        _hints: HashMap<String, OwnedValue>,
        _timeout: i32,
    ) -> u32 {
        let _ = self.0.send(actions);
        7
    }
}

struct Bus(Child);

impl Drop for Bus {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn bus() -> Option<(Bus, String)> {
    let mut child = Command::new("/usr/bin/dbus-daemon")
        .args(["--session", "--nofork", "--print-address"])
        .arg(format!(
            "--address=unix:tmpdir={}",
            std::env::temp_dir().display()
        ))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let stdout = child.stdout.take()?;
    let bus = Bus(child);
    let mut address = String::new();
    BufReader::new(stdout).read_line(&mut address).ok()?;
    Some((bus, address.trim().to_owned()))
}

fn invoke(connection: &Connection, action: &str) {
    connection
        .emit_signal(None::<()>, PATH, NAME, "ActionInvoked", &(7u32, action))
        .unwrap();
}

#[test]
fn only_the_server_that_showed_the_notice_answers_it() {
    let Some((_bus, address)) = bus() else {
        eprintln!("skipped: no dbus-daemon");
        return;
    };
    let connect = || {
        Builder::address(address.as_str())
            .and_then(Builder::build)
            .unwrap()
    };
    let (shown, wait) = mpsc::channel();
    let server = Builder::address(address.as_str())
        .and_then(|b| b.serve_at(PATH, Server(shown)))
        .and_then(|b| b.name(NAME))
        .and_then(Builder::build)
        .unwrap();
    let launcher = connect();
    let answer = std::thread::spawn(move || {
        notice::refuse(
            &launcher,
            "x no se abrió aislada",
            "motivo",
            "org.calisto.run.x",
        )
    });
    let actions = wait.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(actions[0].starts_with(notice::UNPROFILED));
    // The reply travels while the forger floods, as a box would.
    let forger = connect();
    for _ in 0..50 {
        invoke(&forger, &actions[0]);
    }
    std::thread::sleep(Duration::from_millis(300));
    assert!(!answer.is_finished(), "a forged signal answered the notice");
    invoke(&server, &actions[0]);
    assert_eq!(answer.join().unwrap(), Choice::Unprofiled);
}
