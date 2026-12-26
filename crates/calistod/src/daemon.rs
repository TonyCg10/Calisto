//! Process entry: options, the kill switch, the loader, the network rules, the resolved thread and the
//! service loop.

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::enforce::Enforcer;
use crate::loader::Kernel;
use crate::log;
use crate::nft::NetlinkRuleset;
use crate::polkit::{Authority, PolkitAuthority};
use crate::resolved::{self, Monitor};
use crate::service::{Net, Paths, Service};
use crate::socket::{self, Command};

pub const DEFAULT_DISABLED: &str = "/etc/calisto/disabled";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/calisto";
const RESOLVED_SOCKET: &str = "/run/systemd/resolve/io.systemd.Resolve.Monitor";
/// `CAP_NET_ADMIN` in `CapEff` of `/proc/self/status`.
const CAP_NET_ADMIN_BIT: u32 = 12;
/// resolved's public socket, beside its monitor.
const RESOLVE_SOCKET_NAME: &str = "io.systemd.Resolve";
/// Names waiting for the lookup thread; one that does not fit is asked again later.
const MAX_ASKS: usize = 256;
const LOOP_TICK: Duration = Duration::from_millis(100);
const MAX_COMMANDS_PER_TICK: usize = 64;

#[derive(Debug, Clone)]
pub struct Options {
    pub socket: PathBuf,
    pub disabled_file: PathBuf,
    /// Where `rules.json` and `starts` live (`StateDirectory=calisto`).
    pub state_dir: PathBuf,
    /// resolved's monitor; the root test points it at a fake that injects an answer.
    pub resolved_socket: PathBuf,
    pub check: bool,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            socket: PathBuf::from(socket::DEFAULT_SOCKET),
            disabled_file: PathBuf::from(DEFAULT_DISABLED),
            state_dir: PathBuf::from(DEFAULT_STATE_DIR),
            resolved_socket: PathBuf::from(RESOLVED_SOCKET),
            check: false,
        }
    }
}

/// `--socket PATH`, `--disabled-file PATH`, `--state-dir PATH`, `--resolved-socket PATH`, `--check`.
///
/// # Errors
/// An unknown flag or a flag without its value.
pub fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Options, String> {
    let mut options = Options::default();
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--socket" => {
                options.socket = args.next().ok_or("--socket needs a path")?.into();
            }
            "--disabled-file" => {
                options.disabled_file = args.next().ok_or("--disabled-file needs a path")?.into();
            }
            "--state-dir" => {
                options.state_dir = args.next().ok_or("--state-dir needs a path")?.into();
            }
            "--resolved-socket" => {
                options.resolved_socket =
                    args.next().ok_or("--resolved-socket needs a path")?.into();
            }
            "--check" => options.check = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(options)
}

#[cfg(feature = "embed")]
fn load_kernel() -> Result<Box<dyn Kernel>, String> {
    crate::loader::AyaKernel::load().map(|k| Box::new(k) as Box<dyn Kernel>)
}

#[cfg(not(feature = "embed"))]
fn load_kernel() -> Result<Box<dyn Kernel>, String> {
    Err("built without the kernel programs".to_owned())
}

fn release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// `--check`: load, attach, print what attached, exit.
fn check(options: &Options) -> i32 {
    if options.disabled_file.exists() {
        println!(
            "disabled: {} exists, nothing attached",
            options.disabled_file.display()
        );
        return 0;
    }
    match load_kernel() {
        Ok(mut kernel) => {
            println!("attached: {}", kernel.attached().join(","));
            println!(
                "tasks: {}",
                kernel
                    .tasks()
                    .map_or_else(|e| format!("error {e}"), |t| t.len().to_string())
            );
            println!(
                "sockets: {}",
                kernel
                    .socks()
                    .map_or_else(|e| format!("error {e}"), |s| s.len().to_string())
            );
            i32::from(kernel.attached().is_empty())
        }
        Err(e) => {
            println!("not loaded: {e}");
            1
        }
    }
}

/// Whether `CapEff` holds `CAP_NET_ADMIN`; the F4 unit does not give it, and calistod then only observes.
fn has_net_admin() -> bool {
    let Ok(status) = std::fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
        .is_some_and(|caps| caps & (1 << CAP_NET_ADMIN_BIT) != 0)
}

/// The table and the kept rules, before the socket opens (B17). Any failure leaves the network open.
fn start_net(options: &Options, disabled: bool) -> Net {
    if disabled {
        return Net::Off(String::new());
    }
    if !has_net_admin() {
        return Net::Off("no CAP_NET_ADMIN".to_owned());
    }
    if let Err(e) = calisto_core::create_dir_mode(&options.state_dir, 0o700) {
        log::warn(&format!("cannot make {}: {e}", options.state_dir.display()));
        return Net::Off(format!("no state directory: {e}"));
    }
    match NetlinkRuleset::open() {
        Ok(ruleset) => Net::Enforce(Box::new(Enforcer::start(
            Box::new(ruleset),
            &options.state_dir,
            Instant::now(),
        ))),
        Err(e) => {
            log::warn(&format!("network rules not available: {e}"));
            Net::Off(e.to_string())
        }
    }
}

/// What the two resolved threads send the service.
enum Learned {
    /// From the monitor or the cache.
    Seen(Vec<(IpAddr, String)>),
    /// The answer to a name a rule asked for.
    Asked {
        name: String,
        pairs: Vec<(IpAddr, String)>,
    },
}

fn resolved_thread(socket: &std::path::Path, names: &mpsc::Sender<Learned>, running: &AtomicBool) {
    let mut wait = Duration::from_secs(1);
    while running.load(Ordering::Acquire) {
        if let Ok(mut monitor) = Monitor::connect(socket) {
            wait = Duration::from_secs(1);
            // After the subscription, so an answer between the two is not lost.
            match resolved::cached(socket) {
                Ok(pairs) if pairs.is_empty() => {}
                Ok(pairs) => {
                    if names.send(Learned::Seen(pairs)).is_err() {
                        return;
                    }
                }
                Err(e) => log::warn(&format!("cannot read resolved's cache: {e}")),
            }
            while running.load(Ordering::Acquire) {
                match monitor.poll() {
                    Ok(pairs) if pairs.is_empty() => {}
                    Ok(pairs) => {
                        if names.send(Learned::Seen(pairs)).is_err() {
                            return;
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        // Reconnect with backoff 1 s to 30 s, checking the stop flag each second.
        for _ in 0..wait.as_secs() {
            if !running.load(Ordering::Acquire) {
                return;
            }
            thread::sleep(Duration::from_secs(1));
        }
        wait = (wait * 2).min(Duration::from_secs(30));
    }
}

/// Asks resolved for the names the rules need, one at a time. A name without an answer (it does not
/// resolve, or there is no network yet) is asked again later by its rule.
fn lookup_thread(
    socket: &std::path::Path,
    asks: &mpsc::Receiver<String>,
    names: &mpsc::Sender<Learned>,
) {
    while let Ok(name) = asks.recv() {
        match resolved::lookup(socket, &name) {
            Ok(pairs) if pairs.is_empty() => {}
            Ok(pairs) => {
                if names.send(Learned::Asked { name, pairs }).is_err() {
                    return;
                }
            }
            Err(e) => log::warn(&format!("cannot ask resolved for a rule's name: {e}")),
        }
    }
}

/// The two threads that talk to resolved; `monitor` is its monitor socket.
fn spawn_resolved(
    monitor: &std::path::Path,
    names: mpsc::Sender<Learned>,
    asks: mpsc::Receiver<String>,
    running: &Arc<AtomicBool>,
) {
    let resolve = monitor.with_file_name(RESOLVE_SOCKET_NAME);
    let answers = names.clone();
    let _ = thread::Builder::new()
        .name("calistod-lookup".to_owned())
        .spawn(move || lookup_thread(&resolve, &asks, &answers));
    let (monitor, flag) = (monitor.to_owned(), Arc::clone(running));
    let _ = thread::Builder::new()
        .name("calistod-resolved".to_owned())
        .spawn(move || resolved_thread(&monitor, &names, &flag));
}

/// Runs until the accept loop ends. Returns the exit code.
#[must_use]
pub fn run(options: &Options) -> i32 {
    if !rustix::process::getuid().is_root() {
        log::warn("refusing to run: not root");
        return 1;
    }
    if options.check {
        return check(options);
    }
    let disabled = options.disabled_file.exists();
    let kernel = if disabled {
        Err(String::new())
    } else {
        load_kernel()
    };
    if let Err(reason) = &kernel
        && !disabled
    {
        log::warn(&format!("kernel programs not loaded: {reason}"));
    }
    let paths = Paths {
        cgroup_root: PathBuf::from("/sys/fs/cgroup"),
        proc_root: PathBuf::from("/proc"),
    };
    let net = start_net(options, disabled);
    let mut kernel = kernel;
    let cgroup_source = kernel.as_mut().ok().and_then(|k| k.take_cgroup_source());
    let mut service = Service::new(kernel, disabled, net, &release(), &paths);
    let authority: Arc<dyn Authority> = match PolkitAuthority::connect() {
        Ok(authority) => Arc::new(authority),
        Err(e) => {
            log::warn(&format!("cannot reach the system bus for polkit: {e}"));
            return 1;
        }
    };
    let bound = match socket::bind(&options.socket) {
        Ok(bound) => Arc::new(bound),
        Err(e) => {
            log::warn(&format!("cannot bind {}: {e}", options.socket.display()));
            return 1;
        }
    };
    let running = Arc::new(AtomicBool::new(true));
    let (tx, rx) = mpsc::channel::<Command>();
    let (names_tx, names_rx) = mpsc::channel();
    let (asks_tx, asks_rx) = mpsc::sync_channel::<String>(MAX_ASKS);
    if let Some(mut source) = cgroup_source {
        let (cgroups_tx, flag) = (tx.clone(), Arc::clone(&running));
        let _ = thread::Builder::new()
            .name("calistod-cgroups".to_owned())
            .spawn(move || {
                while flag.load(Ordering::Acquire) {
                    let events = source.wait(Duration::from_millis(250));
                    if !events.is_empty() && cgroups_tx.send(Command::Cgroups(events)).is_err() {
                        return;
                    }
                }
            });
    }
    if !disabled {
        spawn_resolved(&options.resolved_socket, names_tx, asks_rx, &running);
    }
    {
        let (listening, flag) = (Arc::clone(&bound), Arc::clone(&running));
        let accept = thread::Builder::new()
            .name("calistod-accept".to_owned())
            .spawn(move || {
                socket::accept_loop(&listening, &tx, &authority, &flag, socket::READ_DEADLINE);
                flag.store(false, Ordering::Release);
            });
        if accept.is_err() {
            bound.remove();
            return 1;
        }
    }
    while running.load(Ordering::Acquire) {
        let now = Instant::now();
        match rx.recv_timeout(LOOP_TICK) {
            Ok(command) => service.handle(command, now),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
        for _ in 0..MAX_COMMANDS_PER_TICK {
            match rx.try_recv() {
                Ok(command) => service.handle(command, now),
                Err(_) => break,
            }
        }
        while let Ok(learned) = names_rx.try_recv() {
            match learned {
                Learned::Seen(pairs) => service.add_names(pairs),
                Learned::Asked { name, pairs } => service.add_asked(&name, pairs),
            }
        }
        for name in service.names_to_ask(Instant::now()) {
            let _ = asks_tx.try_send(name);
        }
        service.tick(Instant::now(), unix_now());
    }
    running.store(false, Ordering::Release);
    bound.remove();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake resolved answers a lookup: the thread hands back the name with its address.
    #[test]
    fn the_lookup_thread_returns_the_name_it_was_given() {
        use std::io::{Read, Write};
        let dir = crate::testutil::TempDir::new("lookup");
        let socket = dir.path().join(RESOLVE_SOCKET_NAME);
        let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut byte = [1u8; 1];
            while byte[0] != 0 {
                stream.read_exact(&mut byte).unwrap();
            }
            stream
                .write_all(b"{\"parameters\":{\"addresses\":[{\"address\":[1,2,3,4]}]}}\0")
                .unwrap();
        });
        let (names, learned) = mpsc::channel();
        let (asks, asked) = mpsc::channel();
        asks.send("example.org".to_owned()).unwrap();
        drop(asks);
        lookup_thread(&socket, &asked, &names);
        server.join().unwrap();
        let Ok(Learned::Asked { name, pairs }) = learned.try_recv() else {
            panic!("no answer");
        };
        assert_eq!(name, "example.org");
        assert_eq!(
            pairs,
            [("1.2.3.4".parse().unwrap(), "example.org".to_owned())]
        );
    }

    #[test]
    fn flags_parse_and_unknown_ones_are_refused() {
        let o = parse_args(
            [
                "--socket",
                "/x/s",
                "--disabled-file",
                "/x/d",
                "--state-dir",
                "/x/st",
                "--resolved-socket",
                "/x/r",
                "--check",
            ]
            .map(String::from),
        )
        .unwrap();
        assert_eq!(o.socket, PathBuf::from("/x/s"));
        assert_eq!(o.disabled_file, PathBuf::from("/x/d"));
        assert_eq!(o.state_dir, PathBuf::from("/x/st"));
        assert_eq!(o.resolved_socket, PathBuf::from("/x/r"));
        assert!(o.check);
        assert!(parse_args(["--nope".to_owned()]).is_err());
        assert!(parse_args(["--socket".to_owned()]).is_err());
    }
}
