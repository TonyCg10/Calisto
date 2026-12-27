//! Test fixture for `calisto-run`'s exit tests: runs inside a real box and reports what it can reach.
//! `ls DIR…` lists and reads, `tcp ADDR…` connects, `userns` tries a user namespace, `abstract NAME…` connects to
//! abstract sockets, `fds` lists open descriptors, `x11` tries its X server and the host's, `wayland` lists globals.
//! Lines go to `$HOME/report.txt` (the profile's own home), which the test reads from outside.

use std::fs::{self, OpenOptions};
use std::io::Read;
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixListener, UnixStream};
use std::process::Command;
use std::time::Duration;

fn main() {
    let lines = report();
    let path = std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join("report.txt"));
    if let Some(Ok(mut file)) = path.map(|p| OpenOptions::new().create(true).append(true).open(p)) {
        let _ = file.write_all(lines.join("\n").as_bytes());
    }
}

/// Its own server, the host's by abstract name, the Wayland socket, and the names of the X sockets in sight.
fn x11() -> Vec<String> {
    let dir = "/tmp/.X11-unix";
    let display = std::env::var("DISPLAY").unwrap_or_default();
    let own = format!("{dir}/{}", display.replace(':', "X"));
    let mut byte = [0u8; 1];
    let answered = UnixStream::connect(&own).is_ok_and(|mut s| {
        s.write_all(&[b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0])
            .is_ok()
            && s.read_exact(&mut byte).is_ok()
    });
    let host = (0..4).any(|n| {
        UnixAddr::from_abstract_name(format!("{dir}/X{n}"))
            .and_then(|a| UnixStream::connect_addr(&a))
            .is_ok()
    });
    let runtime = std::env::var("XDG_RUNTIME_DIR").unwrap_or_default();
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some()
        || std::path::Path::new(&runtime).join("wayland-0").exists();
    let names: Vec<String> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    vec![
        format!("x11 own {}", if answered { "answered" } else { "refused" }),
        format!("x11 host {}", if host { "connected" } else { "refused" }),
        format!("wayland {}", if wayland { "seen" } else { "none" }),
        format!("x11 sockets {}", names.join(" ")),
    ]
}

// one arm per probe mode
#[allow(clippy::too_many_lines)]
fn report() -> Vec<String> {
    let mut out = Vec::new();
    // Options the launcher puts before the words (an Electron's flags) are not the mode.
    let args: Vec<String> = std::env::args()
        .skip(1)
        .skip_while(|a| a.starts_with("--"))
        .collect();
    let Some((mode, rest)) = args.split_first() else {
        out.push("usage".into());
        return out;
    };
    match mode.as_str() {
        "ls" => {
            // `at:/x`, so that `calisto-run` does not take the folder for a file argument.
            for dir in rest.iter().map(|d| d.strip_prefix("at:").unwrap_or(d)) {
                match fs::read_dir(dir) {
                    Ok(entries) => {
                        let mut read = 0;
                        for entry in entries.flatten() {
                            let mut text = String::new();
                            if fs::File::open(entry.path())
                                .and_then(|mut f| f.read_to_string(&mut text))
                                .is_ok()
                            {
                                read += 1;
                            }
                        }
                        out.push(format!("ls {dir} ok {read}"));
                    }
                    Err(e) => out.push(format!("ls {dir} denied {}", e.kind())),
                }
            }
        }
        "app" => {
            // An AppImage's tree: where `APPDIR` points, and whether the box can change it.
            let dir = std::env::var("APPDIR").unwrap_or_default();
            out.push(format!("appdir {dir}"));
            let written = fs::write(format!("{dir}/written"), "x");
            out.push(format!(
                "write {}",
                written.map_or_else(|e| format!("denied {}", e.kind()), |()| "ok".to_owned())
            ));
            out.push(format!(
                "argv {}",
                std::env::args().collect::<Vec<_>>().join(" ")
            ));
        }
        "tcp" => {
            for addr in rest {
                let result = addr
                    .parse::<SocketAddr>()
                    .map_err(|e| e.to_string())
                    .and_then(|a| {
                        TcpStream::connect_timeout(&a, Duration::from_secs(2))
                            .map_err(|e| e.kind().to_string())
                    });
                match result {
                    Ok(_) => out.push(format!("tcp {addr} connected")),
                    Err(e) => out.push(format!("tcp {addr} failed {e}")),
                }
            }
        }
        "abstract" => {
            for name in rest {
                let host =
                    UnixAddr::from_abstract_name(name).and_then(|a| UnixStream::connect_addr(&a));
                out.push(match host {
                    Ok(_) => "abstract host connected".to_owned(),
                    Err(e) => format!("abstract host refused {}", e.kind()),
                });
                let own = UnixAddr::from_abstract_name(format!("{name}-own")).and_then(|a| {
                    let _listener = UnixListener::bind_addr(&a)?;
                    UnixStream::connect_addr(&a)
                });
                out.push(match own {
                    Ok(_) => "abstract own connected".to_owned(),
                    Err(e) => format!("abstract own refused {}", e.kind()),
                });
            }
        }
        "x11" => out.extend(x11()),
        "fds" => {
            // The listing's own descriptor is one of these and is not reported.
            for entry in fs::read_dir("/proc/self/fd")
                .into_iter()
                .flatten()
                .flatten()
            {
                if let Ok(target) = fs::read_link(entry.path())
                    && !target.starts_with("/proc")
                {
                    out.push(format!(
                        "fd {} {}",
                        entry.file_name().to_string_lossy(),
                        target.display()
                    ));
                }
            }
        }
        "userns" => {
            let status = Command::new("/usr/bin/unshare")
                .args(["--user", "/usr/bin/true"])
                .status();
            match status {
                Ok(s) if s.success() => out.push("userns created".to_owned()),
                Ok(_) | Err(_) => out.push("userns refused".to_owned()),
            }
        }
        "wayland" => match calisto_run::secctx::globals() {
            Ok(globals) => {
                for (interface, _) in globals {
                    out.push(format!("global {interface}"));
                }
            }
            Err(e) => out.push(format!("wayland failed {}", e.reason)),
        },
        _ => out.push("usage".into()),
    }
    out
}
