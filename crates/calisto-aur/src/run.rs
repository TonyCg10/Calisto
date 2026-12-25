//! The `calisto-makepkg` wrapper: classify the call, check the approval, run it in the sandbox.

use std::ffi::{OsStr, OsString};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::AtomicBool;
use std::time::SystemTime;

use calisto_core::aur::{
    Approval, LogEntry, LogEvent, PayloadEntry, PayloadKind, SrcInfo, parse_srcinfo,
};
use calisto_core::read_capped;
use calisto_core::time::rfc3339;

use crate::calls::{Refusal, Stage, classify};
use crate::copy;
use crate::payload_io::{
    Verdict, checked_packagelist, confirm_payload, list_payload, package_label,
};
use crate::sandbox::{
    SandboxSpec, WRITABLE_VARS, capture_sandboxed, check_writable, run_sandboxed, sandbox_env,
    sandbox_home, sandboxed_srcinfo,
};
use crate::{
    content_hash, expire_pending, hash_files, load_record, record_path, update_record,
    write_pending,
};
use calisto_proto::{MAX_LIST, PendingHost, PendingKind, PendingReview, bound_text};

const MAX_SRCINFO: u64 = 256 * 1024;
const RESOLV_CONF: &str = "/etc/resolv.conf";

/// What the wrapper reads from the system, injectable so tests never touch the real one.
#[derive(Debug, Clone)]
pub struct Env {
    /// The real `makepkg`, checked for owner and mode; run unsandboxed only by the kill switch.
    pub makepkg: PathBuf,
    pub bwrap: PathBuf,
    /// Its existence turns Calisto off: `/etc/calisto/disabled`.
    pub kill_switch: PathBuf,
    /// Where payload questions are read, never stdin: `/dev/tty`.
    pub tty: PathBuf,
    /// The approval record; `None` when neither `XDG_STATE_HOME` nor `HOME` is absolute.
    pub record: Option<PathBuf>,
    /// The package directory paru runs `makepkg` in.
    pub cwd: Option<PathBuf>,
    pub home: Option<PathBuf>,
    pub user: Option<OsString>,
    /// The caller's environment; only the sandbox allowlist is passed on.
    pub vars: Vec<(OsString, OsString)>,
}

impl Env {
    #[must_use]
    pub fn from_process() -> Self {
        Self {
            makepkg: PathBuf::from("/usr/bin/makepkg"),
            bwrap: PathBuf::from("/usr/bin/bwrap"),
            kill_switch: PathBuf::from("/etc/calisto/disabled"),
            tty: PathBuf::from("/dev/tty"),
            record: record_path(),
            cwd: std::env::current_dir().ok(),
            home: std::env::var_os("HOME").map(PathBuf::from),
            user: std::env::var_os("USER"),
            vars: std::env::vars_os().collect(),
        }
    }

    fn var(&self, name: &str) -> Option<&OsStr> {
        self.vars
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_os_str())
    }
}

/// Nothing interrupts the wrapper's children but their deadline: there is no signal handler.
static NEVER: AtomicBool = AtomicBool::new(false);

#[derive(Debug, PartialEq, Eq)]
enum Route {
    Unsandboxed,
    Wrapped,
}

fn route(env: &Env) -> Route {
    if std::fs::symlink_metadata(&env.kill_switch).is_ok() {
        Route::Unsandboxed
    } else {
        Route::Wrapped
    }
}

/// Owned by root and writable by nobody else, following a link to its target.
fn makepkg_is_safe(path: &Path) -> bool {
    std::fs::metadata(path)
        .is_ok_and(|m| m.is_file() && m.uid() == 0 && m.permissions().mode() & 0o022 == 0)
}

enum Failure {
    Refused(Refusal),
    Error(String),
}

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        Failure::Refused(refusal)
    }
}

/// What the log and the hints name: the package directory and, once read, its base and version.
struct Context {
    dir: PathBuf,
    pkgbase: String,
    version: String,
}

/// The whole wrapper. Returns the sandboxed `makepkg`'s exit code, or 2 for a refusal.
#[must_use]
pub fn run_wrapper(args: Vec<OsString>, env: &Env) -> u8 {
    let mut ctx = Context {
        dir: env.cwd.clone().unwrap_or_else(|| PathBuf::from(".")),
        pkgbase: String::new(),
        version: String::new(),
    };
    if !makepkg_is_safe(&env.makepkg) {
        return report(env, &ctx, Failure::Refused(Refusal::UnsafeMakepkg));
    }
    if route(env) == Route::Unsandboxed {
        eprintln!("{}", copy::KILL_SWITCH);
        return exec_unsandboxed(env, args);
    }
    match wrap(&args, env, &mut ctx) {
        Ok(code) => code,
        Err(failure) => report(env, &ctx, failure),
    }
}

fn exec_unsandboxed(env: &Env, args: Vec<OsString>) -> u8 {
    let error = Command::new(&env.makepkg).args(args).exec();
    eprintln!(
        "calisto-makepkg: no se pudo ejecutar {}: {error}",
        copy::clean(&env.makepkg.to_string_lossy())
    );
    2
}

fn report(env: &Env, ctx: &Context, failure: Failure) -> u8 {
    let (text, detail) = match failure {
        Failure::Refused(refusal) => (
            copy::refusal(&refusal, &ctx.dir, &env.makepkg),
            refusal_detail(&refusal),
        ),
        Failure::Error(message) => (copy::error(&message, &ctx.dir), format!("error: {message}")),
    };
    eprint!("{text}");
    log(env, ctx, LogEvent::Refused, &detail);
    2
}

fn refusal_detail(refusal: &Refusal) -> String {
    match refusal {
        Refusal::UnknownArguments(args) => format!("unknown_arguments: {args}"),
        Refusal::NotApproved { .. } => "not_approved".to_owned(),
        Refusal::Changed { .. } => "changed".to_owned(),
        Refusal::UnsafeMakepkg => "unsafe_makepkg".to_owned(),
        Refusal::UnsafePath(path) => format!("unsafe_path: {}", path.display()),
        Refusal::NoPkgbuild => "no_pkgbuild".to_owned(),
        Refusal::NoHome => "no_home".to_owned(),
    }
}

fn log(env: &Env, ctx: &Context, event: LogEvent, detail: &str) {
    let Some(path) = &env.record else {
        return;
    };
    let entry = LogEntry {
        at: rfc3339(SystemTime::now()),
        pkgbase: ctx.pkgbase.clone(),
        version: ctx.version.clone(),
        event,
        detail: detail.to_owned(),
    };
    if let Err(e) = update_record(path, |record| record.push_log(entry)) {
        eprintln!("calisto-makepkg: no se pudo escribir el registro: {e}");
    }
}

/// A login name usable as `/home/<user>`.
fn valid_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= 64
        && !user.starts_with(['.', '-'])
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `makepkg --printsrcinfo` of `dir` in the wrapper's offline sandbox: for `calisto aur gate`,
/// which compares it with the `.SRCINFO` file. `None` when the sandbox cannot be set up or fails.
#[must_use]
pub fn sandboxed_srcinfo_of(dir: &Path, env: &Env) -> Option<SrcInfo> {
    let env = Env {
        cwd: Some(dir.to_path_buf()),
        ..env.clone()
    };
    let mut ctx = Context {
        dir: dir.to_path_buf(),
        pkgbase: String::new(),
        version: String::new(),
    };
    let parts = prepare(&env, &mut ctx).ok()?;
    sandboxed_srcinfo(&parts.spec(&env), &NEVER)
}

/// Everything a sandboxed call needs that does not depend on the stage.
struct Prepared {
    dir: PathBuf,
    user: String,
    extra_rw: Vec<PathBuf>,
    extra_ro: Vec<(PathBuf, PathBuf)>,
    vars: Vec<(OsString, OsString)>,
}

impl Prepared {
    /// Where a built package may sit: the package directory and `PKGDEST`, both canonical.
    fn package_roots(&self) -> Vec<PathBuf> {
        let mut roots = vec![self.dir.clone()];
        let pkgdest = self.vars.iter().find(|(name, _)| name == "PKGDEST");
        if let Some((_, value)) = pkgdest {
            roots.push(PathBuf::from(value));
        }
        roots
    }

    fn spec<'a>(&'a self, env: &'a Env) -> SandboxSpec<'a> {
        SandboxSpec {
            bwrap: &env.bwrap,
            dir: &self.dir,
            network: false,
            extra_rw: &self.extra_rw,
            extra_ro: &self.extra_ro,
            home_user: &self.user,
            env: &self.vars,
        }
    }
}

fn prepare(env: &Env, ctx: &mut Context) -> Result<Prepared, Failure> {
    let home = env
        .home
        .as_deref()
        .filter(|h| h.is_absolute())
        .ok_or(Refusal::NoHome)?;
    let user = env
        .user
        .as_deref()
        .and_then(OsStr::to_str)
        .filter(|u| valid_user(u))
        .ok_or(Refusal::NoHome)?;
    let cwd = env
        .cwd
        .as_deref()
        .ok_or_else(|| Failure::Error("no se pudo leer el directorio actual.".to_owned()))?;
    // bwrap follows a symlinked source; the checks and the binds use the target.
    let dir = std::fs::canonicalize(cwd).map_err(|e| {
        Failure::Error(format!(
            "no se pudo resolver {}: {e}",
            copy::clean(&cwd.to_string_lossy())
        ))
    })?;
    ctx.dir.clone_from(&dir);
    if !std::fs::symlink_metadata(dir.join("PKGBUILD")).is_ok_and(|m| m.is_file()) {
        return Err(Refusal::NoPkgbuild.into());
    }
    let runtime = env
        .var("XDG_RUNTIME_DIR")
        .map(Path::new)
        .filter(|p| p.is_absolute());
    check_writable(&dir, home, runtime)?;
    let (extra_rw, vars) = writable_extras(env, &dir, home, runtime)?;
    let config_home = env
        .var("XDG_CONFIG_HOME")
        .map(Path::new)
        .filter(|p| p.is_absolute());
    let readonly = readonly_extras(home, config_home, user, Path::new(RESOLV_CONF));
    Ok(Prepared {
        dir,
        user: user.to_owned(),
        extra_rw,
        extra_ro: readonly,
        vars,
    })
}

fn wrap(args: &[OsString], env: &Env, ctx: &mut Context) -> Result<u8, Failure> {
    let call = classify(args)?;
    let prepared = prepare(env, ctx)?;
    let dir = prepared.dir.clone();
    let offline = prepared.spec(env);
    if call.stage == Stage::ReadOnly {
        if call.argv.iter().any(|a| a == "--packagelist") {
            return packagelist(env, ctx, &prepared, &offline, &call.argv);
        }
        return run(&offline, &call.argv);
    }
    let srcinfo = local_srcinfo(&dir)
        .or_else(|| sandboxed_srcinfo(&offline, &NEVER))
        .ok_or_else(|| Failure::Error("no se pudo leer el pkgbase del paquete.".to_owned()))?;
    ctx.pkgbase.clone_from(&srcinfo.pkgbase);
    ctx.version.clone_from(&srcinfo.version);
    let record = env.record.as_deref().ok_or_else(|| {
        Failure::Error("no hay registro de aprobaciones: falta XDG_STATE_HOME o HOME.".to_owned())
    })?;
    let approval = approved(&dir, record, &srcinfo.pkgbase)?;
    let network = call.stage == Stage::Fetch || approval.network_in_build;
    let code = run(&SandboxSpec { network, ..offline }, &call.argv)?;
    if call.stage != Stage::Build {
        return Ok(code);
    }
    log(env, ctx, LogEvent::Built, &format!("exit {code}"));
    if code != 0 {
        // 128 and above is a signal (Ctrl-C), not a build that may have wanted the network.
        if !network && code < 128 {
            eprintln!("{}", copy::network_hint(&copy::clean(&srcinfo.pkgbase)));
        }
        return Ok(code);
    }
    Ok(review_payload(
        env,
        ctx,
        &offline,
        &call.argv,
        &approval,
        &prepared.package_roots(),
    ))
}

/// paru installs the paths this call prints, so the wrapper checks them, passes them on and
/// keeps them with the approval of this exact content for the payload review after the build.
fn packagelist(
    env: &Env,
    ctx: &mut Context,
    prepared: &Prepared,
    offline: &SandboxSpec,
    argv: &[OsString],
) -> Result<u8, Failure> {
    let listing = capture_sandboxed(offline, argv, &NEVER)
        .map_err(|e| Failure::Error(format!("no se pudo listar los paquetes: {e}")))?;
    let paths = checked_packagelist(&listing, &prepared.package_roots())
        .map_err(|e| Failure::Error(format!("lista de paquetes rechazada: {e}")))?;
    let dir = &prepared.dir;
    let srcinfo = local_srcinfo(dir).or_else(|| sandboxed_srcinfo(offline, &NEVER));
    if let Some(srcinfo) = &srcinfo {
        ctx.pkgbase.clone_from(&srcinfo.pkgbase);
        ctx.version.clone_from(&srcinfo.version);
    }
    if let (Some(srcinfo), Some(record)) = (&srcinfo, env.record.as_deref()) {
        let content = hash_files(dir, &NEVER).and_then(|files| content_hash(&files, &NEVER));
        if let Ok(content) = content {
            let saved: Vec<String> = paths
                .iter()
                .map(|p| p.to_string_lossy().into_owned())
                .collect();
            update_record(record, |r| {
                if let Some(approval) = r.packages.get_mut(&srcinfo.pkgbase)
                    && approval.content == content
                {
                    approval.packagelist = saved;
                }
            })
            .map_err(|e| Failure::Error(format!("no se pudo guardar la lista de paquetes: {e}")))?;
        }
    }
    // paru installs packages that already exist without building them again, and a
    // `prepare()` or a declined earlier build can leave one: review those now.
    let existing: Vec<PathBuf> = paths.iter().filter(|p| is_file(p)).cloned().collect();
    if !existing.is_empty() {
        let (Some(srcinfo), Some(record)) = (&srcinfo, env.record.as_deref()) else {
            return Err(Failure::Error(
                "hay paquetes ya compilados y no se pudo comprobar su aprobación.".to_owned(),
            ));
        };
        let approval = approved(dir, record, &srcinfo.pkgbase)?;
        let code = confirm_listed(env, ctx, &approval, &payload_of(&existing)?);
        if code != 0 {
            return Ok(code);
        }
    }
    // The checked paths, not the raw output: they are what was reviewed.
    let mut text = String::new();
    for path in &paths {
        text.push_str(&path.to_string_lossy());
        text.push('\n');
    }
    let mut stdout = io::stdout();
    stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
        .map_err(|e| Failure::Error(format!("no se pudo escribir la lista: {e}")))?;
    Ok(0)
}

fn run(spec: &SandboxSpec, args: &[OsString]) -> Result<u8, Failure> {
    run_sandboxed(spec, args)
        .map(exit_code)
        .map_err(|e| Failure::Error(format!("no se pudo iniciar bwrap: {e}")))
}

fn exit_code(status: ExitStatus) -> u8 {
    match status.code() {
        Some(code) => u8::try_from(code).unwrap_or(1),
        None => status
            .signal()
            .and_then(|signal| u8::try_from(128 + signal).ok())
            .unwrap_or(1),
    }
}

fn local_srcinfo(dir: &Path) -> Option<SrcInfo> {
    let path = dir.join(".SRCINFO");
    if !std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) {
        return None;
    }
    let bytes = read_capped(&path, MAX_SRCINFO).ok()?;
    parse_srcinfo(&String::from_utf8_lossy(&bytes)).ok()
}

fn approved(dir: &Path, record: &Path, pkgbase: &str) -> Result<Approval, Failure> {
    let record = load_record(record);
    let Some(approval) = record.packages.get(pkgbase) else {
        return Err(Refusal::NotApproved {
            pkgbase: pkgbase.to_owned(),
        }
        .into());
    };
    let hashed = hash_files(dir, &NEVER).and_then(|files| content_hash(&files, &NEVER));
    let content = hashed.map_err(|e| {
        Failure::Error(format!("no se pudo calcular el contenido del paquete: {e}"))
    })?;
    if content != approval.content {
        return Err(Refusal::Changed {
            pkgbase: pkgbase.to_owned(),
        }
        .into());
    }
    Ok(approval.clone())
}

type EnvVars = Vec<(OsString, OsString)>;

/// `PKGDEST`, `SRCDEST`, `BUILDDIR`, `SRCPKGDEST`, `LOGDEST`: checked as written, created,
/// checked again once canonical, and passed to the sandbox as the canonical path it is bound at.
/// One the environment lacks is set to the package directory, makepkg's own default: makepkg
/// lets the environment win over `makepkg.conf`, whose directories are not bound.
fn writable_extras(
    env: &Env,
    dir: &Path,
    home: &Path,
    runtime: Option<&Path>,
) -> Result<(Vec<PathBuf>, EnvVars), Failure> {
    let mut vars = sandbox_env(&env.vars);
    let mut dirs = Vec::new();
    for name in WRITABLE_VARS {
        let Some(value) = env.var(name).filter(|v| !v.is_empty()) else {
            vars.retain(|(key, _)| key != name);
            vars.push((name.into(), dir.as_os_str().to_owned()));
            continue;
        };
        let path = PathBuf::from(value);
        if path.components().any(|c| c == Component::ParentDir) {
            return Err(Refusal::UnsafePath(path).into());
        }
        check_writable(&path, home, runtime)?;
        let canonical = std::fs::create_dir_all(&path)
            .and_then(|()| std::fs::canonicalize(&path))
            .map_err(|e| {
                Failure::Error(format!(
                    "no se pudo preparar {name}={}: {e}",
                    copy::clean(&path.to_string_lossy())
                ))
            })?;
        check_writable(&canonical, home, runtime)?;
        for (key, slot) in &mut vars {
            if key == name {
                *slot = canonical.clone().into_os_string();
            }
        }
        if !dirs.contains(&canonical) {
            dirs.push(canonical);
        }
    }
    Ok((dirs, vars))
}

fn is_regular(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

/// The author's `makepkg.conf` files, their public `gpg` keyring and trust database (never the
/// private keys or an agent socket), and the target of a symlinked `resolv.conf`.
fn readonly_extras(
    home: &Path,
    config_home: Option<&Path>,
    user: &str,
    resolv: &Path,
) -> Vec<(PathBuf, PathBuf)> {
    let inside = PathBuf::from(sandbox_home(user));
    let mut out = Vec::new();
    let config = config_home.map_or_else(|| home.join(".config"), Path::to_path_buf);
    let confs = [
        (home.join(".makepkg.conf"), inside.join(".makepkg.conf")),
        (
            config.join("pacman/makepkg.conf"),
            inside.join(".config/pacman/makepkg.conf"),
        ),
    ];
    for (source, destination) in confs {
        if let Ok(target) = std::fs::canonicalize(&source)
            && is_regular(&target)
        {
            out.push((target, destination));
        }
    }
    for name in ["pubring.kbx", "trustdb.gpg"] {
        let source = home.join(".gnupg").join(name);
        if is_regular(&source) {
            out.push((source, inside.join(".gnupg").join(name)));
        }
    }
    if std::fs::symlink_metadata(resolv).is_ok_and(|m| m.file_type().is_symlink())
        && let Ok(target) = std::fs::canonicalize(resolv)
        && is_regular(&target)
    {
        out.push((target.clone(), target));
    }
    out
}

fn config_args(argv: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::new();
    let mut iter = argv.iter();
    while let Some(arg) = iter.next() {
        if arg == "--config" {
            out.push(arg.clone());
            out.extend(iter.next().cloned());
        } else if arg.to_str().is_some_and(|a| a.starts_with("--config=")) {
            out.push(arg.clone());
        }
    }
    out
}

/// Lists what the build produced and asks for kinds of privileged payload not approved before.
/// Any failure is 2: paru then does not install.
fn review_payload(
    env: &Env,
    ctx: &Context,
    offline: &SandboxSpec,
    argv: &[OsString],
    approval: &Approval,
    roots: &[PathBuf],
) -> u8 {
    match built_payload(env, offline, argv, approval, roots) {
        Ok(listed) => confirm_listed(env, ctx, approval, &listed),
        Err(failure) => report(env, ctx, failure),
    }
}

/// Asks for the kinds of privileged payload in `listed` not approved before: 0 to install, 2 not.
fn confirm_listed(
    env: &Env,
    ctx: &Context,
    approval: &Approval,
    listed: &[(String, Vec<PayloadEntry>)],
) -> u8 {
    let verdict = confirm_payload(listed, &approval.payload, &env.tty, &mut io::stderr());
    match verdict {
        Verdict::Known => 0,
        Verdict::Accepted(new) => {
            accept_payload(env, ctx, approval, &new);
            0
        }
        Verdict::NoTerminal(new) => {
            // A window can answer what the terminal could not be asked.
            match save_pending_payload(env, ctx, approval, &new) {
                Ok(()) => eprintln!("{}", copy::PAYLOAD_PENDING),
                Err(e) => {
                    eprintln!("calisto-makepkg: no se pudo guardar la revisión pendiente: {e}");
                }
            }
            log(
                env,
                ctx,
                LogEvent::Refused,
                &format!("payload: {}", kinds(&new)),
            );
            2
        }
        Verdict::Declined(new) => {
            log(
                env,
                ctx,
                LogEvent::Refused,
                &format!("payload: {}", kinds(&new)),
            );
            2
        }
    }
}

/// Records the new payload kinds as a pending review of the approved content, for a window to
/// answer; approving it adds the kinds to the approval, and paru builds again.
fn save_pending_payload(
    env: &Env,
    ctx: &Context,
    approval: &Approval,
    new: &[PayloadKind],
) -> io::Result<()> {
    let state = env
        .record
        .as_deref()
        .and_then(Path::parent)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no record directory"))?;
    let now = SystemTime::now();
    let _ = expire_pending(state, now);
    let hosts = approval
        .hosts
        .iter()
        .take(MAX_LIST)
        .map(|name| PendingHost {
            name: bound_text(name),
            new: false,
        })
        .collect();
    write_pending(
        state,
        &PendingReview {
            key: approval.pkgbase.clone(),
            pkgbase: approval.pkgbase.clone(),
            version: bound_text(&approval.version),
            kind: PendingKind::Payload,
            dir: std::fs::canonicalize(&ctx.dir)?
                .to_string_lossy()
                .into_owned(),
            content_hash: approval.content.clone(),
            warnings: Vec::new(),
            warnings_more: 0,
            hosts,
            hosts_more: u32::try_from(approval.hosts.len().saturating_sub(MAX_LIST))
                .unwrap_or(u32::MAX),
            payload_kinds: new.iter().map(|k| k.as_str().to_owned()).collect(),
            maintainer: approval.maintainer.as_deref().map(bound_text),
            created: rfc3339(now),
        },
    )
}

/// The payload of every package paru will install: the paths its own earlier `--packagelist`
/// got, each of which must now be a built file whoever wrote it (a `prepare()` can leave one
/// the content hash does not cover), plus the built paths a fresh list names.
fn built_payload(
    env: &Env,
    offline: &SandboxSpec,
    argv: &[OsString],
    approval: &Approval,
    roots: &[PathBuf],
) -> Result<Vec<(String, Vec<PayloadEntry>)>, Failure> {
    let mut list_args: Vec<OsString> = vec!["--packagelist".into(), "--ignorearch".into()];
    list_args.extend(config_args(argv));
    let listing = capture_sandboxed(offline, &list_args, &NEVER)
        .map_err(|e| Failure::Error(format!("no se pudo listar los paquetes compilados: {e}")))?;
    let fresh = checked_packagelist(&listing, roots)
        .map_err(|e| Failure::Error(format!("lista de paquetes rechazada: {e}")))?;
    let saved = env
        .record
        .as_deref()
        .map(load_record)
        .and_then(|r| r.packages.get(&approval.pkgbase).cloned())
        .filter(|current| current.content == approval.content)
        .map(|current| current.packagelist)
        .unwrap_or_default();
    // makepkg lists `<pkgbase>-debug` whenever `debug` is on but makes it only when there are
    // symbols; paru skips a debug package that is not there.
    let debug = format!("{}-debug-", approval.pkgbase);
    let mut packages: Vec<PathBuf> = Vec::new();
    for path in saved.iter().map(PathBuf::from) {
        let is_debug = path
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with(&debug));
        if !is_file(&path) && is_debug {
            continue;
        }
        if !is_file(&path) {
            return Err(Failure::Error(format!(
                "falta el paquete que paru instalaría: {}",
                copy::clean(&path.to_string_lossy())
            )));
        }
        packages.push(path);
    }
    for path in fresh {
        if !packages.contains(&path) && is_file(&path) {
            packages.push(path);
        }
    }
    if packages.is_empty() {
        return Err(Failure::Error(
            "no se encontró ningún paquete compilado.".to_owned(),
        ));
    }
    payload_of(&packages)
}

fn is_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

fn payload_of(packages: &[PathBuf]) -> Result<Vec<(String, Vec<PayloadEntry>)>, Failure> {
    packages
        .iter()
        .map(|package| {
            list_payload(package, &NEVER)
                .map(|entries| (package_label(package), entries))
                .map_err(|e| {
                    Failure::Error(format!(
                        "no se pudo leer {}: {e}",
                        copy::clean(&package.to_string_lossy())
                    ))
                })
        })
        .collect()
}

fn kinds(kinds: &[PayloadKind]) -> String {
    kinds
        .iter()
        .map(|k| k.as_str())
        .collect::<Vec<_>>()
        .join(",")
}

fn accept_payload(env: &Env, ctx: &Context, approval: &Approval, new: &[PayloadKind]) {
    let Some(path) = &env.record else {
        return;
    };
    let entry = LogEntry {
        at: rfc3339(SystemTime::now()),
        pkgbase: ctx.pkgbase.clone(),
        version: ctx.version.clone(),
        event: LogEvent::PayloadAccepted,
        detail: kinds(new),
    };
    let saved = update_record(path, |record| {
        // Only onto the approval that was checked: a re-review in between replaced it.
        if let Some(current) = record.packages.get_mut(&approval.pkgbase)
            && current.content == approval.content
        {
            current.payload.extend_from_slice(new);
            current.payload.sort();
            current.payload.dedup();
        }
        record.push_log(entry);
    });
    if let Err(e) = saved {
        eprintln!("calisto-makepkg: no se pudo guardar la carga aceptada: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use calisto_core::aur::Record;
    use std::collections::BTreeMap;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("calisto-aur-run-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    const SRCINFO: &str =
        "pkgbase = toy\n\tpkgver = 1\n\tpkgrel = 1\n\tarch = any\n\npkgname = toy\n";

    /// A package that is never sourced: these tests stop before any sandbox runs.
    fn fixture(tag: &str) -> (PathBuf, Env) {
        let root = temp_dir(tag);
        let pkg = root.join("pkg");
        let home = root.join("home/alice");
        std::fs::create_dir_all(&pkg).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(pkg.join("PKGBUILD"), "pkgname=toy\n").unwrap();
        std::fs::write(pkg.join(".SRCINFO"), SRCINFO).unwrap();
        let env = Env {
            makepkg: PathBuf::from("/usr/bin/true"),
            bwrap: root.join("no-bwrap"),
            kill_switch: root.join("disabled"),
            tty: root.join("no-tty"),
            record: Some(root.join("state/approvals.json")),
            cwd: Some(pkg),
            home: Some(home),
            user: Some("alice".into()),
            vars: Vec::new(),
        };
        (root, env)
    }

    #[test]
    fn payload_without_tty_writes_pending_payload() {
        let (root, env) = fixture("pending-payload");
        let ctx = Context {
            dir: env.cwd.clone().unwrap(),
            pkgbase: "toy".to_owned(),
            version: "1-1".to_owned(),
        };
        let approval = Approval {
            pkgbase: "toy".to_owned(),
            content: "a".repeat(64),
            version: "1-1".to_owned(),
            hosts: vec!["example.org".to_owned()],
            maintainer: Some("alice".to_owned()),
            ..Approval::default()
        };
        let listed = vec![(
            "toy 1-1".to_owned(),
            vec![PayloadEntry {
                kind: PayloadKind::Setuid,
                path: "usr/bin/toy-helper".into(),
            }],
        )];
        // No terminal at `env.tty`: the build is refused and the question is left for a window.
        assert_eq!(confirm_listed(&env, &ctx, &approval, &listed), 2);
        let state = env.record.as_deref().unwrap().parent().unwrap();
        let review = crate::get_pending(state, "toy").unwrap();
        assert_eq!(review.kind, PendingKind::Payload);
        assert_eq!(review.payload_kinds, ["setuid"]);
        assert_eq!(review.content_hash, approval.content);
        assert_eq!(review.version, "1-1");
        assert!(review.warnings.is_empty());
        assert_eq!(review.hosts[0].name, "example.org");
        // A kind already approved needs no review.
        let known = Approval {
            payload: vec![PayloadKind::Setuid],
            ..approval
        };
        let _ = crate::take_pending(state, "toy");
        assert_eq!(confirm_listed(&env, &ctx, &known, &listed), 0);
        assert!(crate::get_pending(state, "toy").is_none());
        let _ = std::fs::remove_dir_all(root);
    }

    fn args(line: &str) -> Vec<OsString> {
        line.split_whitespace().map(OsString::from).collect()
    }

    fn outcome(line: &str, env: &Env) -> Result<u8, Failure> {
        let mut ctx = Context {
            dir: PathBuf::new(),
            pkgbase: String::new(),
            version: String::new(),
        };
        wrap(&args(line), env, &mut ctx)
    }

    fn refusal(line: &str, env: &Env) -> Option<Refusal> {
        match outcome(line, env) {
            Err(Failure::Refused(refusal)) => Some(refusal),
            _ => None,
        }
    }

    fn approve(env: &Env, content: &str) {
        let mut record = Record::default();
        record.packages.insert(
            "toy".into(),
            Approval {
                pkgbase: "toy".into(),
                content: content.into(),
                ..Approval::default()
            },
        );
        crate::save_record(env.record.as_deref().unwrap(), &record).unwrap();
    }

    fn digest(dir: &Path) -> String {
        let never = AtomicBool::new(false);
        let files: BTreeMap<String, String> = hash_files(dir, &never).unwrap();
        content_hash(&files, &never).unwrap()
    }

    #[test]
    fn makepkg_must_be_owned_by_root_and_not_writable() {
        assert!(makepkg_is_safe(Path::new("/usr/bin/true")));
        let root = temp_dir("owner");
        let fake = root.join("makepkg");
        std::fs::write(&fake, "#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(!makepkg_is_safe(&fake));
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).unwrap();
        let ours = std::fs::metadata(&fake).unwrap().uid() == 0;
        assert_eq!(makepkg_is_safe(&fake), ours);
        assert!(!makepkg_is_safe(&root.join("missing")));
        assert!(!makepkg_is_safe(&root));
        let (fixture_root, mut env) = fixture("owner-env");
        env.makepkg = fake;
        if !ours {
            assert_eq!(run_wrapper(args("--printsrcinfo"), &env), 2);
        }
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(fixture_root);
    }

    #[test]
    fn unapproved_and_changed_are_refused() {
        let (root, env) = fixture("approval");
        let pkg = env.cwd.clone().unwrap();
        for line in [
            "-ofA -C",
            "--verifysource -Af -Cc",
            "-feA --noconfirm --noprepare --holdver -c",
        ] {
            assert_eq!(
                refusal(line, &env),
                Some(Refusal::NotApproved {
                    pkgbase: "toy".into()
                }),
                "{line}"
            );
        }
        approve(&env, &digest(&pkg));
        // Approved: the call goes to bwrap, which is missing here; there is no other way to run.
        match outcome("-ofA -C", &env) {
            Err(Failure::Error(message)) => assert!(message.contains("bwrap"), "{message}"),
            _ => panic!("expected a bwrap error"),
        }
        std::fs::write(pkg.join("PKGBUILD"), "pkgname=toy\nbuild() { :; }\n").unwrap();
        assert_eq!(
            refusal("-feA --noconfirm --noprepare --holdver -c", &env),
            Some(Refusal::Changed {
                pkgbase: "toy".into()
            })
        );
        assert_eq!(run_wrapper(args("-ofA -C"), &env), 2);
        let record = load_record(env.record.as_deref().unwrap());
        let last = record.log.last().unwrap();
        assert_eq!(
            (last.event, last.pkgbase.as_str(), last.detail.as_str()),
            (LogEvent::Refused, "toy", "changed")
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn kill_switch_is_the_only_unsandboxed_path() {
        let (root, env) = fixture("kill");
        assert_eq!(route(&env), Route::Wrapped);
        // Without the switch, every call ends in a refusal or at the missing bwrap.
        for line in [
            "--printsrcinfo",
            "--verifysource -Af -Cc",
            "-ofA -C",
            "--packagelist --ignorearch",
            "-feA --noconfirm --noprepare --holdver -c",
            "-si",
            "",
        ] {
            assert_eq!(run_wrapper(args(line), &env), 2, "{line}");
        }
        std::fs::write(&env.kill_switch, b"").unwrap();
        assert_eq!(route(&env), Route::Unsandboxed);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn unsafe_directories_are_refused_before_they_are_created() {
        let (root, mut env) = fixture("paths");
        let home = env.home.clone().unwrap();
        let ssh = home.join(".ssh/out");
        env.vars = vec![("PKGDEST".into(), ssh.clone().into())];
        assert_eq!(
            refusal("--printsrcinfo", &env),
            Some(Refusal::UnsafePath(ssh.clone()))
        );
        assert!(!ssh.exists());
        env.vars = vec![("BUILDDIR".into(), home.join("x/../.gnupg").into())];
        assert!(matches!(
            refusal("--printsrcinfo", &env),
            Some(Refusal::UnsafePath(_))
        ));
        env.vars = Vec::new();
        env.cwd = Some(home.clone());
        std::fs::write(home.join("PKGBUILD"), "").unwrap();
        assert_eq!(
            refusal("--printsrcinfo", &env),
            Some(Refusal::UnsafePath(std::fs::canonicalize(&home).unwrap()))
        );
        env.cwd = Some(root.clone());
        assert_eq!(refusal("--printsrcinfo", &env), Some(Refusal::NoPkgbuild));
        env.home = Some(PathBuf::from("home/alice"));
        assert_eq!(refusal("--printsrcinfo", &env), Some(Refusal::NoHome));
        env.home = Some(home);
        env.user = Some("../root".into());
        assert_eq!(refusal("--printsrcinfo", &env), Some(Refusal::NoHome));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn gnupg_private_material_is_never_bound() {
        let root = temp_dir("gnupg");
        let home = root.join("home/alice");
        let gnupg = home.join(".gnupg");
        std::fs::create_dir_all(gnupg.join("private-keys-v1.d")).unwrap();
        std::fs::write(gnupg.join("private-keys-v1.d/key.key"), "secret").unwrap();
        std::fs::write(gnupg.join("secring.gpg"), "secret").unwrap();
        std::fs::write(gnupg.join("S.gpg-agent"), "").unwrap();
        std::fs::write(gnupg.join("trustdb.gpg"), "trust").unwrap();
        // A public keyring that is a link to the private keys is not bound either.
        std::os::unix::fs::symlink(gnupg.join("secring.gpg"), gnupg.join("pubring.kbx")).unwrap();
        std::fs::create_dir_all(home.join(".config/pacman")).unwrap();
        std::fs::write(home.join(".config/pacman/makepkg.conf"), "").unwrap();
        let resolv = root.join("resolv.conf");
        let stub = root.join("stub-resolv.conf");
        std::fs::write(&stub, "nameserver 127.0.0.53\n").unwrap();
        std::os::unix::fs::symlink(&stub, &resolv).unwrap();
        let extras = readonly_extras(&home, None, "alice", &resolv);
        let stub = std::fs::canonicalize(&stub).unwrap();
        let conf = std::fs::canonicalize(home.join(".config/pacman/makepkg.conf")).unwrap();
        assert_eq!(
            extras,
            [
                (
                    conf,
                    PathBuf::from("/home/alice/.config/pacman/makepkg.conf")
                ),
                (
                    gnupg.join("trustdb.gpg"),
                    PathBuf::from("/home/alice/.gnupg/trustdb.gpg")
                ),
                (stub.clone(), stub),
            ]
        );
        let spec = SandboxSpec {
            bwrap: Path::new("/usr/bin/bwrap"),
            dir: &root,
            network: false,
            extra_rw: &[],
            extra_ro: &extras,
            home_user: "alice",
            env: &[],
        };
        let argv = crate::sandbox::bwrap_argv(&spec, &[]);
        for arg in &argv {
            let arg = arg.to_string_lossy();
            assert!(
                !arg.contains("private-keys") && !arg.contains("secring") && !arg.contains("S.gpg"),
                "{arg}"
            );
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn config_arguments_are_forwarded_to_the_package_list() {
        assert_eq!(
            config_args(&args("--config /a.conf -feA --noprepare --config=/b.conf")),
            args("--config /a.conf --config=/b.conf")
        );
    }
}
