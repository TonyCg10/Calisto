//! The embedded signature (6.1): `gpg --show-keys` names the key, `gpgv` checks it over the digest's hex, both boxed.

use std::fs::File;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use calisto_appimage::elf::Probe;
use calisto_core::appimage::sig;
use calisto_core::fsutil::write_atomic_mode;
use calisto_proto::Reason;

use super::boxed::{self, Sandbox};
use super::{Env, Failure, Scratch};

const DEADLINE: Duration = Duration::from_secs(10);
/// A key export is a few KiB; `key.gpg` is read back up to 64 KiB.
const OUTPUT_CAP: usize = 64 * 1024;
const MAX_UID_CHARS: usize = 256;

/// What the signature says; one that does not verify is a [`Failure`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Checked {
    Unsigned,
    Signed {
        fingerprint: String,
        uid: String,
        /// The public key alone, binary.
        keyring: Vec<u8>,
    },
}

fn bad() -> Failure {
    Failure::new(Reason::BadSignature)
}

pub(crate) fn verify(
    env: &Env,
    image: &File,
    probe: &Probe,
    cancel: &AtomicBool,
) -> Result<Checked, Failure> {
    // Without a signature section there is nothing to verify, whatever key the image carries.
    let Some(signature) = &probe.sig else {
        return Ok(Checked::Unsigned);
    };
    let key = probe.key.as_ref().ok_or_else(bad)?;
    let digest = sig::hex(&sig::digest_input(image, &probe.sig_ranges)?);
    let scratch = Scratch::new(env)?;
    let write =
        |name: &str, bytes: &[u8]| write_atomic_mode(&scratch.path().join(name), bytes, 0o600);
    write("key", key)?;
    write("sig", signature)?;
    write("data", digest.as_bytes())?;

    let boxed = |program: Vec<&str>| {
        let mut words = vec![];
        words.extend(program.iter().map(std::ffi::OsString::from));
        let sandbox = Sandbox {
            binds: vec![(false, scratch.path().to_owned(), "/in")],
            proc: false,
            program: words,
        };
        let output = boxed::run(&env.tools, &sandbox, None, OUTPUT_CAP, DEADLINE, cancel)
            .map_err(|e| Failure::with(Reason::Io, format!("gpg: {e}")))?;
        if output.code == Some(0) {
            Ok(output.stdout)
        } else {
            Err(bad())
        }
    };
    let program = |path: &std::path::Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| Failure::new(Reason::Io))
    };
    let (gpg, gpgv) = (program(&env.tools.gpg)?, program(&env.tools.gpgv)?);
    let home = [
        "--batch",
        "--no-options",
        "--no-autostart",
        "--homedir",
        "/tmp",
    ];

    let mut show = vec![gpg.as_str()];
    show.extend(home);
    show.extend(["--with-colons", "--show-keys", "/in/key"]);
    let (fingerprint, uid) =
        one_public_key(&String::from_utf8_lossy(&boxed(show)?)).ok_or_else(bad)?;

    let keyring = if key.starts_with(b"-----BEGIN") {
        let mut dearmor = vec![gpg.as_str()];
        dearmor.extend(home);
        dearmor.extend(["--output", "-", "--dearmor", "/in/key"]);
        boxed(dearmor)?
    } else {
        key.clone()
    };
    write("keyring", &keyring)?;

    let status = boxed(vec![
        &gpgv,
        "--homedir",
        "/tmp",
        "--keyring",
        "/in/keyring",
        "--status-fd",
        "1",
        "/in/sig",
        "/in/data",
    ])?;
    if !verified_by(&String::from_utf8_lossy(&status), &fingerprint) {
        return Err(bad());
    }
    Ok(Checked::Signed {
        fingerprint,
        uid,
        keyring,
    })
}

/// The fingerprint and first user id of a `--with-colons` listing that holds exactly one public key and no
/// secret one.
fn one_public_key(listing: &str) -> Option<(String, String)> {
    let records: Vec<Vec<&str>> = listing.lines().map(|l| l.split(':').collect()).collect();
    let count = |kind: &str| records.iter().filter(|r| r[0] == kind).count();
    if count("pub") != 1 || count("sec") != 0 {
        return None;
    }
    // The primary key's `fpr` is the first one; subkeys' follow their `sub`.
    let field = |kind: &str| {
        records
            .iter()
            .find(|r| r[0] == kind)
            .and_then(|r| r.get(9).copied())
    };
    let fingerprint = field("fpr")?;
    let plain = fingerprint.len() >= 40 && fingerprint.bytes().all(|b| b.is_ascii_hexdigit());
    let uid: String = field("uid")
        .unwrap_or_default()
        .replace("\\x3a", ":")
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_UID_CHARS)
        .collect();
    plain.then(|| (fingerprint.to_owned(), uid))
}

/// A good signature whose primary key is `fingerprint`.
fn verified_by(status: &str, fingerprint: &str) -> bool {
    let lines = || status.lines().filter_map(|l| l.strip_prefix("[GNUPG:] "));
    lines().any(|l| l.starts_with("GOODSIG "))
        && lines().any(|l| {
            l.strip_prefix("VALIDSIG ")
                .and_then(|rest| rest.split_whitespace().last())
                .is_some_and(|primary| primary.eq_ignore_ascii_case(fingerprint))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appimage_key_listing_takes_one_public_key_only() {
        let fpr = "A".repeat(40);
        let one = format!(
            "pub:-:255:22:::::::::::\nfpr:::::::::{fpr}:\nuid:-::::::::Some\\x3aOne <a@b>:\n"
        );
        assert_eq!(
            one_public_key(&one),
            Some((fpr.clone(), "Some:One <a@b>".to_owned()))
        );
        assert_eq!(one_public_key(&format!("{one}{one}")), None);
        assert_eq!(one_public_key(&one.replace("pub:", "sec:")), None);
        let status = format!("[GNUPG:] GOODSIG X n\n[GNUPG:] VALIDSIG B 1 2 0 4 0 1 10 00 {fpr}\n");
        assert!(verified_by(&status, &fpr));
        assert!(!verified_by(&status, &"C".repeat(40)));
        assert!(!verified_by(&status.replace("GOODSIG", "EXPSIG"), &fpr));
    }
}
