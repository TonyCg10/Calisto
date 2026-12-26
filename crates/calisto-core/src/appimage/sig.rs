//! `AppImage` signature: the digest a `.sha256_sig` signs, and the pin table that decides on a new version (6.2).

use std::fs::File;
use std::io;
use std::ops::Range;
use std::os::unix::fs::FileExt;

use calisto_proto::ReviewKind;
use serde::{Deserialize, Serialize};

use super::store::MAX_IMAGE_BYTES;
use crate::sha256::Sha256;

const CHUNK: usize = 64 * 1024;

/// `key.json`: the signing key the first signed version brought.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pin {
    pub fingerprint: String,
    pub uid: String,
    pub pinned_at: Option<String>,
    /// The version that was first signed with it.
    pub since_version: Option<String>,
}

/// A new image's signature once `gpgv` has had its say; a bad one is refused before this.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigFacts {
    Signed { fingerprint: String, uid: String },
    Unsigned,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Install; `new_pin` is set when this version brings the first signature (the caller stamps it).
    Proceed { new_pin: Option<Pin> },
    /// Nothing is installed until the person accepts.
    Review(ReviewKind),
}

/// The table of spec 6.2.
#[must_use]
pub fn decide(pin: Option<&Pin>, new: &SigFacts) -> Decision {
    match (pin, new) {
        (Some(pin), SigFacts::Signed { fingerprint, .. }) => {
            if pin.fingerprint.eq_ignore_ascii_case(fingerprint) {
                Decision::Proceed { new_pin: None }
            } else {
                Decision::Review(ReviewKind::KeyChanged)
            }
        }
        (Some(_), SigFacts::Unsigned) => Decision::Review(ReviewKind::UnsignedAfterSigned),
        (None, SigFacts::Unsigned) => Decision::Proceed { new_pin: None },
        (None, SigFacts::Signed { fingerprint, uid }) => Decision::Proceed {
            new_pin: Some(Pin {
                fingerprint: fingerprint.clone(),
                uid: uid.clone(),
                pinned_at: None,
                since_version: None,
            }),
        },
    }
}

/// SHA-256 of the file with the two signature sections (`.sha256_sig`, `.sig_key`) read as zeros. The data a
/// signature covers is [`hex`] of it.
///
/// # Errors
/// A read fails, the file is over 2 GiB, or a range does not lie inside the file.
pub fn digest_input(file: &File, sig_ranges: &[Range<u64>; 2]) -> io::Result<[u8; 32]> {
    let length = file.metadata()?.len();
    let inside = |r: &Range<u64>| r.start <= r.end && r.end <= length;
    if length > MAX_IMAGE_BYTES || !sig_ranges.iter().all(inside) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "image over its size cap or a section outside it",
        ));
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; CHUNK];
    let mut offset = 0_u64;
    while offset < length {
        let want = usize::try_from(length - offset).map_or(CHUNK, |left| left.min(CHUNK));
        let read = match file.read_at(&mut buffer[..want], offset) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let end = offset + read as u64;
        for range in sig_ranges {
            let (from, to) = (range.start.max(offset), range.end.min(end));
            if from < to {
                // Both are within `read` bytes of `offset`.
                let at = |point: u64| usize::try_from(point - offset).map_or(read, |p| p.min(read));
                buffer[at(from)..at(to)].fill(0);
            }
        }
        hasher.update(&buffer[..read]);
        offset = end;
    }
    Ok(hasher.finish())
}

/// Lowercase hex: the 64 bytes `gpgv` verifies.
#[must_use]
pub fn hex(digest: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    digest.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signed(fingerprint: &str) -> SigFacts {
        SigFacts::Signed {
            fingerprint: fingerprint.into(),
            uid: "Someone".into(),
        }
    }

    #[test]
    fn signature_table_every_row() {
        let pin = Pin {
            fingerprint: "F".into(),
            uid: "Someone".into(),
            pinned_at: Some("2026-12-26T00:00:00Z".into()),
            since_version: None,
        };
        let proceed = Decision::Proceed { new_pin: None };
        let first = Decision::Proceed {
            new_pin: Some(Pin {
                fingerprint: "G".into(),
                uid: "Someone".into(),
                pinned_at: None,
                since_version: None,
            }),
        };
        let table = [
            (Some(&pin), signed("F"), proceed.clone()),
            (
                Some(&pin),
                signed("G"),
                Decision::Review(ReviewKind::KeyChanged),
            ),
            (
                Some(&pin),
                SigFacts::Unsigned,
                Decision::Review(ReviewKind::UnsignedAfterSigned),
            ),
            (None, SigFacts::Unsigned, proceed),
            (None, signed("G"), first),
        ];
        for (pin, new, want) in table {
            assert_eq!(decide(pin, &new), want, "{pin:?} {new:?}");
        }
    }

    #[test]
    fn digest_input_zero_fills_the_sections() {
        let path = std::env::temp_dir().join(format!("calisto-sig-{}", std::process::id()));
        // Ranges that start, end and cross the read chunks.
        let data: Vec<u8> = (0..200_000_u32).map(|n| (n % 251) as u8 + 1).collect();
        std::fs::write(&path, &data).expect("write");
        let file = File::open(&path).expect("open");
        let ranges = [65_530..65_600, 131_000..199_999];
        let mut zeroed = data.clone();
        zeroed[65_530..65_600].fill(0);
        zeroed[131_000..199_999].fill(0);
        let digest = digest_input(&file, &ranges).expect("digest");
        assert_eq!(hex(&digest), crate::sha256::hex(&zeroed));
        assert_eq!(
            hex(&digest_input(&file, &[0..0, 0..0]).expect("digest")),
            crate::sha256::hex(&data)
        );
        // the backwards range is the input under test: it must be refused
        #[allow(clippy::reversed_empty_ranges)]
        let refused = [[0..200_001, 0..0], [0..0, 9..3]];
        for bad in refused {
            assert!(digest_input(&file, &bad).is_err());
        }
        let _ = std::fs::remove_file(path);
    }
}
