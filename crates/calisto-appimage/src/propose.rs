//! Grants the image's files suggest (spec 5.6), each with the file that suggested it. Nothing is applied.

use calisto_proto::{ProfileKey, Proposal};

use crate::x11::{Lib, Scan};

const RULES: [(ProfileKey, &[Lib]); 3] = [
    (ProfileKey::Dri, &[Lib::Gl, Lib::Egl, Lib::Vulkan, Lib::Gbm]),
    (
        ProfileKey::Pulseaudio,
        &[Lib::Pulse, Lib::Asound, Lib::Pipewire, Lib::Sdl2],
    ),
    (
        ProfileKey::Network,
        &[
            Lib::Curl,
            Lib::Ssl,
            Lib::Qt6Network,
            Lib::Qt5Network,
            Lib::Soup,
        ],
    ),
];

/// Electron brings all three; a library match says more, so it comes first.
pub(crate) fn proposals(scan: &Scan, electron: Option<&[String]>) -> Vec<Proposal> {
    RULES
        .iter()
        .filter_map(|(key, libs)| {
            let why = scan
                .first(libs)
                .map(|(path, lib)| format!("{}: {}", path.display(), lib.word()))
                .or_else(|| {
                    electron
                        .and_then(<[String]>::first)
                        .map(|sign| format!("Electron: {sign}"))
                })?;
            Some(Proposal { key: *key, why })
        })
        .collect()
}
