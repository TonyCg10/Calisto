//! The list of area sources the session service starts.

use calisto_core::Config;

use std::fmt;
use std::sync::Arc;

use crate::Source;

pub mod advisories;
pub mod aur_pending;
pub mod calistod;
pub mod connections;
pub mod drift;
pub mod flatpak;
pub mod flatpak_apps;
pub mod journal;
pub mod listeners;
pub mod overview;
pub mod portal;
pub mod reviews;
pub mod sensors;
pub mod units;

/// A source's collection failed; the text is a diagnostic, not words for a person.
#[derive(Debug)]
pub struct SourceError(pub(crate) String);

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SourceError {}

/// Sources for this configuration. Each area chunk adds its line below; an area with no
/// source is reported `unavailable` rather than left `starting`.
#[must_use]
pub fn sources(_config: &Config) -> Vec<Box<dyn Source>> {
    let state = crate::state_dir();
    let link = calistod::Link::new(calistod::socket_path(), calistod::Backoff::default());
    // permissions: flatpak (installed apps, overrides) and portal (permission store)
    // sensors:     PipeWire clients, v4l2 devices
    // services:    systemd units over D-Bus
    // listeners:   /proc/net sockets
    // vulnerabilities: advisories (security tracker, arch-audit-style matching)
    // drift:       baseline and setuid scan
    // reviews:     foreign packages against the AUR approval record
    // aur_pending: reviews the gate left for a window
    // connections, destinations: calistod's raw destinations, named and marked
    // overview:    folds the others; added last
    vec![
        Box::new(flatpak::PermissionsSource),
        Box::new(flatpak_apps::FlatpakAppsSource),
        Box::new(journal::JournalSource),
        Box::new(sensors::SensorsSource),
        Box::new(advisories::AdvisoriesSource),
        Box::new(units::ServicesSource),
        Box::new(listeners::ListenersSource::with_link(Arc::clone(&link))),
        Box::new(connections::ConnectionsSource::new(
            link,
            connections::Env::system(),
        )),
        Box::new(connections::DestinationsSource),
        Box::new(connections::NetRulesSource),
        Box::new(drift::DriftSource),
        Box::new(reviews::ReviewsSource),
        Box::new(aur_pending::AurPendingSource::new(state.as_deref())),
        Box::new(overview::OverviewSource),
    ]
}

#[cfg(test)]
pub(crate) use testing::ScriptedSource;

#[cfg(test)]
mod testing {
    use std::thread::{self, JoinHandle};

    use calisto_proto::Area;

    use crate::{Context, Source};

    type Script = Box<dyn FnOnce(Context) + Send>;

    /// A source whose thread runs a closure; the skeleton's only source in tests.
    pub(crate) struct ScriptedSource {
        area: Area,
        script: Script,
    }

    impl ScriptedSource {
        pub(crate) fn boxed(
            area: Area,
            script: impl FnOnce(Context) + Send + 'static,
        ) -> Box<dyn Source> {
            Box::new(ScriptedSource {
                area,
                script: Box::new(script),
            })
        }
    }

    impl Source for ScriptedSource {
        fn area(&self) -> Area {
            self.area
        }

        fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
            let ScriptedSource { script, .. } = *self;
            thread::spawn(move || script(ctx))
        }
    }
}
