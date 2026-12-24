//! The list of area sources the session service starts.

use calisto_core::Config;

pub mod flatpak;
pub mod portal;

use crate::Source;

/// Sources for this configuration. Each area chunk adds its line below; an area with no
/// source is reported `unavailable` rather than left `starting`.
#[must_use]
pub fn sources(_config: &Config) -> Vec<Box<dyn Source>> {
    // permissions: flatpak (installed apps, overrides) and portal (permission store)
    // sensors:     PipeWire clients, v4l2 devices
    // services:    systemd units over D-Bus
    // listeners:   /proc/net sockets
    // vulnerabilities: advisories (security tracker, arch-audit-style matching)
    // drift:       baseline and setuid scan
    // overview:    folds the others; added last
    vec![Box::new(flatpak::PermissionsSource)]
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
