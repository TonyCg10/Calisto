//! Antivirus pure rules: verdicts, partial-download names, quick-scan targets, quiet conditions, exemptions.

pub mod allow;
pub mod partial;
pub mod paths;
pub mod quiet;
pub mod targets;
pub mod verdict;

pub use allow::{Allow, AllowEntry, MAX_ALLOW};
pub use partial::is_partial;
pub use quiet::{QuietInputs, quiet_ok};
pub use targets::{
    DirEntry, Kind, Meta, Place, Process, Target, TargetFs, held_targets, quick_targets,
};
pub use verdict::{Verdict, parse_reply};
