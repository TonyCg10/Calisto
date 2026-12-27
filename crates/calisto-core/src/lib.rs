//! Calisto core: pure rules shared by the service and the command line.

pub mod actions;
pub mod advisories;
pub mod appimage;
pub mod aur;
pub mod child;
pub mod config;
pub mod drift;
pub mod flatpak;
pub mod flatpak_edit;
pub mod flatpak_view;
pub mod fsutil;
pub mod identity;
pub mod journal;
pub mod net;
pub mod netrule;
pub mod overview;
pub mod panic;
pub mod pipewire;
pub mod portal;
pub mod procnet;
pub mod profile;
pub mod profile_files;
pub mod protected;
pub mod qstore;
pub mod quarantine;
pub mod scan;
pub mod sha256;
pub mod store;
pub mod time;
pub mod unit_actions;
pub mod unit_graph;
pub mod units;
pub mod vercmp;

pub use actions::{
    AurStore, DirState, Fail, IdState, KnownStore, PortalStore, Roots, ScanRoots,
    run as run_actions,
};
pub use advisories::{AdvisoryError, Group, MAX_GROUPS, findings, parse_tracker};
pub use child::{
    ChildError, ChildSpec, Output, RunAs, StreamChild, run_child, run_child_as, run_child_output,
    run_child_with_input,
};
pub use config::{
    ActionsConfig, AppimageConfig, AvConfig, Config, ConfigError, ConnectionsConfig, DriftConfig,
    NoticeConfig, ProtectedConfig, SensorConfig, VulnConfig, load_config, parse_config,
};
pub use drift::{
    Baseline, Observed, Stored, acks_path, advance, diff, expire, listener_key, merge, merge_acked,
    read_acks, read_state, write_acks, write_state,
};
pub use flatpak::{
    EffectivePermission, KeyFile, effective, flatpak_app, flatpak_items, is_broad, is_valid_app_id,
    orphan_item, parse_keyfile,
};
pub use flatpak_edit::{OverrideDoc, validate_field};
pub use flatpak_view::flatpak_item;
pub use fsutil::{create_dir_mode, open_regular, read_capped, write_atomic, write_atomic_mode};
pub use identity::{Identity, identify, scope_id, unit_scope};
pub use journal::{
    discard_withdrawal, list as list_journal, record_withdrawal, undo as undo_journal,
    undoable_originals,
};
pub use overview::overview;
pub use pipewire::{Graph, SensorUse, parse_stream};
pub use portal::{PORTAL_TABLES, portal_items};
pub use procnet::{BoundSocket, exposure, listener_items, parse_tcp, parse_udp};
pub use profile_files::{
    FileKind, Overlay, PlanFail, ProfilePlanner, created_at, created_record, recorded_hashes,
};
pub use protected::{is_network_protected, is_protected, is_protected_with};
pub use store::{AreaStore, Replaced, to_entries};
pub use time::{parse_rfc3339, rfc3339};
pub use unit_actions::{
    LinkChange, Stopped, UnitManager, is_redo, link_lines, systemctl_command, undo_commands,
};
pub use unit_graph::{TooLarge, UnitGraph, UnitNode, UnitOpKind, protected_by, reach};
pub use units::{UnitFacts, boot_closure, scope_word, service_items};
pub use vercmp::vercmp;
