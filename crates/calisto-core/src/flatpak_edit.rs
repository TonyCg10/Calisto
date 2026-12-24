//! Line-preserving editor for Flatpak override files: grant, deny and reset one entry, bus policy or variable.

use calisto_proto::{Bus, BusPolicy, EntryMode, EntryState, Permission, Reason};

use crate::flatpak::without_mode;

const MAX_FIELD_BYTES: usize = 256;
const CONTEXT: &str = "Context";
const ENVIRONMENT: &str = "Environment";

/// An entry, bus name or variable name text the service may write: 1..=256 bytes, no `;`, no backslash (`GKeyFile` reads it as an escape), no control characters.
///
/// # Errors
/// `Reason::InvalidTarget` when the text is empty, too long or has a forbidden character.
pub fn validate_field(text: &str) -> Result<(), Reason> {
    if text.is_empty()
        || text.len() > MAX_FIELD_BYTES
        || text
            .chars()
            .any(|c| c == ';' || c == '\\' || c.is_control())
    {
        return Err(Reason::InvalidTarget);
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Kind {
    Section(String),
    Pair { key: String, value: String },
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    raw: String,
    kind: Kind,
}

impl Line {
    /// Classified the way `parse_keyfile` reads the file, so both agree on what a line is.
    fn from_raw(raw: &str) -> Line {
        let text = raw.trim();
        let kind = if text.is_empty() || text.starts_with('#') {
            Kind::Other
        } else if let Some(name) = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            Kind::Section(name.to_owned())
        } else if let Some((key, value)) = text.split_once('=') {
            Kind::Pair {
                key: key.trim().to_owned(),
                value: value.trim().to_owned(),
            }
        } else {
            Kind::Other
        };
        Line {
            raw: raw.to_owned(),
            kind,
        }
    }

    fn pair(key: &str, value: &str) -> Line {
        Line::from_raw(&format!("{key}={value}"))
    }

    fn blank() -> Line {
        Line::from_raw("")
    }

    fn is_blank(&self) -> bool {
        self.raw.trim().is_empty()
    }

    fn is_pair(&self) -> bool {
        matches!(self.kind, Kind::Pair { .. })
    }
}

/// Where a key lives: its lines (earlier duplicates included) and where a new key of the
/// section would go.
struct Scan {
    pairs: Vec<usize>,
    insert_at: Option<usize>,
}

/// An override file kept as raw lines, so an edit touches only the line it changes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OverrideDoc {
    lines: Vec<Line>,
    final_newline: bool,
}

pub(crate) fn mode_str(mode: EntryMode) -> &'static str {
    match mode {
        EntryMode::Ro => "ro",
        EntryMode::Rw => "rw",
        EntryMode::Create => "create",
    }
}

fn policy_str(policy: BusPolicy) -> Option<&'static str> {
    match policy {
        BusPolicy::Talk => Some("talk"),
        BusPolicy::Own => Some("own"),
        BusPolicy::See => Some("see"),
        BusPolicy::None => Some("none"),
        BusPolicy::Default => None,
    }
}

fn bus_section(bus: Bus) -> &'static str {
    match bus {
        Bus::Session => "Session Bus Policy",
        Bus::System => "System Bus Policy",
    }
}

fn tokens(value: &str) -> Vec<String> {
    value
        .split(';')
        .map(str::trim)
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect()
}

fn token_base(token: &str) -> &str {
    without_mode(token.strip_prefix('!').unwrap_or(token))
}

/// Text that would read back as something else, or break the line, is refused before it is written.
fn plain(text: &str) -> bool {
    validate_field(text).is_ok() && text == text.trim() && !text.starts_with('!')
}

fn plain_name(name: &str) -> bool {
    plain(name) && !name.contains('=') && !name.starts_with('[') && !name.starts_with('#')
}

impl OverrideDoc {
    /// Keeps every line as read, and whether the text ended in a newline.
    #[must_use]
    pub fn parse(text: &str) -> OverrideDoc {
        if text.is_empty() {
            return OverrideDoc::default();
        }
        let body = text.strip_suffix('\n');
        OverrideDoc {
            lines: body
                .unwrap_or(text)
                .split('\n')
                .map(Line::from_raw)
                .collect(),
            final_newline: body.is_some(),
        }
    }

    /// The file as it should be on disk; `None` when no `key=value` line is left: no file.
    #[must_use]
    pub fn to_text(&self) -> Option<String> {
        if !self.lines.iter().any(Line::is_pair) {
            return None;
        }
        let mut text = String::with_capacity(self.lines.iter().map(|l| l.raw.len() + 1).sum());
        for (index, line) in self.lines.iter().enumerate() {
            if index > 0 {
                text.push('\n');
            }
            text.push_str(&line.raw);
        }
        if self.final_newline {
            text.push('\n');
        }
        Some(text)
    }

    /// Grants, denies or resets `entry` in the `permission` list. `lower_has` says whether the
    /// layers below (metadata, global override) have the entry: a deny writes `!entry` only then.
    /// A list written back ends in `;`, as flatpak writes it, even if it did not before.
    pub fn set_entry(
        &mut self,
        permission: Permission,
        entry: &str,
        mode: Option<EntryMode>,
        state: EntryState,
        lower_has: bool,
    ) -> bool {
        if !plain(entry) || without_mode(entry) != entry {
            return false;
        }
        let key = permission.key();
        let current = tokens(self.value_of(CONTEXT, key).unwrap_or(""));
        let wanted = match state {
            EntryState::Grant => Some(match mode {
                Some(mode) => format!("{entry}:{}", mode_str(mode)),
                None => entry.to_owned(),
            }),
            EntryState::Deny => lower_has.then(|| format!("!{entry}")),
            EntryState::Default => None,
        };
        let present: Vec<&String> = current
            .iter()
            .filter(|token| token_base(token) == entry)
            .collect();
        let unchanged = match &wanted {
            Some(wanted) => present.len() == 1 && present[0] == wanted,
            None => present.is_empty(),
        };
        if unchanged {
            return false;
        }
        let mut next: Vec<String> = current
            .iter()
            .filter(|token| token_base(token) != entry)
            .cloned()
            .collect();
        next.extend(wanted);
        if next.is_empty() {
            self.delete_key(CONTEXT, key);
        } else {
            self.set_pair(CONTEXT, key, &format!("{};", next.join(";")));
        }
        true
    }

    pub fn set_bus(&mut self, bus: Bus, name: &str, policy: BusPolicy) -> bool {
        if !plain_name(name) {
            return false;
        }
        let section = bus_section(bus);
        match policy_str(policy) {
            Some(policy) => self.set_value(section, name, policy),
            None => self.delete_key(section, name),
        }
    }

    pub fn set_env(&mut self, name: &str, value: Option<&str>) -> bool {
        if !plain_name(name) {
            return false;
        }
        match value {
            Some(value) => {
                if value != value.trim() || value.chars().any(char::is_control) {
                    return false;
                }
                self.set_value(ENVIRONMENT, name, value)
            }
            None => self.delete_key(ENVIRONMENT, name),
        }
    }

    fn set_value(&mut self, section: &str, key: &str, value: &str) -> bool {
        if self.value_of(section, key) == Some(value) {
            return false;
        }
        self.set_pair(section, key, value);
        true
    }

    /// The value a reader gets: the last line of the key wins.
    fn value_of(&self, section: &str, key: &str) -> Option<&str> {
        let last = *self.scan(section, key).pairs.last()?;
        match &self.lines[last].kind {
            Kind::Pair { value, .. } => Some(value),
            _ => None,
        }
    }

    fn scan(&self, section: &str, key: &str) -> Scan {
        let mut scan = Scan {
            pairs: Vec::new(),
            insert_at: None,
        };
        let mut inside = false;
        for (index, line) in self.lines.iter().enumerate() {
            match &line.kind {
                Kind::Section(name) => {
                    inside = name == section;
                    if inside {
                        scan.insert_at = Some(index + 1);
                    }
                }
                Kind::Pair { key: found, .. } if inside => {
                    scan.insert_at = Some(index + 1);
                    if found == key {
                        scan.pairs.push(index);
                    }
                }
                _ => {}
            }
        }
        scan
    }

    /// Rewrites the key's line in place (earlier duplicates are dead lines and go), or adds the
    /// key at the end of its section, or the section at the end of the file.
    fn set_pair(&mut self, section: &str, key: &str, value: &str) {
        let scan = self.scan(section, key);
        let line = Line::pair(key, value);
        if let Some((&last, earlier)) = scan.pairs.split_last() {
            self.lines[last] = line;
            self.remove_indices(earlier);
        } else if let Some(at) = scan.insert_at {
            self.lines.insert(at, line);
        } else {
            if self.lines.is_empty() {
                self.final_newline = true;
            } else {
                self.lines.push(Line::blank());
            }
            self.lines.push(Line::from_raw(&format!("[{section}]")));
            self.lines.push(line);
        }
    }

    fn delete_key(&mut self, section: &str, key: &str) -> bool {
        let scan = self.scan(section, key);
        if scan.pairs.is_empty() {
            return false;
        }
        self.remove_indices(&scan.pairs);
        self.remove_empty_sections(section);
        true
    }

    fn remove_indices(&mut self, sorted: &[usize]) {
        let mut next = sorted.iter().copied().peekable();
        let mut index = 0;
        self.lines.retain(|_| {
            let drop = next.peek() == Some(&index);
            if drop {
                next.next();
            }
            index += 1;
            !drop
        });
    }

    /// A section with no `key=value` line goes whole: header, its blank lines and comments, and
    /// the blank line that separated it from the section before when it was the last one.
    fn remove_empty_sections(&mut self, name: &str) {
        let total = self.lines.len();
        let heads: Vec<usize> = (0..total)
            .filter(|&i| matches!(self.lines[i].kind, Kind::Section(_)))
            .collect();
        let mut drop = vec![false; total];
        for (position, &head) in heads.iter().enumerate() {
            if !matches!(&self.lines[head].kind, Kind::Section(found) if found == name) {
                continue;
            }
            let end = heads.get(position + 1).copied().unwrap_or(total);
            if self.lines[head + 1..end].iter().any(Line::is_pair) {
                continue;
            }
            drop[head..end].fill(true);
            if end == total && head > 0 && self.lines[head - 1].is_blank() {
                drop[head - 1] = true;
            }
        }
        let mut index = 0;
        self.lines.retain(|_| {
            let keep = !drop[index];
            index += 1;
            keep
        });
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    const ALL: [Permission; 6] = [
        Permission::Shared,
        Permission::Sockets,
        Permission::Devices,
        Permission::Features,
        Permission::Filesystems,
        Permission::Persistent,
    ];

    fn fixtures() -> Vec<(String, String)> {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/overrides");
        let mut all: Vec<(String, String)> = std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read_to_string(path).unwrap())
            })
            .collect();
        all.sort();
        all
    }

    fn fixture(name: &str) -> String {
        fixtures()
            .into_iter()
            .find(|(found, _)| found == name)
            .unwrap()
            .1
    }

    fn doc(text: &str) -> OverrideDoc {
        OverrideDoc::parse(text)
    }

    fn grant(d: &mut OverrideDoc, p: Permission, entry: &str, mode: Option<EntryMode>) -> bool {
        d.set_entry(p, entry, mode, EntryState::Grant, false)
    }

    fn reset(d: &mut OverrideDoc, p: Permission, entry: &str) -> bool {
        d.set_entry(p, entry, None, EntryState::Default, false)
    }

    /// Every permission list in `[Context]` already ends in `;`.
    fn lists_end_in_semicolon(text: &str) -> bool {
        text.lines().all(|line| {
            let Some((key, value)) = line.split_once('=') else {
                return true;
            };
            !ALL.iter().any(|p| p.key() == key.trim()) || value.trim_end().ends_with(';')
        })
    }

    #[test]
    fn every_fixture_reads_back_byte_for_byte() {
        let all = fixtures();
        assert!(all.len() >= 27);
        for (name, text) in all {
            assert_eq!(
                doc(&text).to_text().as_deref(),
                Some(text.as_str()),
                "{name}"
            );
        }
    }

    #[test]
    fn an_empty_or_keyless_text_is_no_file() {
        assert_eq!(doc("").to_text(), None);
        assert_eq!(doc("# only a comment\n\n[Context]\n").to_text(), None);
    }

    #[test]
    fn grant_adds_the_entry_at_the_end_of_the_list() {
        let mut d = doc("[Context]\nsockets=wayland;\n");
        assert!(grant(&mut d, Permission::Sockets, "x11", None));
        assert_eq!(d.to_text().unwrap(), "[Context]\nsockets=wayland;x11;\n");
        assert!(!grant(&mut d, Permission::Sockets, "x11", None));
        assert_eq!(d.to_text().unwrap(), "[Context]\nsockets=wayland;x11;\n");
    }

    #[test]
    fn grant_replaces_every_earlier_form_of_the_same_base() {
        let mut d = doc("[Context]\nfilesystems=home:ro;!home;xdg-music;\n");
        assert!(grant(
            &mut d,
            Permission::Filesystems,
            "home",
            Some(EntryMode::Rw)
        ));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nfilesystems=xdg-music;home:rw;\n"
        );
        assert!(!grant(
            &mut d,
            Permission::Filesystems,
            "home",
            Some(EntryMode::Rw)
        ));
        assert!(grant(&mut d, Permission::Filesystems, "home", None));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nfilesystems=xdg-music;home;\n"
        );
    }

    #[test]
    fn a_mode_suffix_replaces_the_same_base_and_a_longer_name_stays() {
        let mut d = doc("[Context]\nfilesystems=home:ro;home-extra;\n");
        assert!(grant(
            &mut d,
            Permission::Filesystems,
            "home",
            Some(EntryMode::Create)
        ));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nfilesystems=home-extra;home:create;\n"
        );
    }

    #[test]
    fn deny_writes_a_negation_only_when_a_lower_layer_has_the_entry() {
        let mut d = doc("[Context]\nsockets=wayland;x11;\n");
        assert!(d.set_entry(Permission::Sockets, "x11", None, EntryState::Deny, true));
        assert_eq!(d.to_text().unwrap(), "[Context]\nsockets=wayland;!x11;\n");
        assert!(!d.set_entry(Permission::Sockets, "x11", None, EntryState::Deny, true));

        let mut d = doc("[Context]\nsockets=wayland;x11;\n");
        assert!(d.set_entry(Permission::Sockets, "x11", None, EntryState::Deny, false));
        assert_eq!(d.to_text().unwrap(), "[Context]\nsockets=wayland;\n");
        assert!(!d.set_entry(Permission::Sockets, "x11", None, EntryState::Deny, false));
    }

    #[test]
    fn deny_on_a_missing_key_creates_it_only_with_a_lower_entry() {
        let mut d = doc("[Context]\nsockets=wayland;\n");
        assert!(d.set_entry(Permission::Devices, "all", None, EntryState::Deny, true));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nsockets=wayland;\ndevices=!all;\n"
        );
        let mut d = doc("[Context]\nsockets=wayland;\n");
        assert!(!d.set_entry(Permission::Devices, "all", None, EntryState::Deny, false));
    }

    #[test]
    fn default_removes_both_forms_and_reports_no_change_when_absent() {
        let mut d = doc("[Context]\nfilesystems=home:ro;!home;/data;\n");
        assert!(reset(&mut d, Permission::Filesystems, "home"));
        assert_eq!(d.to_text().unwrap(), "[Context]\nfilesystems=/data;\n");
        assert!(!reset(&mut d, Permission::Filesystems, "home"));
        assert!(!reset(&mut d, Permission::Sockets, "x11"));
    }

    #[test]
    fn a_no_op_leaves_the_line_exactly_as_it_was() {
        let text = "[Context]\nsockets = x11 ; wayland\n";
        let mut d = doc(text);
        assert!(!grant(&mut d, Permission::Sockets, "x11", None));
        assert!(!reset(&mut d, Permission::Sockets, "pulseaudio"));
        assert_eq!(d.to_text().as_deref(), Some(text));
    }

    #[test]
    fn a_list_without_a_final_semicolon_gains_one_when_it_is_edited() {
        let mut d = doc(&fixture("com.getpostman.Postman"));
        assert!(grant(&mut d, Permission::Filesystems, "xdg-music", None));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nfilesystems=/home/user/.var/app/com.getpostman.Postman/data;!home;xdg-music;\n"
        );
        assert!(reset(&mut d, Permission::Filesystems, "xdg-music"));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nfilesystems=/home/user/.var/app/com.getpostman.Postman/data;!home;\n"
        );
    }

    #[test]
    fn comments_blank_lines_order_and_unknown_sections_survive_an_edit() {
        let text = fixture("hand.comments");
        let mut d = doc(&text);
        assert!(grant(&mut d, Permission::Sockets, "pulseaudio", None));
        let edited = d.to_text().unwrap();
        let before: Vec<&str> = text.lines().collect();
        let after: Vec<&str> = edited.lines().collect();
        assert_eq!(before.len(), after.len());
        for (old, new) in before.iter().zip(&after) {
            if old.starts_with("sockets=") {
                assert_eq!(*new, "sockets=wayland;pulseaudio;");
            } else {
                assert_eq!(old, new);
            }
        }

        let text = fixture("hand.odd-order");
        let mut d = doc(&text);
        assert!(grant(&mut d, Permission::Persistent, ".config/x", None));
        assert!(d.set_env("B", Some("3")));
        assert!(d.set_bus(Bus::Session, "org.a.A", BusPolicy::Talk));
        assert_eq!(
            d.to_text().unwrap(),
            "[Environment]\nB=3\nA=1\n\n[Session Bus Policy]\norg.b.B=talk\norg.a.A=talk\n\n[Context]\npersistent=.mozilla;.config/x;\nshared=network;ipc;\n"
        );
    }

    #[test]
    fn a_new_key_goes_after_the_last_key_of_its_section_not_after_its_comments() {
        let mut d = doc(&fixture("hand.comments"));
        assert!(grant(&mut d, Permission::Devices, "dri", None));
        assert_eq!(
            d.to_text().unwrap(),
            "# Written by hand: comments, blank lines and an unknown section survive.\n\n[Context]\n# network first\nfilesystems=xdg-download:ro;!host;\nsockets=wayland;\ndevices=dri;\n\n# end of Context\n\n[Foo]\nbar=baz\n"
        );
    }

    #[test]
    fn grant_then_default_returns_the_original_bytes() {
        let mut checked = 0;
        for (name, text) in fixtures() {
            if !lists_end_in_semicolon(&text) {
                continue;
            }
            for permission in ALL {
                for (entry, mode) in [
                    ("zz-new", None),
                    ("/srv/zz new", Some(EntryMode::Rw)),
                    ("zz:ro-ish", Some(EntryMode::Ro)),
                ] {
                    let mut d = doc(&text);
                    assert!(grant(&mut d, permission, entry, mode), "{name}");
                    assert_ne!(d.to_text().as_deref(), Some(text.as_str()), "{name}");
                    assert!(reset(&mut d, permission, entry), "{name}");
                    assert_eq!(
                        d.to_text().as_deref(),
                        Some(text.as_str()),
                        "{name} {permission:?} {entry}"
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked >= 6 * 3 * 8, "only {checked} cases");
    }

    #[test]
    fn grant_then_default_also_holds_for_a_deny_and_for_a_new_file() {
        for (name, text) in fixtures() {
            if !lists_end_in_semicolon(&text) {
                continue;
            }
            let mut d = doc(&text);
            assert!(d.set_entry(Permission::Features, "zz", None, EntryState::Deny, true));
            assert!(reset(&mut d, Permission::Features, "zz"));
            assert_eq!(d.to_text().as_deref(), Some(text.as_str()), "{name}");
        }
        let mut d = doc("");
        assert!(grant(&mut d, Permission::Sockets, "x11", None));
        assert_eq!(d.to_text().unwrap(), "[Context]\nsockets=x11;\n");
        assert!(reset(&mut d, Permission::Sockets, "x11"));
        assert_eq!(d.to_text(), None);
    }

    #[test]
    fn creating_a_section_puts_a_blank_line_before_it_and_removing_it_takes_that_line() {
        let text = fixture("hand.foo-only");
        let mut d = doc(&text);
        assert!(grant(&mut d, Permission::Sockets, "x11", None));
        assert_eq!(
            d.to_text().unwrap(),
            "[Foo]\nx=1\n\n[Context]\nsockets=x11;\n"
        );
        assert!(reset(&mut d, Permission::Sockets, "x11"));
        assert_eq!(d.to_text().as_deref(), Some(text.as_str()));
    }

    #[test]
    fn a_file_without_a_final_newline_keeps_that_through_an_edit() {
        let text = fixture("hand.no-final-newline");
        let mut d = doc(&text);
        assert!(grant(&mut d, Permission::Filesystems, "xdg-music", None));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nsockets=x11;\nfilesystems=xdg-music;"
        );
        assert!(reset(&mut d, Permission::Filesystems, "xdg-music"));
        assert_eq!(d.to_text().as_deref(), Some(text.as_str()));
    }

    #[test]
    fn an_empty_key_goes_then_its_section_then_the_file() {
        let mut d = doc("[Context]\nsockets=x11;\nshared=network;\n\n[Foo]\na=b\n");
        assert!(reset(&mut d, Permission::Sockets, "x11"));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nshared=network;\n\n[Foo]\na=b\n"
        );
        assert!(reset(&mut d, Permission::Shared, "network"));
        assert_eq!(d.to_text().unwrap(), "[Foo]\na=b\n");

        let mut d = doc("# note\n[Context]\n# inside\nsockets=x11;\n");
        assert!(reset(&mut d, Permission::Sockets, "x11"));
        assert_eq!(d.to_text(), None);
    }

    #[test]
    fn removing_the_last_section_takes_the_blank_line_before_it() {
        let mut d = doc(&fixture("com.usebottles.bottles"));
        assert!(d.set_bus(Bus::Session, "org.freedesktop.Flatpak", BusPolicy::Default));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nfilesystems=/mnt/wd4t/JUEGOS;/mnt/samsungT7/JUEGOS;/run/udev:ro;!~/Games/umu;/mnt/samsung990/JUEGOS;\n"
        );
        let mut d = doc(&fixture("hand.blank-tail"));
        assert!(d.set_bus(Bus::Session, "org.a.B", BusPolicy::Default));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nfilesystems=home:ro;!xdg-music;\n\n"
        );
    }

    #[test]
    fn removing_a_middle_section_keeps_the_separator_of_the_next() {
        let mut d = doc("[Context]\nsockets=x11;\n\n[Environment]\nA=1\n\n[Foo]\nb=c\n");
        assert!(d.set_env("A", None));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\nsockets=x11;\n\n[Foo]\nb=c\n"
        );
    }

    #[test]
    fn bus_policy_is_replaced_in_place_added_or_removed() {
        let text = fixture("hand.buses");
        let mut d = doc(&text);
        assert!(d.set_bus(Bus::Session, "org.gnome.SessionManager", BusPolicy::Talk));
        assert!(!d.set_bus(Bus::Session, "org.gnome.SessionManager", BusPolicy::Talk));
        assert!(d.set_bus(
            Bus::System,
            "org.freedesktop.NetworkManager",
            BusPolicy::Own
        ));
        assert!(d.set_bus(Bus::Session, "org.z.Z", BusPolicy::See));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\ndevices=dri;\n\n[Session Bus Policy]\norg.freedesktop.Flatpak=talk\norg.gnome.SessionManager=talk\norg.z.Z=see\n\n[System Bus Policy]\norg.freedesktop.NetworkManager=own\n"
        );
        assert!(d.set_bus(Bus::Session, "org.z.Z", BusPolicy::Default));
        assert!(d.set_bus(Bus::Session, "org.gnome.SessionManager", BusPolicy::None));
        assert!(!d.set_bus(Bus::Session, "org.never.Seen", BusPolicy::Default));
        assert!(d.set_bus(
            Bus::System,
            "org.freedesktop.NetworkManager",
            BusPolicy::Default
        ));
        assert_eq!(
            d.to_text().unwrap(),
            "[Context]\ndevices=dri;\n\n[Session Bus Policy]\norg.freedesktop.Flatpak=talk\norg.gnome.SessionManager=none\n"
        );
    }

    #[test]
    fn a_bus_section_is_created_and_removed_with_its_blank_line() {
        let text = fixture("hand.env");
        let mut d = doc(&text);
        assert!(d.set_bus(Bus::Session, "org.a.B", BusPolicy::Talk));
        assert_eq!(
            d.to_text().unwrap(),
            "[Environment]\nFOO=bar\nEMPTY=\n\n[Session Bus Policy]\norg.a.B=talk\n"
        );
        assert!(d.set_bus(Bus::Session, "org.a.B", BusPolicy::Default));
        assert_eq!(d.to_text().as_deref(), Some(text.as_str()));
    }

    #[test]
    fn env_is_replaced_in_place_added_cleared_or_removed() {
        let text = fixture("hand.env");
        let mut d = doc(&text);
        assert!(d.set_env("FOO", Some("baz")));
        assert!(!d.set_env("FOO", Some("baz")));
        assert!(d.set_env("EMPTY", Some("x")));
        assert!(d.set_env("NEW", Some("a;b c")));
        assert_eq!(
            d.to_text().unwrap(),
            "[Environment]\nFOO=baz\nEMPTY=x\nNEW=a;b c\n"
        );
        assert!(d.set_env("EMPTY", Some("")));
        assert!(d.set_env("NEW", None));
        assert!(!d.set_env("NEW", None));
        assert!(d.set_env("FOO", Some("bar")));
        assert_eq!(d.to_text().as_deref(), Some(text.as_str()));
        assert!(d.set_env("FOO", None));
        assert!(d.set_env("EMPTY", None));
        assert_eq!(d.to_text(), None);
    }

    #[test]
    fn env_in_the_global_fixture_keeps_its_empty_values() {
        let text = fixture("global");
        let mut d = doc(&text);
        assert!(d.set_env("ADW_DISABLE_PORTAL", None));
        assert!(d.set_env("ADW_DISABLE_PORTAL", Some("1")));
        assert_eq!(
            d.to_text().unwrap(),
            text.replace("ADW_DISABLE_PORTAL=1\n", "") + "ADW_DISABLE_PORTAL=1\n"
        );
    }

    #[test]
    fn text_that_would_corrupt_the_file_is_refused() {
        let mut d = doc("[Context]\nsockets=x11;\n");
        assert!(!grant(&mut d, Permission::Sockets, "a;b", None));
        assert!(!grant(&mut d, Permission::Sockets, "a\nb", None));
        assert!(!grant(&mut d, Permission::Sockets, "!x11", None));
        assert!(!grant(&mut d, Permission::Sockets, " x", None));
        assert!(!grant(&mut d, Permission::Sockets, "", None));
        assert!(!grant(&mut d, Permission::Filesystems, "home:ro", None));
        assert!(!d.set_env("A=B", Some("1")));
        assert!(!d.set_env("A", Some("1\n[Evil]")));
        assert!(!d.set_bus(Bus::Session, "[x]", BusPolicy::Talk));
        assert_eq!(d.to_text().unwrap(), "[Context]\nsockets=x11;\n");
    }

    #[test]
    fn duplicate_keys_collapse_onto_the_line_a_reader_would_use() {
        let mut d = doc("[Context]\nsockets=a;\nsockets=b;\n");
        assert!(grant(&mut d, Permission::Sockets, "c", None));
        assert_eq!(d.to_text().unwrap(), "[Context]\nsockets=b;c;\n");
    }

    #[test]
    fn validate_field_checks_length_and_characters() {
        assert_eq!(validate_field(""), Err(Reason::InvalidTarget));
        assert_eq!(validate_field(&"a".repeat(256)), Ok(()));
        assert_eq!(validate_field(&"a".repeat(257)), Err(Reason::InvalidTarget));
        assert_eq!(validate_field("a;b"), Err(Reason::InvalidTarget));
        assert_eq!(validate_field("a\nb"), Err(Reason::InvalidTarget));
        assert_eq!(validate_field("a\rb"), Err(Reason::InvalidTarget));
        assert_eq!(validate_field("a\x07b"), Err(Reason::InvalidTarget));
        assert_eq!(validate_field("/home/user/Imágenes 日本"), Ok(()));
        assert_eq!(validate_field(&"é".repeat(128)), Ok(()));
        assert_eq!(validate_field(&"é".repeat(129)), Err(Reason::InvalidTarget));
    }

    #[test]
    fn hostile_text_does_not_blow_up() {
        let big = "[Context]\n".to_owned() + &"sockets=x;\n".repeat(5000) + &"[a]\n".repeat(5000);
        let mut d = doc(&big);
        assert!(grant(&mut d, Permission::Sockets, "y", None));
        assert!(reset(&mut d, Permission::Sockets, "y"));
        let mut d = doc("\u{0}\r\n=\n[\n]\n[]\n=x\n");
        let _ = grant(&mut d, Permission::Sockets, "y", None);
        assert!(d.to_text().is_some());
    }
}
