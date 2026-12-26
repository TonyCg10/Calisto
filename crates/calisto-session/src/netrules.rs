//! Session memory of network rules: hits today, changes that ended without a keep, the window notice (pure).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::sync::atomic::AtomicBool;
use std::time::{Duration, UNIX_EPOCH};

use calisto_core::child::{ChildSpec, run_child_output};
use calisto_core::rfc3339;
use calisto_proto::{
    NetRuleItem, NetRulesEntry, PendingItem, RevertWhy, RevertedItem, RuleDest, RuleState,
};

use crate::copy;
use crate::notify::Notice;
use crate::relay::Hold;

/// `change_rule` of a pending resume (calistod's v6 items).
pub(crate) const RESUME: &str = "resume";

const MAX_UNDONE: usize = 16;
const MAX_RULES_SEEN: usize = 1024;
const DAY: i64 = 86_400;

/// Attempts since local midnight: the counter minus its value at the first sighting of the day.
/// Memory only: a session that starts mid-day counts from its first sight, so it undercounts the
/// attempts before it; a counter below its baseline means `calistod` restarted and the baseline is 0.
#[derive(Default)]
pub(crate) struct HitsToday {
    base: HashMap<String, (i64, u64)>,
}

impl HitsToday {
    /// `now` is unix seconds and `tz` the local offset from UTC in seconds, both from the caller's clock.
    pub(crate) fn today(&mut self, id: &str, hits: u64, now: u64, tz: i64) -> u64 {
        let day = (i64::try_from(now).unwrap_or(i64::MAX).saturating_add(tz)).div_euclid(DAY);
        if self.base.len() >= MAX_RULES_SEEN && !self.base.contains_key(id) {
            return 0;
        }
        let entry = self.base.entry(id.to_owned()).or_insert((day, hits));
        if entry.0 != day {
            *entry = (day, hits);
        }
        if hits < entry.1 {
            entry.1 = 0;
        }
        hits - entry.1
    }

    pub(crate) fn retain(&mut self, live: &HashSet<&str>) {
        self.base.retain(|id, _| live.contains(id.as_str()));
    }
}

/// Local offset from UTC in seconds, from `date +%z`; 0 when it cannot be read.
pub(crate) fn local_offset(shutdown: &AtomicBool) -> i64 {
    let spec = ChildSpec {
        argv: &["date", "+%z"],
        stdout_cap: 32,
        deadline: Duration::from_secs(2),
    };
    let Ok(out) = run_child_output(&spec, shutdown) else {
        return 0;
    };
    parse_offset(&String::from_utf8_lossy(&out.stdout))
}

/// `+0200`, `-0530` to seconds.
fn parse_offset(text: &str) -> i64 {
    let text = text.trim();
    let (sign, digits) = match text.split_at_checked(1) {
        Some(("+", rest)) => (1, rest),
        Some(("-", rest)) => (-1, rest),
        _ => return 0,
    };
    let (Some(h), Some(m)) = (digits.get(..2), digits.get(2..4)) else {
        return 0;
    };
    match (h.parse::<i64>(), m.parse::<i64>()) {
        (Ok(h), Ok(m)) if h < 24 && m < 60 => sign * (h * 3600 + m * 60),
        _ => 0,
    }
}

/// One change that ended without a keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Undone {
    pub(crate) key: String,
    pub(crate) rule: String,
    pub(crate) app: String,
    pub(crate) name: Option<String>,
    pub(crate) dest: Option<RuleDest>,
    pub(crate) why: RevertWhy,
    pub(crate) at: u64,
}

impl Undone {
    pub(crate) fn item(&self) -> RevertedItem {
        RevertedItem {
            key: self.key.clone(),
            rule: self.rule.clone(),
            app: self.app.clone(),
            dest: self.dest.clone(),
            why: self.why,
            at: rfc3339(UNIX_EPOCH + Duration::from_secs(self.at)),
            name: self.name.clone(),
        }
    }
}

/// What the session knew of calistod's rules at the last good view: it survives the session's
/// disconnects, so a window that ended while calistod was out of reach is still told afterwards.
#[derive(Default)]
pub(crate) struct Memory {
    rules: BTreeMap<String, NetRuleItem>,
    pending: Option<String>,
    undone: VecDeque<Undone>,
}

impl Memory {
    /// A good view of calistod's `net_rules` at `now` (unix seconds). `ended_by_person` says whether
    /// the session relayed the rule's revert or removal (and consumes the mark); `change_of` is the
    /// change id it relayed, when it knows.
    pub(crate) fn observe(
        &mut self,
        entries: &[NetRulesEntry],
        now: u64,
        mut ended_by_person: impl FnMut(&str) -> bool,
        change_of: impl Fn(&str) -> Option<String>,
    ) {
        let mut rules = BTreeMap::new();
        let mut pending = None;
        for entry in entries {
            match entry {
                NetRulesEntry::Rule(rule) => {
                    rules.insert(rule.id.clone(), rule.clone());
                }
                NetRulesEntry::Pending(p) => pending = Some(p.change_rule.clone()),
                NetRulesEntry::Reverted(_) => {}
            }
        }
        // A resume window names no rule: when it ends nothing was undone that the list could show.
        if let Some(was) = self.pending.take()
            && was != RESUME
            && pending.as_deref() != Some(was.as_str())
            && !rules.contains_key(&was)
        {
            let why = if ended_by_person(&was) {
                RevertWhy::Reverted
            } else {
                RevertWhy::Timeout
            };
            let old = self.rules.get(&was);
            let key = match change_of(&was) {
                Some(change) => format!("reverted:{change}"),
                None => format!("reverted:{was}-{now}"),
            };
            if self.undone.len() >= MAX_UNDONE {
                self.undone.pop_front();
            }
            self.undone.push_back(Undone {
                key,
                rule: was.clone(),
                app: old.map(|r| r.app.clone()).unwrap_or_default(),
                name: old.and_then(|r| r.name.clone()),
                dest: old.and_then(|r| r.dest.clone()),
                why,
                at: now,
            });
        }
        self.pending = pending;
        self.rules = rules;
    }

    pub(crate) fn undone(&self) -> &VecDeque<Undone> {
        &self.undone
    }
}

/// Fires the notice of a window once, when nobody who watches holds its change.
#[derive(Default)]
pub(crate) struct WindowNotifier {
    announced: Option<(String, String)>,
}

impl WindowNotifier {
    /// `hold` is the relay's answer for the pending rule; `rules` the current rule items (with
    /// display names); `left` the seconds until the deadline.
    pub(crate) fn observe(
        &mut self,
        pending: Option<&PendingItem>,
        hold: &Hold,
        rules: &[NetRuleItem],
        left: u64,
    ) -> Option<Notice> {
        let Some(pending) = pending else {
            self.announced = None;
            return None;
        };
        let id = (pending.change_rule.clone(), pending.deadline.clone());
        if self.announced.as_ref() == Some(&id) {
            return None;
        }
        let change = match hold {
            Hold::Wait => return None,
            Hold::Held => {
                self.announced = Some(id);
                return None;
            }
            Hold::Free(change) => change.clone(),
        };
        self.announced = Some(id);
        if pending.change_rule == RESUME {
            return Some(Notice {
                urgent: false,
                summary: copy::RESUME_TITLE.to_owned(),
                body: copy::unconfirmed_body(left),
                app: None,
                keep: change,
                area: None,
            });
        }
        let rule = rules.iter().find(|r| r.id == pending.change_rule);
        let app = rule.map_or("?", |r| r.name.as_deref().unwrap_or(r.app.as_str()));
        let dest = rule.and_then(|r| match &r.dest {
            Some(RuleDest::Name(n)) => Some(n.name.clone()),
            Some(RuleDest::Addr(a)) => Some(a.addr.clone()),
            None => None,
        });
        Some(Notice {
            urgent: false,
            summary: copy::unconfirmed_title(app, dest.as_deref()),
            body: copy::unconfirmed_body(left),
            app: rule.map(|r| r.app.clone()),
            keep: change,
            area: None,
        })
    }
}

/// Rules of the view that count as blocking now: kept or pending.
pub(crate) fn live_rules(entries: &[NetRulesEntry]) -> Vec<NetRuleItem> {
    entries
        .iter()
        .filter_map(|e| match e {
            NetRulesEntry::Rule(r) if matches!(r.state, RuleState::Kept | RuleState::Pending) => {
                Some(r.clone())
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use calisto_proto::NameDest;

    use super::*;

    fn rule(id: &str, state: RuleState) -> NetRuleItem {
        NetRuleItem {
            key: id.to_owned(),
            id: id.to_owned(),
            app: "desktop:firefox".to_owned(),
            dest: Some(RuleDest::Name(NameDest {
                name: "x.example".to_owned(),
                subdomains: false,
            })),
            state,
            since: "2026-12-25T10:00:00Z".to_owned(),
            hits: 0,
            addresses: 0,
            cgroups: 1,
            hits_today: None,
            name: Some("Firefox".to_owned()),
        }
    }

    fn pending(rule: &str) -> PendingItem {
        PendingItem {
            key: "pending".to_owned(),
            change_rule: rule.to_owned(),
            deadline: "2026-12-25T10:01:00Z".to_owned(),
        }
    }

    #[test]
    fn hits_today_resets_at_midnight() {
        // Local time is UTC+2: local midnight is 22:00 UTC.
        let tz = 7200;
        let day0 = 1_766_620_800; // 2025-12-25T00:00:00Z
        let at = |h: u64, m: u64| day0 + h * 3600 + m * 60;
        let mut hits = HitsToday::default();
        // First sight mid-day: baseline is that sight, so earlier attempts are not counted.
        assert_eq!(hits.today("n1", 10, at(9, 0), tz), 0);
        assert_eq!(hits.today("n1", 17, at(12, 0), tz), 7);
        assert_eq!(hits.today("n1", 20, at(21, 59), tz), 10);
        // 22:00 UTC is local midnight: the first sighting after it is the new baseline.
        assert_eq!(hits.today("n1", 25, at(22, 0), tz), 0);
        assert_eq!(hits.today("n1", 30, at(23, 0), tz), 5);
        // Another zone puts the same instant before its midnight: no reset there.
        let mut utc = HitsToday::default();
        assert_eq!(utc.today("n1", 25, at(21, 59), 0), 0);
        assert_eq!(utc.today("n1", 30, at(22, 0), 0), 5);
        // A counter below its baseline: calistod restarted, baseline 0.
        assert_eq!(hits.today("n1", 3, at(23, 30), tz), 3);
        assert_eq!(hits.today("n1", 4, at(23, 31), tz), 4);
        // A new rule that reuses an id starts again.
        let live: HashSet<&str> = HashSet::new();
        hits.retain(&live);
        assert_eq!(hits.today("n1", 2, at(23, 40), tz), 0);
    }

    #[test]
    fn parse_offset_reads_date_output() {
        assert_eq!(parse_offset("+0200\n"), 7200);
        assert_eq!(parse_offset("-0530"), -19_800);
        assert_eq!(parse_offset("garbage"), 0);
        assert_eq!(parse_offset("+9900"), 0);
    }

    #[test]
    fn a_window_outlives_the_relay() {
        let mut memory = Memory::default();
        let open = vec![
            NetRulesEntry::Rule(rule("n3", RuleState::Pending)),
            NetRulesEntry::Pending(pending("n3")),
        ];
        let change = |_: &str| Some("ab".repeat(16));
        memory.observe(&open, 100, |_| false, change);
        // The relay loses calistod: nothing is observed. It returns; the window still runs.
        memory.observe(&open, 140, |_| false, change);
        assert!(memory.undone().is_empty());
        // The relay loses calistod again; the window ends meanwhile with the rule gone (timeout).
        memory.observe(&[], 200, |_| false, change);
        let undone = memory.undone().back().unwrap();
        assert_eq!(
            (undone.why, undone.rule.as_str()),
            (RevertWhy::Timeout, "n3")
        );
        assert_eq!(undone.key, format!("reverted:{}", "ab".repeat(16)));
        assert_eq!(undone.name.as_deref(), Some("Firefox"));
        assert_eq!(undone.at, 200);
        // A window the person reverted through this session is told apart.
        memory.observe(&open, 300, |_| false, |_| None);
        memory.observe(&[], 330, |rule| rule == "n3", |_| None);
        let undone = memory.undone().back().unwrap();
        assert_eq!(undone.why, RevertWhy::Reverted);
        assert!(undone.key.starts_with("reverted:n3-"));
        // A kept rule is not undone.
        let kept = vec![NetRulesEntry::Rule(rule("n3", RuleState::Kept))];
        memory.observe(&open, 400, |_| false, |_| None);
        memory.observe(&kept, 430, |_| false, |_| None);
        assert_eq!(memory.undone().len(), 2);
        // Only the last 16 stay.
        for t in 0..20 {
            memory.observe(&open, 500 + t, |_| false, |_| None);
            memory.observe(&[], 500 + t, |_| false, |_| None);
        }
        assert_eq!(memory.undone().len(), 16);
    }

    #[test]
    fn the_window_notice_text_and_once_per_window() {
        let mut notifier = WindowNotifier::default();
        let rules = vec![rule("n3", RuleState::Pending)];
        let p = pending("n3");
        assert_eq!(notifier.observe(Some(&p), &Hold::Wait, &rules, 55), None);
        let change = Some("cd".repeat(16));
        let notice = notifier
            .observe(Some(&p), &Hold::Free(change.clone()), &rules, 55)
            .unwrap();
        assert_eq!(notice.summary, "Bloqueo sin confirmar: Firefox → x.example");
        assert_eq!(notice.body, "Se deshace solo en 55 s si no lo mantienes.");
        assert_eq!(notice.keep, change);
        assert_eq!(
            notifier.observe(Some(&p), &Hold::Free(None), &rules, 50),
            None
        );
        assert_eq!(notifier.observe(None, &Hold::Wait, &rules, 0), None);
        // A whole-network rule.
        let mut all = rule("n4", RuleState::Pending);
        all.dest = None;
        let notice = notifier
            .observe(Some(&pending("n4")), &Hold::Free(None), &[all], 60)
            .unwrap();
        assert_eq!(
            notice.summary,
            "Bloqueo sin confirmar: Firefox → toda su red"
        );
        assert_eq!(notice.keep, None);
    }

    #[test]
    fn a_resume_window_has_its_own_notice_and_leaves_nothing_undone() {
        let mut notifier = WindowNotifier::default();
        let change = Some("ef".repeat(16));
        let notice = notifier
            .observe(Some(&pending(RESUME)), &Hold::Free(change.clone()), &[], 58)
            .unwrap();
        assert_eq!(notice.summary, "Bloqueos reanudados sin confirmar");
        assert_eq!(notice.keep, change, "the notice can keep a resume");
        let mut memory = Memory::default();
        let kept = NetRulesEntry::Rule(rule("n1", RuleState::Kept));
        memory.observe(
            &[kept.clone(), NetRulesEntry::Pending(pending(RESUME))],
            100,
            |_| false,
            |_| None,
        );
        memory.observe(&[kept], 160, |_| false, |_| None);
        assert!(memory.undone().is_empty());
    }
}
