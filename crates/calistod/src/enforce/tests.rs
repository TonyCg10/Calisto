//! Enforcer tests on the fake table, a temporary state directory and a hand-moved clock.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use calisto_core::netrule::{Dest, Refusal, RuleId};
use calisto_proto::{AreaState, NetRulesEntry, RuleState};

use super::file::{self, Loaded};
use super::{Enforcer, NetError, Status};
use crate::nft::{AppChain, Call, FakeRuleset, SharedFake};
use crate::testutil::TempDir;

const FIREFOX: &str = "desktop:firefox";
const SCOPE: &str = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-firefox-42.scope";

fn fake() -> SharedFake {
    Arc::new(Mutex::new(FakeRuleset::default()))
}

fn start(dir: &TempDir, now: Instant) -> (Enforcer, SharedFake) {
    let table = fake();
    let enforcer = Enforcer::start(Box::new(Arc::clone(&table)), dir.path(), now);
    (enforcer, table)
}

fn calls(table: &SharedFake) -> Vec<Call> {
    table.lock().unwrap().calls.clone()
}

fn name(n: &str) -> Dest {
    Dest::Name {
        name: n.to_owned(),
        subdomains: false,
    }
}

fn kept_file(dir: &TempDir) -> Vec<RuleId> {
    match file::read_rules(dir.path(), 0) {
        Loaded::Rules(rules) => rules.iter().map(|r| r.id).collect(),
        Loaded::Bad { .. } => panic!("bad file"),
    }
}

#[test]
fn a_pending_rule_never_reaches_the_file() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, _) = start(&dir, now);
    let (change, id) = e.add(FIREFOX, Dest::All, None, [1; 16], now).unwrap();
    assert_eq!(id, RuleId(1));
    assert!(kept_file(&dir).is_empty());
    // calistod stops here: the next start sees no rule.
    drop(e);
    let (mut e, table) = start(&dir, now);
    assert!(e.items().is_empty());
    assert!(!calls(&table).iter().any(|c| matches!(c, Call::AddApp(..))));
    // A kept one does reach it.
    let (change2, _) = e.add(FIREFOX, Dest::All, None, [2; 16], now).unwrap();
    assert_ne!(change, change2);
    e.keep(&change2).unwrap();
    assert_eq!(kept_file(&dir), vec![RuleId(1)]);
}

#[test]
fn kept_rules_apply_before_the_socket_opens() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, _) = start(&dir, now);
    let (change, _) = e
        .add(FIREFOX, name("example.com"), None, [1; 16], now)
        .unwrap();
    e.keep(&change).unwrap();
    drop(e);
    // `start` builds the table and applies kept rules itself; daemon::run calls it before binding.
    let (e, table) = start(&dir, now);
    let c = calls(&table);
    assert!(matches!(c[0], Call::Create(_)));
    assert!(matches!(&c[1], Call::AddApp(AppChain(1), rules) if rules.len() == 1));
    assert_eq!(*e.status(), Status::Enforcing);
    assert!(matches!(&e.items()[0], NetRulesEntry::Rule(r) if r.state == RuleState::Kept));
}

#[test]
fn three_failed_starts_pause_enforcement() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, _) = start(&dir, now);
    let (change, _) = e.add(FIREFOX, Dest::All, None, [1; 16], now).unwrap();
    e.keep(&change).unwrap();
    drop(e);
    // Second start, also dies before 30 s.
    let (e, _) = start(&dir, now);
    assert_eq!(*e.status(), Status::Enforcing);
    drop(e);
    let (mut e, table) = start(&dir, now);
    assert_eq!(*e.status(), Status::Paused);
    assert!(calls(&table).is_empty(), "a paused start builds no table");
    assert_eq!(e.area_status().detail.as_deref(), Some("paused"));
    assert_eq!(e.items().len(), 1, "rules are kept");
    assert!(matches!(
        e.add(FIREFOX, name("a.com"), None, [3; 16], now),
        Err(NetError::Unavailable(_))
    ));
    // Resume opens a window; timing out goes back to paused with the chains removed.
    let change = e.resume([4; 16], now).unwrap();
    assert!(e.enforcing());
    assert!(matches!(e.resume([5; 16], now), Err(NetError::Busy)));
    e.tick(now + Duration::from_secs(61));
    assert!(!e.enforcing());
    assert!(e.revert(&change).is_err());
    // Resume and keep: enforcing, and the counter is reset.
    let change = e.resume([6; 16], now).unwrap();
    e.keep(&change).unwrap();
    assert_eq!(*e.status(), Status::Enforcing);
    assert_eq!(file::read_starts(dir.path()), 0);
}

#[test]
fn thirty_healthy_seconds_reset_the_start_counter() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, _) = start(&dir, now);
    assert_eq!(file::read_starts(dir.path()), 1);
    e.tick(now + Duration::from_secs(29));
    assert_eq!(file::read_starts(dir.path()), 1);
    e.tick(now + Duration::from_secs(30));
    assert_eq!(file::read_starts(dir.path()), 0);
}

#[test]
fn a_bad_rules_file_starts_open_and_is_kept() {
    let dir = TempDir::new("enf");
    std::fs::write(dir.path().join(file::RULES), b"{not json").unwrap();
    let now = Instant::now();
    let (e, table) = start(&dir, now);
    assert_eq!(*e.status(), Status::Enforcing);
    assert!(e.items().is_empty());
    assert_eq!(e.area_status().detail.as_deref(), Some("bad_file"));
    assert!(!dir.path().join(file::RULES).exists());
    let kept = std::fs::read_dir(dir.path()).unwrap().flatten().any(|f| {
        f.file_name()
            .to_string_lossy()
            .starts_with("rules.json.bad-")
    });
    assert!(kept);
    assert!(!calls(&table).iter().any(|c| matches!(c, Call::AddApp(..))));
}

#[test]
fn a_netlink_refusal_at_start_leaves_the_network_open() {
    let dir = TempDir::new("enf");
    let table = fake();
    table.lock().unwrap().fail_next = Some(crate::nft::NftError {
        op: "new table",
        errno: 1,
    });
    let e = Enforcer::start(Box::new(Arc::clone(&table)), dir.path(), Instant::now());
    assert!(matches!(e.status(), Status::Unavailable(_)));
    assert_eq!(e.area_status().state, AreaState::Unavailable);
}

#[test]
fn calistod_refuses_what_the_session_should_have() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, table) = start(&dir, now);
    let refused = |e: &mut Enforcer, app: &str, dest: Dest, requester: Option<&str>| match e
        .add(app, dest, requester, [9; 16], now)
    {
        Err(NetError::Refused(r)) => r,
        other => panic!("{app}: {other:?}"),
    };
    assert_eq!(
        refused(
            &mut e,
            "unit:system:NetworkManager.service",
            Dest::All,
            None
        ),
        Refusal::Protected
    );
    assert_eq!(
        refused(
            &mut e,
            "unit:system:wpa_supplicant.service",
            Dest::All,
            None
        ),
        Refusal::Protected
    );
    assert_eq!(
        refused(&mut e, "exe:/usr/bin/curl", Dest::All, None),
        Refusal::UnblockableKind
    );
    assert_eq!(
        refused(&mut e, FIREFOX, Dest::All, Some(FIREFOX)),
        Refusal::SelfTarget
    );
    assert_eq!(
        refused(&mut e, FIREFOX, name("localhost"), None),
        Refusal::NeverDestination
    );
    assert!(!calls(&table).iter().any(|c| matches!(c, Call::AddApp(..))));
}

#[test]
fn an_unconfirmed_rule_is_removed_at_sixty_seconds() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, table) = start(&dir, now);
    e.add(FIREFOX, Dest::All, None, [1; 16], now).unwrap();
    assert!(matches!(e.items().last(), Some(NetRulesEntry::Pending(p)) if p.change_rule == "n1"));
    e.tick(now + Duration::from_secs(59));
    assert_eq!(e.items().len(), 2);
    e.tick(now + Duration::from_secs(60));
    assert!(e.items().is_empty());
    assert!(calls(&table).contains(&Call::RemoveApp(AppChain(1))));
    assert!(kept_file(&dir).is_empty());
}

#[test]
fn keep_with_a_wrong_id_is_refused() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, _) = start(&dir, now);
    let (change, _) = e.add(FIREFOX, Dest::All, None, [1; 16], now).unwrap();
    let wrong = "0".repeat(32);
    assert_eq!(e.keep(&wrong), Err(NetError::NoChange));
    assert_eq!(e.keep("nonsense"), Err(NetError::NoChange));
    assert_eq!(e.revert(&wrong), Err(NetError::NoChange));
    e.keep(&change).unwrap();
    assert_eq!(
        e.keep(&change),
        Err(NetError::NoChange),
        "a change ends once"
    );
}

#[test]
fn a_second_change_is_busy() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, _) = start(&dir, now);
    e.add(FIREFOX, Dest::All, None, [1; 16], now).unwrap();
    assert_eq!(
        e.add("desktop:chromium", Dest::All, None, [2; 16], now),
        Err(NetError::Busy)
    );
}

#[test]
fn removing_the_pending_rule_reverts_it() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, table) = start(&dir, now);
    let (change, id) = e.add(FIREFOX, Dest::All, None, [1; 16], now).unwrap();
    e.remove(&id.to_string()).unwrap();
    assert!(e.items().is_empty(), "no rule and no pending item");
    assert!(calls(&table).contains(&Call::RemoveApp(AppChain(1))));
    assert_eq!(e.keep(&change), Err(NetError::NoChange));
    // The next change is free to open.
    e.add(FIREFOX, Dest::All, None, [2; 16], now).unwrap();
    assert!(matches!(e.remove("n77"), Err(NetError::Invalid(_))));
}

#[test]
fn a_revert_undoes_only_the_pending_rule() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, table) = start(&dir, now);
    let (change, _) = e.add(FIREFOX, Dest::All, None, [1; 16], now).unwrap();
    e.keep(&change).unwrap();
    let (change, _) = e
        .add(FIREFOX, name("example.com"), None, [2; 16], now)
        .unwrap();
    e.revert(&change).unwrap();
    let last = calls(&table).last().cloned();
    assert!(matches!(last, Some(Call::AddApp(AppChain(1), rules)) if rules.len() == 1));
    assert_eq!(kept_file(&dir), vec![RuleId(1)]);
}

#[test]
fn a_new_scope_of_a_blocked_app_gets_its_element() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, table) = start(&dir, now);
    // Not blocked yet: nothing happens.
    e.on_cgroup(42, SCOPE);
    let (change, _) = e.add(FIREFOX, Dest::All, None, [1; 16], now).unwrap();
    e.keep(&change).unwrap();
    e.on_cgroup(42, SCOPE);
    e.on_cgroup(
        43,
        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-chromium-7.scope",
    );
    assert!(calls(&table).contains(&Call::AddCgroup(5, 42, AppChain(1))));
    assert!(
        !calls(&table)
            .iter()
            .any(|c| matches!(c, Call::AddCgroup(_, 43, _)))
    );
    // The walk keeps a live cgroup and drops a gone one.
    e.track(&[(42, SCOPE.to_owned())], true);
    assert!(
        !calls(&table)
            .iter()
            .any(|c| matches!(c, Call::RemoveCgroup(..)))
    );
    e.track(&[], false);
    assert!(e.has_elements(), "a cut-short walk removes nothing");
    e.track(&[], true);
    assert!(calls(&table).contains(&Call::RemoveCgroup(5, 42)));
    // A system unit sits at level 2.
    let (change, _) = e
        .add("unit:system:foo.service", Dest::All, None, [2; 16], now)
        .unwrap();
    e.keep(&change).unwrap();
    e.track(&[(7, "/system.slice/foo.service".to_owned())], true);
    assert!(calls(&table).contains(&Call::AddCgroup(2, 7, AppChain(2))));
}

#[test]
fn an_answer_feeds_the_rule_set() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, table) = start(&dir, now);
    let (change, id) = e
        .add(
            FIREFOX,
            Dest::Name {
                name: "example.com".into(),
                subdomains: true,
            },
            None,
            [1; 16],
            now,
        )
        .unwrap();
    e.keep(&change).unwrap();
    let sub: IpAddr = "93.184.215.14".parse().unwrap();
    let other: IpAddr = "93.184.215.15".parse().unwrap();
    let exact: IpAddr = "10.0.0.1".parse().unwrap();
    e.on_answers(
        &[
            (sub, "www.example.com".into()),
            (other, "xexample.com".into()),
            (exact, "example.com".into()),
        ],
        now,
    );
    let fed = calls(&table)
        .into_iter()
        .find_map(|call| match call {
            Call::AddAddrs(rule, addrs) if rule == id => Some(addrs),
            _ => None,
        })
        .unwrap();
    let addrs: Vec<IpAddr> = fed.iter().map(|(addr, _)| *addr).collect();
    assert_eq!(addrs, vec![exact, sub]);
    assert!(fed.iter().all(|(_, t)| *t == Duration::from_secs(3600)));
    assert!(matches!(&e.items()[0], NetRulesEntry::Rule(r) if r.addresses == 2));
    // Elements expire from the count with their timeout.
    e.tick(now + Duration::from_secs(3601));
    assert!(matches!(&e.items()[0], NetRulesEntry::Rule(r) if r.addresses == 0));
}

/// The defect of 0.10.2: a kept name rule came back from a restart with empty sets and cut nothing.
#[test]
fn a_kept_name_rule_asks_for_its_name_after_a_restart_and_before_it_expires() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let secs = Duration::from_secs;
    let (mut e, _) = start(&dir, now);
    let (change, _) = e
        .add(FIREFOX, name("example.org"), None, [1; 16], now)
        .unwrap();
    e.keep(&change).unwrap();
    drop(e);

    let (mut e, table) = start(&dir, now);
    assert_eq!(e.names_to_ask(now), ["example.org"]);
    // No answer (the network is not up yet): asked again, each time later.
    assert!(e.names_to_ask(now + secs(59)).is_empty());
    assert_eq!(e.names_to_ask(now + secs(60)), ["example.org"]);
    assert!(e.names_to_ask(now + secs(179)).is_empty());
    assert_eq!(e.names_to_ask(now + secs(180)), ["example.org"]);

    let answered = now + secs(200);
    let addr: IpAddr = "104.20.26.136".parse().unwrap();
    e.on_asked("example.org", &[(addr, "example.org".into())], answered);
    assert!(
        calls(&table)
            .iter()
            .any(|c| matches!(c, Call::AddAddrs(..)))
    );
    assert!(e.names_to_ask(answered + secs(2999)).is_empty());
    // An application with its own DNS never renews them: asked while they still cut.
    assert_eq!(e.names_to_ask(answered + secs(3000)), ["example.org"]);
    assert!(matches!(&e.items()[0], NetRulesEntry::Rule(r) if r.addresses == 1));
}

#[test]
fn what_other_programs_asked_does_not_stand_in_for_the_name() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, _) = start(&dir, now);
    let dest = Dest::Name {
        name: "example.org".into(),
        subdomains: true,
    };
    e.add(FIREFOX, dest, None, [1; 16], now).unwrap();
    let addr: IpAddr = "1.2.3.4".parse().unwrap();
    // One family only, perhaps: the other would stay open.
    e.on_answers(&[(addr, "example.org".into())], now);
    e.on_answers(&[(addr, "www.example.org".into())], now);
    assert!(matches!(&e.items()[0], NetRulesEntry::Rule(r) if r.addresses == 1));
    assert_eq!(e.names_to_ask(now), ["example.org"]);
}

#[test]
fn only_name_rules_that_are_enforced_are_asked() {
    let dir = TempDir::new("enf");
    let now = Instant::now();
    let (mut e, _) = start(&dir, now);
    let (change, _) = e.add(FIREFOX, Dest::All, None, [1; 16], now).unwrap();
    assert!(e.names_to_ask(now).is_empty());
    e.revert(&change).unwrap();
    let (change, _) = e
        .add(FIREFOX, name("example.org"), None, [2; 16], now)
        .unwrap();
    assert_eq!(e.names_to_ask(now), ["example.org"]);
    e.revert(&change).unwrap();
    assert!(e.names_to_ask(now).is_empty());
    // The next rule takes the same id: it does not inherit the wait of the old one.
    let (change, _) = e
        .add(FIREFOX, name("example.org"), None, [3; 16], now)
        .unwrap();
    assert_eq!(e.names_to_ask(now), ["example.org"]);
    e.keep(&change).unwrap();
    drop(e);

    // Paused after three failed starts: nothing is applied, so nothing is asked.
    drop(start(&dir, now));
    let (mut e, _) = start(&dir, now);
    assert_eq!(*e.status(), Status::Paused);
    assert!(e.names_to_ask(now).is_empty());
    // A resume that times out empties the sets: the next one asks again.
    let addr: IpAddr = "1.2.3.4".parse().unwrap();
    e.resume([4; 16], now).unwrap();
    assert_eq!(e.names_to_ask(now), ["example.org"]);
    e.on_asked("example.org", &[(addr, "example.org".into())], now);
    let later = now + Duration::from_secs(61);
    e.tick(later);
    e.resume([5; 16], later).unwrap();
    assert_eq!(e.names_to_ask(later), ["example.org"]);
}
