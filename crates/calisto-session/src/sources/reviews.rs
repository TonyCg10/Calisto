//! Area `reviews`: foreign packages against the AUR approval record (`calisto aur gate`).

use super::advisories::modified;
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime};

use calisto_aur::{PACMAN_LOCAL, by_base, load_record, record_path};
use calisto_core::aur::Record;
use calisto_proto::{Area, ReviewItem, ReviewState, bound_text};

use super::SourceError;
use crate::log::warn;
use crate::pacman::foreign_versions;
use crate::{Context, Source};

// Two `stat` calls; `pacman -Qm` runs only when one of the two times moved.
const EVERY: Duration = Duration::from_secs(2);
const SLICE: Duration = Duration::from_millis(500);

pub struct ReviewsSource;

impl Source for ReviewsSource {
    fn area(&self) -> Area {
        Area::Reviews
    }

    fn spawn(self: Box<Self>, ctx: Context) -> JoinHandle<()> {
        thread::spawn(move || run(&ctx))
    }
}

/// One item per package base (`by_base`) of the foreign packages. `stale`: an approval
/// exists, for another version than the one installed or built from it.
#[must_use]
pub fn review_items(bases: &BTreeMap<String, String>, record: &Record) -> Vec<ReviewItem> {
    bases
        .iter()
        .map(|(pkgbase, installed)| {
            let approval = record.packages.get(pkgbase);
            let state = match approval {
                None => ReviewState::Never,
                // A VCS package installs the version `pkgver()` gave; the package paths of
                // the approved content name it.
                Some(a)
                    if a.version == *installed
                        || a.packagelist.iter().any(|p| {
                            calisto_aur::package_version(Path::new(p)).as_deref()
                                == Some(installed.as_str())
                        }) =>
                {
                    ReviewState::Approved
                }
                Some(_) => ReviewState::Stale,
            };
            ReviewItem {
                key: bound_text(pkgbase),
                pkgbase: bound_text(pkgbase),
                installed: Some(bound_text(installed)),
                approved: approval.map(|a| bound_text(&a.version)),
                approved_at: approval.map(|a| bound_text(&a.approved_at)),
                state,
                accepted: approval
                    .map(|a| a.accepted.iter().map(|r| r.as_str().to_owned()).collect())
                    .unwrap_or_default(),
                network_in_build: approval.is_some_and(|a| a.network_in_build),
                payload: approval
                    .map(|a| a.payload.iter().map(|k| k.as_str().to_owned()).collect())
                    .unwrap_or_default(),
            }
        })
        .collect()
}

/// The area read once, for the command line with the service stopped.
///
/// # Errors
/// No record path, or `pacman -Qm` failed.
pub fn collect_reviews_once() -> Result<Vec<ReviewItem>, SourceError> {
    let record =
        record_path().ok_or_else(|| SourceError("no XDG_STATE_HOME or HOME".to_owned()))?;
    let foreign = foreign_versions().map_err(|e| SourceError(format!("pacman -Qm: {e}")))?;
    let bases = by_base(&foreign, Path::new(PACMAN_LOCAL));
    Ok(review_items(&bases, &load_record(&record)))
}

fn run(ctx: &Context) {
    let Some(record) = record_path() else {
        ctx.publisher
            .unavailable(Area::Reviews, "no XDG_STATE_HOME or HOME");
        return;
    };
    let local = Path::new(PACMAN_LOCAL);
    let mut seen: Option<(Option<SystemTime>, Option<SystemTime>)> = None;
    while !ctx.shutdown.load(Ordering::Acquire) {
        let now = (modified(&record), modified(local));
        if seen != Some(now) {
            match foreign_versions() {
                Ok(foreign) => {
                    seen = Some(now);
                    let items = review_items(&by_base(&foreign, local), &load_record(&record));
                    ctx.publisher.publish(&items);
                }
                Err(e) => {
                    warn(&format!("reviews: pacman -Qm: {e}"));
                    ctx.publisher
                        .unavailable(Area::Reviews, "pacman -Qm failed");
                }
            }
        }
        let mut waited = Duration::ZERO;
        while waited < EVERY && !ctx.shutdown.load(Ordering::Acquire) {
            thread::sleep(SLICE);
            waited += SLICE;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use calisto_core::aur::{Approval, PayloadKind, RuleId};

    #[test]
    fn items_mark_approved_stale_and_never() {
        let bases: BTreeMap<String, String> = [("a", "1-1"), ("b", "2-1"), ("c", "3-1")]
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        let mut record = Record::default();
        record.packages.insert(
            "a".to_owned(),
            Approval {
                version: "1-1".to_owned(),
                accepted: vec![RuleId::NetworkAfterFetch],
                network_in_build: true,
                payload: vec![PayloadKind::SystemdUnit],
                ..Approval::default()
            },
        );
        record.packages.insert(
            "b".to_owned(),
            Approval {
                version: "1-1".to_owned(),
                ..Approval::default()
            },
        );
        let items = review_items(&bases, &record);
        let states: Vec<_> = items.iter().map(|i| (i.key.as_str(), i.state)).collect();
        assert_eq!(
            states,
            [
                ("a", ReviewState::Approved),
                ("b", ReviewState::Stale),
                ("c", ReviewState::Never)
            ]
        );
        assert_eq!(items[0].accepted, ["network_after_fetch"]);
        assert_eq!(items[0].payload, ["systemd_unit"]);
        assert!(items[0].network_in_build);
        assert_eq!(items[2].approved, None);
    }

    #[test]
    fn a_vcs_package_is_approved_by_its_built_version() {
        let bases: BTreeMap<String, String> = [("x-git".to_owned(), "r12.abc-1".to_owned())].into();
        let mut record = Record::default();
        record.packages.insert(
            "x-git".to_owned(),
            Approval {
                version: "0-1".to_owned(),
                packagelist: vec![
                    "/home/u/.cache/paru/clone/x-git/x-git-r12.abc-1-x86_64.pkg.tar.zst".to_owned(),
                ],
                ..Approval::default()
            },
        );
        assert_eq!(
            review_items(&bases, &record)[0].state,
            ReviewState::Approved
        );
    }
}
