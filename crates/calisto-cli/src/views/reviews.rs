//! `calisto reviews`: foreign packages and their AUR approval, never reviewed first.

use calisto_proto::{ReviewItem, ReviewState};

use super::{Cell, RenderOptions, short_date, table};
use crate::copy;

pub fn render(items: &[ReviewItem], options: &RenderOptions) -> String {
    if items.is_empty() {
        return copy::EMPTY_REVIEWS.to_owned();
    }
    let mut sorted: Vec<&ReviewItem> = items.iter().collect();
    sorted.sort_by_key(|item| {
        (
            item.state != ReviewState::Never,
            item.state,
            item.pkgbase.clone(),
        )
    });
    let rows: Vec<Vec<Cell>> = sorted
        .iter()
        .map(|item| {
            let approved = match (&item.approved, &item.approved_at) {
                (Some(version), Some(at)) => short_date(at)
                    .map_or_else(|| version.clone(), |date| format!("{version} ({date})")),
                _ => copy::NONE_CELL.to_owned(),
            };
            vec![
                Cell::plain(&item.pkgbase),
                Cell::plain(item.installed.as_deref().unwrap_or(copy::NONE_CELL)),
                Cell::plain(&approved),
                Cell::plain(copy::review_state(item.state)),
            ]
        })
        .collect();
    table(&copy::HEAD_REVIEWS, &rows, options)
}

#[cfg(test)]
mod tests {
    use super::super::fixtures::options;
    use super::*;

    fn review(pkgbase: &str, approved: Option<&str>, state: ReviewState) -> ReviewItem {
        ReviewItem {
            key: pkgbase.to_owned(),
            pkgbase: pkgbase.to_owned(),
            installed: Some("1.1-1".to_owned()),
            approved: approved.map(str::to_owned),
            approved_at: approved.map(|_| "2026-12-03T10:00:00Z".to_owned()),
            state,
            accepted: Vec::new(),
            network_in_build: false,
            payload: Vec::new(),
        }
    }

    #[test]
    fn reviews_list_never_reviewed_first() {
        let items = [
            review("alpha", Some("1.1-1"), ReviewState::Approved),
            review("beta", None, ReviewState::Never),
            review("gamma", Some("1.0-1"), ReviewState::Stale),
        ];
        assert_eq!(
            render(&items, &options(80)),
            "\
Paquete  Instalado  Aprobado       Estado
beta     1.1-1      -              nunca revisado
alpha    1.1-1      1.1-1 (3 dic)  aprobado
gamma    1.1-1      1.0-1 (3 dic)  instalado otro"
        );
    }
}
