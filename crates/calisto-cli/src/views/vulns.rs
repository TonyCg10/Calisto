//! `calisto vulns`: packages with a known flaw, fixable ones first.

use calisto_proto::{Severity, VulnerabilityItem};

use super::{Cell, RenderOptions, Style, table};
use crate::copy;

fn advisory(item: &VulnerabilityItem) -> String {
    let first = item.advisories.first().map_or("", String::as_str);
    let more = item.advisories.len().saturating_sub(1) + item.advisories_more as usize;
    if more > 0 {
        format!("{first} +{more}")
    } else {
        first.to_owned()
    }
}

pub fn render(items: &[VulnerabilityItem], options: &RenderOptions) -> String {
    if items.is_empty() {
        return copy::EMPTY_VULNS.to_owned();
    }
    let mut sorted: Vec<&VulnerabilityItem> = items.iter().collect();
    sorted.sort_by(|a, b| {
        (a.fixed.is_none(), a.severity, &a.package).cmp(&(
            b.fixed.is_none(),
            b.severity,
            &b.package,
        ))
    });
    let rows: Vec<Vec<Cell>> = sorted
        .iter()
        .map(|item| {
            let style = match item.severity {
                Severity::Critical | Severity::High => Style::Red,
                _ => Style::Plain,
            };
            vec![
                Cell::plain(&item.package),
                Cell::plain(&item.installed),
                Cell::plain(item.fixed.as_deref().unwrap_or(copy::NO_FIX)),
                Cell::styled(copy::severity(item.severity), style),
                Cell::plain(&advisory(item)),
            ]
        })
        .collect();
    table(&copy::HEAD_VULNS, &rows, options)
}

#[cfg(test)]
mod tests {
    use calisto_proto::VulnSource;

    use super::super::fixtures::options;
    use super::*;

    fn vuln(
        package: &str,
        fixed: Option<&str>,
        severity: Severity,
        avi: &str,
    ) -> VulnerabilityItem {
        VulnerabilityItem {
            key: package.to_owned(),
            package: package.to_owned(),
            installed: "1.0-1".to_owned(),
            fixed: fixed.map(str::to_owned),
            severity,
            kinds: vec![],
            kinds_more: 0,
            advisories: vec![avi.to_owned()],
            advisories_more: 0,
            source: VulnSource::ArchTracker,
            data_as_of: "2026-12-23T08:00:00Z".to_owned(),
        }
    }

    fn items() -> Vec<VulnerabilityItem> {
        vec![
            vuln("zlib", None, Severity::Critical, "AVG-1001"),
            vuln("openssl", Some("1.0-2"), Severity::Medium, "AVG-1002"),
        ]
    }

    #[test]
    fn vulns_at_width_80() {
        assert_eq!(
            render(&items(), &options(80)),
            "\
Paquete  Instalado  Arreglo      Gravedad  Aviso
openssl  1.0-1      1.0-2        media     AVG-1002
zlib     1.0-1      sin arreglo  crítica   AVG-1001"
        );
    }

    #[test]
    fn vulns_at_width_50() {
        assert_eq!(
            render(&items(), &options(50)),
            "\
Paquete  Instalado  Arreglo     Gravedad  Aviso
openssl  1.0-1      1.0-2       media     AVG-1002
zlib     1.0-1      sin arreg…  crítica   AVG-1001"
        );
    }

    #[test]
    fn no_colour_codes_without_a_terminal() {
        let plain = render(&items(), &options(80));
        assert!(!plain.contains('\x1b'));
        let mut coloured = options(80);
        coloured.colour = true;
        let out = render(&items(), &coloured);
        assert!(out.contains("\x1b[31mcrítica\x1b[0m"), "{out}");
        assert!(out.contains("media"));
    }

    #[test]
    fn vulns_empty() {
        assert_eq!(render(&[], &options(80)), copy::EMPTY_VULNS);
    }
}
