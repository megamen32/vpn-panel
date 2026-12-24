//! Pure selection for the VPN benchmark plan, before any address lookup.
//! This describes measurements only; it does not select or change live routes.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Region {
    De,
    Us,
    Fi,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    Smart,
    Full,
    Diagnostic,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Expectation<'a> {
    pub mode: Mode,
    pub region: Option<Region>,
    pub lookup_host: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct CandidateHosts<'a> {
    pub germany: Option<&'a str>,
    pub us: Option<&'a str>,
    pub us_relay_override: Option<&'a str>,
}

pub fn endpoint_region(id: &str) -> Option<Region> {
    [
        ("de-", "-de-", Region::De),
        ("us-", "-us-", Region::Us),
        ("fi-", "-fi-", Region::Fi),
    ]
    .into_iter()
    .find_map(|(prefix, infix, region)| {
        (id.starts_with(prefix) || id.contains(infix)).then_some(region)
    })
}

fn endpoint_mode(id: &str) -> Mode {
    if id.starts_with("smart-") {
        Mode::Smart
    } else if id.starts_with("full-") || id == "fi-helsinki-relay" {
        Mode::Full
    } else {
        Mode::Diagnostic
    }
}

// ECMAScript String.trim includes BOM but not Unicode NEL (U+0085).
fn js_whitespace(c: char) -> bool {
    matches!(c, '\u{0009}'..='\u{000d}' | '\u{0020}' | '\u{00a0}' | '\u{1680}' |
        '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' |
        '\u{205f}' | '\u{3000}' | '\u{feff}')
}

pub fn endpoint_expectation<'a>(
    id: &str,
    geo_auto: bool,
    rotating_us: bool,
    hosts: CandidateHosts<'a>,
) -> Expectation<'a> {
    let region = endpoint_region(id);
    let relay = id.strip_suffix("-mobile").unwrap_or(id);
    let us_relay = matches!(relay, "smart-us-relay" | "full-us-relay");
    let geographic_relay = us_relay
        || matches!(relay, "smart-de-relay" | "full-de-relay")
        || id == "fi-helsinki-relay";
    let override_host = hosts
        .us_relay_override
        .map(|host| host.trim_matches(js_whitespace))
        .filter(|host| !host.is_empty());
    let skip_lookup = geo_auto && geographic_relay || rotating_us && relay == "smart-us-relay";
    let lookup_host = if skip_lookup {
        None
    } else {
        match region {
            Some(Region::De) => hosts.germany,
            Some(Region::Us) if us_relay => override_host.or(hosts.us),
            Some(Region::Us) => hosts.us,
            _ => None,
        }
    };
    Expectation {
        mode: endpoint_mode(id),
        region,
        lookup_host,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_region_and_mode_without_guessing_an_address() {
        let cases = [
            ("de-direct", Mode::Diagnostic, Some(Region::De)),
            ("smart-us-usual", Mode::Smart, Some(Region::Us)),
            ("full-us-de-route", Mode::Full, Some(Region::De)),
            ("fi-helsinki-relay", Mode::Full, Some(Region::Fi)),
            ("full-other", Mode::Full, None),
            ("US-direct", Mode::Diagnostic, None),
        ];
        for (id, mode, region) in cases {
            assert_eq!(
                endpoint_expectation(id, false, false, CandidateHosts::default()),
                Expectation {
                    mode,
                    region,
                    lookup_host: None
                },
                "{id}"
            );
        }
    }

    #[test]
    fn geographic_auto_and_proxy_rotation_do_not_change_direct_expectations() {
        let hosts = CandidateHosts {
            germany: Some("192.0.2.1"),
            us: Some("198.51.100.1"),
            us_relay_override: Some("\u{feff} 203.0.113.1 "),
        };
        let cases = [
            ("smart-us-relay-mobile", false, false, Some("203.0.113.1")),
            ("smart-us-relay-mobile", false, true, None),
            ("full-us-relay-mobile", false, true, Some("203.0.113.1")),
            ("full-de-relay", true, false, None),
            ("full-us-relay", true, false, None),
            ("full-de-direct", true, true, Some("192.0.2.1")),
            ("smart-us-direct", true, true, Some("198.51.100.1")),
            (
                "smart-us-relay-mobile-extra",
                true,
                true,
                Some("198.51.100.1"),
            ),
        ];
        for (id, geo, rotate, host) in cases {
            assert_eq!(
                endpoint_expectation(id, geo, rotate, hosts).lookup_host,
                host,
                "{id}"
            );
        }
        let blank = CandidateHosts {
            us_relay_override: Some(" \u{feff}\n"),
            ..hosts
        };
        assert_eq!(
            endpoint_expectation("full-us-relay", false, false, blank).lookup_host,
            hosts.us
        );
    }
}
