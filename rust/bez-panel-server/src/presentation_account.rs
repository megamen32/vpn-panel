//! Pure /account header presentation; no session, subscriptions, routes, or data reads.

const TEMPLATE: &str = include_str!("presentation_assets/account-header.html");

fn initials(display_name: &str) -> String {
    // Match the legacy JavaScript: split only on spaces, use each first UTF-16
    // code unit, uppercase, then take two code units. Invalid standalone
    // surrogates become U+FFFD in the UTF-8 response just as in Node.
    let first_units: Vec<u16> = display_name
        .split(' ')
        .filter_map(|word| word.chars().next())
        .map(|ch| ch.encode_utf16(&mut [0; 2])[0])
        .collect();
    let uppercase = String::from_utf16_lossy(&first_units).to_uppercase();
    String::from_utf16_lossy(&uppercase.encode_utf16().take(2).collect::<Vec<_>>())
}

pub fn account_header(display_name: &str, slot_availability: &[bool]) -> String {
    let (a, rest) = TEMPLATE
        .split_once("__BEZ_ACCOUNT_AVATAR__")
        .expect("avatar marker");
    let (b, rest) = rest
        .split_once("__BEZ_ACCOUNT_NAME__")
        .expect("name marker");
    let (c, rest) = rest
        .split_once("__BEZ_ACCOUNT_AVAILABLE__")
        .expect("available marker");
    let (d, e) = rest
        .split_once("__BEZ_ACCOUNT_TOTAL__")
        .expect("total marker");
    let initials = super::super::presentation_shell::html_text(&initials(display_name));
    let name = super::super::presentation_shell::html_text(display_name);
    let available = slot_availability
        .iter()
        .filter(|value| **value)
        .count()
        .to_string();
    let total = slot_availability.len().to_string();
    [a, &initials, b, &name, c, &available, d, &total, e].concat()
}

#[cfg(test)]
mod tests {
    use super::account_header;
    use serde_json::Value;

    #[test]
    fn exact_existing_typescript_header_fixtures() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../tests/account-header-contract.json")).unwrap();
        for case in cases {
            let display_name = case["name"].as_str().unwrap();
            let slots: Vec<_> = case["slots"]
                .as_array()
                .unwrap()
                .iter()
                .map(|value| value.as_bool().unwrap())
                .collect();
            assert_eq!(
                account_header(display_name, &slots),
                case["html"].as_str().unwrap()
            );
        }
    }
}

// The transport details of available slots may contain credentials.  This
// explicit model represents only unavailable rows and cannot carry a link.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnavailableEndpoint<'a> {
    pub label: &'a str,
    pub reason: Option<&'a str>,
}

const UNAVAILABLE_CARD: &str = include_str!("presentation_assets/account-unavailable-card.html");
const ENDPOINT_SECTION: &str = include_str!("presentation_assets/account-endpoint-section.html");
const ENDPOINT_EMPTY: &str = include_str!("presentation_assets/account-endpoint-empty.html");

fn unavailable_endpoint_card(endpoint: UnavailableEndpoint<'_>) -> String {
    use super::super::presentation_shell::html_text;

    let reason = endpoint
        .reason
        .filter(|value| !value.is_empty())
        .unwrap_or("not configured");
    let (a, rest) = UNAVAILABLE_CARD
        .split_once("__BEZ_ACCOUNT_SLOT_LABEL__")
        .expect("label marker");
    let (b, c) = rest
        .split_once("__BEZ_ACCOUNT_SLOT_REASON__")
        .expect("reason marker");
    [a, &html_text(endpoint.label), b, &html_text(reason), c].concat()
}

/// Render the individual-links section only for a list known to contain no
/// available link. An empty list produces the legacy "No links available"
/// display. Admission and the mixed/available-link path stay with the caller.
pub fn account_unavailable_endpoints(endpoints: &[UnavailableEndpoint<'_>]) -> String {
    let (a, b) = ENDPOINT_SECTION
        .split_once("__BEZ_ACCOUNT_SLOT_LIST__")
        .expect("slot list marker");
    let rows = if endpoints.is_empty() {
        ENDPOINT_EMPTY.to_owned()
    } else {
        endpoints
            .iter()
            .copied()
            .map(unavailable_endpoint_card)
            .collect::<Vec<_>>()
            .concat()
    };
    [a, &rows, b].concat()
}

#[cfg(test)]
mod endpoint_tests {
    use super::{account_unavailable_endpoints, UnavailableEndpoint};
    use serde_json::Value;

    #[test]
    fn exact_existing_typescript_unavailable_endpoint_fixtures() {
        let cases: Vec<Value> = serde_json::from_str(include_str!(
            "../tests/account-endpoint-presentation-contract.json"
        ))
        .unwrap();
        for case in cases {
            let endpoints: Vec<_> = case["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| UnavailableEndpoint {
                    label: row["label"].as_str().unwrap(),
                    reason: row["reason"].as_str(),
                })
                .collect();
            assert_eq!(
                account_unavailable_endpoints(&endpoints),
                case["html"].as_str().unwrap()
            );
        }
    }
}

const ACCOUNT_NAVIGATION: &str = include_str!("presentation_assets/account-navigation.html");
const AVAILABLE_CARD: &str = include_str!("presentation_assets/account-available-card.html");

/// A copy-link safe to use in both an escaped text node and the legacy
/// single-quoted onclick string. It is not a browser navigation target.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AccountCopyLink<'a>(&'a str);

impl std::fmt::Debug for AccountCopyLink<'_> {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("AccountCopyLink([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountCopyLinkError {
    UnsupportedScheme,
    UnsafeCharacters,
}

impl<'a> AccountCopyLink<'a> {
    /// Rejects unclassified or context-unsafe values, instead of treating
    /// them as missing. Existing caller can stay on its current route until
    /// all production link producers satisfy this input contract.
    pub fn parse(value: &'a str) -> Result<Self, AccountCopyLinkError> {
        let (scheme, tail) = value
            .split_once("://")
            .ok_or(AccountCopyLinkError::UnsupportedScheme)?;
        if !matches!(scheme, "https" | "vless" | "hysteria2") {
            return Err(AccountCopyLinkError::UnsupportedScheme);
        }
        let safe = !tail.is_empty()
            && tail.bytes().all(|byte| {
                byte.is_ascii_alphanumeric()
                    || matches!(
                        byte,
                        b'.' | b'_'
                            | b'~'
                            | b':'
                            | b'/'
                            | b'?'
                            | b'#'
                            | b'['
                            | b']'
                            | b'@'
                            | b'!'
                            | b'$'
                            | b'&'
                            | b'('
                            | b')'
                            | b'*'
                            | b'+'
                            | b','
                            | b';'
                            | b'='
                            | b'%'
                            | b'-'
                    )
            });
        if !safe {
            return Err(AccountCopyLinkError::UnsafeCharacters);
        }
        Ok(Self(value))
    }
}

/// Data already obtained by the authenticated caller. A missing copy link is
/// independent of measured availability; that distinction affects heading
/// counts in the existing TypeScript renderer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountSlotView<'a> {
    pub label: &'a str,
    pub reported_available: bool,
    pub link: Option<AccountCopyLink<'a>>,
    pub reason: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AccountPageView<'a> {
    pub display_name: &'a str,
    pub slots: &'a [AccountSlotView<'a>],
}

/// The migrated /account fragments. Subscription/QR, install, and DNS
/// sections remain separate; this is deliberately not a full response body.
#[derive(Clone, Eq, PartialEq)]
pub struct AccountPageSections {
    pub navigation: &'static str,
    pub heading: String,
    pub individual_links: String,
}

impl std::fmt::Debug for AccountPageSections {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str("AccountPageSections([redacted HTML])")
    }
}

fn available_endpoint_card(label: &str, link: AccountCopyLink<'_>) -> String {
    use super::super::presentation_shell::html_text;

    let (a, rest) = AVAILABLE_CARD
        .split_once("__BEZ_ACCOUNT_SLOT_LABEL__")
        .expect("label marker");
    let (b, rest) = rest
        .split_once("__BEZ_ACCOUNT_SLOT_LINK_TEXT__")
        .expect("text link marker");
    let (c, d) = rest
        .split_once("__BEZ_ACCOUNT_SLOT_LINK_COPY__")
        .expect("copy link marker");
    let label = html_text(label);
    // The browser decodes HTML entities before evaluating event handler text.
    // The copy-link type separately excludes JS delimiters and control bytes.
    let link = html_text(link.0);
    [a, &label, b, &link, c, &link, d].concat()
}

pub fn account_page_sections(view: AccountPageView<'_>) -> AccountPageSections {
    let availability: Vec<_> = view
        .slots
        .iter()
        .map(|slot| slot.reported_available)
        .collect();
    let rows = view
        .slots
        .iter()
        .map(|slot| {
            if let (true, Some(link)) = (slot.reported_available, slot.link) {
                available_endpoint_card(slot.label, link)
            } else {
                unavailable_endpoint_card(UnavailableEndpoint {
                    label: slot.label,
                    reason: slot.reason,
                })
            }
        })
        .collect::<Vec<_>>()
        .concat();
    let (before, after) = ENDPOINT_SECTION
        .split_once("__BEZ_ACCOUNT_SLOT_LIST__")
        .expect("slot list marker");
    let body = if rows.is_empty() {
        ENDPOINT_EMPTY
    } else {
        rows.as_str()
    };
    AccountPageSections {
        navigation: ACCOUNT_NAVIGATION,
        heading: account_header(view.display_name, &availability),
        individual_links: [before, body, after].concat(),
    }
}

#[cfg(test)]
mod page_view_tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn exact_existing_typescript_composed_account_view_fixtures() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../tests/account-page-view-contract.json")).unwrap();
        for case in cases {
            let display_name = case["name"].as_str().unwrap();
            let slots: Vec<_> = case["slots"]
                .as_array()
                .unwrap()
                .iter()
                .map(|slot| AccountSlotView {
                    label: slot["label"].as_str().unwrap(),
                    reported_available: slot["available"].as_bool().unwrap(),
                    link: slot["url"]
                        .as_str()
                        .map(|href| AccountCopyLink::parse(href).unwrap()),
                    reason: slot["reason"].as_str(),
                })
                .collect();
            let actual = account_page_sections(AccountPageView {
                display_name,
                slots: &slots,
            });
            assert_eq!(actual.navigation, case["navigation"].as_str().unwrap());
            assert_eq!(actual.heading, case["heading"].as_str().unwrap());
            assert_eq!(
                actual.individual_links,
                case["individualLinks"].as_str().unwrap()
            );
        }
    }

    #[test]
    fn copy_link_rejects_context_unsafe_values_without_downgrading_to_missing() {
        for value in [
            "https://panel.invalid/with'quote",
            "https://panel.invalid/with\"quote",
            "https://panel.invalid/with\\slash",
            "https://panel.invalid/with\nnewline",
            "https://panel.invalid/with\ttab",
            "https://panel.invalid/<tag>",
            "https://panel.invalid/начало",
            "https://",
        ] {
            assert_eq!(
                AccountCopyLink::parse(value),
                Err(AccountCopyLinkError::UnsafeCharacters)
            );
        }
        assert_eq!(
            AccountCopyLink::parse("data:text/plain,abc"),
            Err(AccountCopyLinkError::UnsupportedScheme)
        );
        assert_eq!(
            AccountCopyLink::parse("file://panel.invalid/fixture"),
            Err(AccountCopyLinkError::UnsupportedScheme)
        );
        assert!(AccountCopyLink::parse("https://panel.invalid/fixture?mode=all&view=%27").is_ok());
    }
}

const DNS_DISABLED: &str = include_str!("presentation_assets/account-dns-disabled.html");
const DNS_WITHOUT_PROFILE: &str =
    include_str!("presentation_assets/account-dns-without-profile.html");
const DNS_WITH_PROFILE: &str = include_str!("presentation_assets/account-dns-with-profile.html");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountDnsInputError {
    InvalidProfileLink,
    InvalidClientLabel,
}

/// A trusted HTTPS mobileconfig link validated for both its href and its
/// old single-quoted copy handler. The real link is private account data.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AccountDnsProfileLink<'a>(AccountCopyLink<'a>);

impl<'a> AccountDnsProfileLink<'a> {
    pub fn parse(value: &'a str) -> Result<Self, AccountDnsInputError> {
        use super::super::presentation_install::InstallBaseUrl;

        let invalid = AccountDnsInputError::InvalidProfileLink;
        if !value.starts_with("https://")
            || !value.ends_with("/smart-dns.mobileconfig")
            || value.contains('?')
            || value.contains('#')
            || InstallBaseUrl::parse(value).is_err()
        {
            return Err(invalid);
        }
        AccountCopyLink::parse(value).map(Self).map_err(|_| invalid)
    }
}

/// A single lower-case DNS label. Bound length also leaves room for the
/// existing `smart-` prefix. It is not read from DNS by presentation code.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AccountDnsLabel<'a>(&'a str);

impl<'a> AccountDnsLabel<'a> {
    pub fn parse(value: &'a str) -> Result<Self, AccountDnsInputError> {
        if (1..=57).contains(&value.len())
            && !value.starts_with('-')
            && !value.ends_with('-')
            && value
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            Ok(Self(value))
        } else {
            Err(AccountDnsInputError::InvalidClientLabel)
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum AccountDnsView<'a> {
    Absent,
    Disabled,
    EnabledWithoutProfile,
    EnabledWithProfile {
        profile: AccountDnsProfileLink<'a>,
        label: AccountDnsLabel<'a>,
        /// The public resolver of this installation.
        host: &'a str,
    },
}

#[derive(Clone, Eq, PartialEq)]
pub struct AccountPageWithDnsSections {
    pub account: AccountPageSections,
    pub smart_dns: String,
}

// Preserve the legacy blank-line indent bytes without storing trailing
// whitespace in source assets. Decode static markup before inserting inputs.
fn decode_dns_static(markup: &str) -> String {
    markup
        .replace("__BEZ_DNS_INDENT_4__", "    ")
        .replace("__BEZ_DNS_INDENT_6__", "      ")
}

fn render_smart_dns(input: AccountDnsView<'_>) -> String {
    use super::super::presentation_shell::html_text;

    let (profile, label, host) = match input {
        AccountDnsView::Absent => return String::new(),
        AccountDnsView::Disabled => return decode_dns_static(DNS_DISABLED),
        AccountDnsView::EnabledWithoutProfile => return decode_dns_static(DNS_WITHOUT_PROFILE),
        AccountDnsView::EnabledWithProfile {
            profile,
            label,
            host,
        } => (profile, label, host),
    };
    let href = html_text(profile.0 .0);
    let label = html_text(label.0);
    let host = html_text(host);
    let slots = [
        ("__BEZ_ACCOUNT_DNS_HREF__", href.as_str()),
        ("__BEZ_ACCOUNT_DNS_HREF__", href.as_str()),
        ("__BEZ_ACCOUNT_DNS_HREF__", href.as_str()),
        ("__BEZ_ACCOUNT_DNS_HREF__", href.as_str()),
        ("__BEZ_ACCOUNT_DNS_LABEL__", label.as_str()),
        ("__BEZ_DNS_HOST__", host.as_str()),
        ("__BEZ_ACCOUNT_DNS_LABEL__", label.as_str()),
        ("__BEZ_DNS_HOST__", host.as_str()),
    ];
    let template = decode_dns_static(DNS_WITH_PROFILE);
    let (mut output, remaining) = slots.into_iter().fold(
        (String::new(), template.as_str()),
        |(mut html, remaining), (marker, value)| {
            let (before, after) = remaining
                .split_once(marker)
                .expect("static Smart DNS marker");
            html.push_str(before);
            html.push_str(value);
            (html, after)
        },
    );
    output.push_str(remaining);
    output
}

/// Reuse the migrated account view and add its Smart DNS section.
/// Caller is responsible for existing access checks and profile URL issuance.
pub fn account_page_sections_with_dns(
    account: AccountPageView<'_>,
    dns: AccountDnsView<'_>,
) -> AccountPageWithDnsSections {
    AccountPageWithDnsSections {
        account: account_page_sections(account),
        smart_dns: render_smart_dns(dns),
    }
}

#[cfg(test)]
mod smart_dns_tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn exact_existing_typescript_smart_dns_fixtures() {
        let cases: Vec<Value> =
            serde_json::from_str(include_str!("../tests/account-smart-dns-contract.json")).unwrap();
        let account = AccountPageView {
            display_name: "Fixture",
            slots: &[],
        };
        for case in cases {
            let input = match case["state"].as_str().unwrap() {
                "absent" => AccountDnsView::Absent,
                "disabled" => AccountDnsView::Disabled,
                "enabled-without-profile" => AccountDnsView::EnabledWithoutProfile,
                "enabled-with-profile" => AccountDnsView::EnabledWithProfile {
                    profile: AccountDnsProfileLink::parse(case["profile"].as_str().unwrap())
                        .ok()
                        .unwrap(),
                    label: AccountDnsLabel::parse(case["label"].as_str().unwrap())
                        .ok()
                        .unwrap(),
                    host: "dns.example.com",
                },
                _ => panic!("unknown fixture"),
            };
            let sections = account_page_sections_with_dns(account, input);
            assert_eq!(sections.smart_dns, case["html"].as_str().unwrap());
            assert!(sections.account.heading.contains("Fixture"));
            assert!(sections
                .account
                .individual_links
                .contains("No links available"));
        }
    }

    #[test]
    fn malformed_link_and_dns_label_are_explicit_errors() {
        for field in [
            "http://profiles.invalid/a/smart-dns.mobileconfig",
            "https://profiles.invalid/a/smart-dns.mobileconfig?mode=all",
            "https://profiles.invalid/a/smart-dns.mobileconfig#sample",
            "https://profiles.invalid/a'/smart-dns.mobileconfig",
            "https://profiles.invalid/a\\/smart-dns.mobileconfig",
            "https://name@profiles.invalid/a/smart-dns.mobileconfig",
        ] {
            assert!(matches!(
                AccountDnsProfileLink::parse(field),
                Err(AccountDnsInputError::InvalidProfileLink)
            ));
        }
        for field in ["", "-edge", "edge-", "edge.sub", "bad'edge", "EDGE", "уют"] {
            assert!(matches!(
                AccountDnsLabel::parse(field),
                Err(AccountDnsInputError::InvalidClientLabel)
            ));
        }
        assert!(AccountDnsLabel::parse("fixture-01").is_ok());
    }
}
