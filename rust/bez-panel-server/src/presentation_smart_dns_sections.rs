use super::smart_dns_edge::edge_section;
use super::smart_dns_geo::{geo_catalog_section, operator_notices, SmartDnsNotices};
use super::smart_dns_restricted::{restricted_section, SmartDnsRestricted};
use super::smart_dns_rules::rules_editor_section;
use super::{
    smart_dns_delivery::script_string, smart_dns_delivery_section_html,
    smart_dns_draft_section_html, SmartDnsDraft,
};
use crate::presentation_shell::html_text;
use serde_json::Value;

const FORM: &str = include_str!("presentation_assets/smart-dns-route-check-form.html");
const VERDICT: &str = include_str!("presentation_assets/smart-dns-route-check-verdict.html");
const QUICK: &str = include_str!("presentation_assets/smart-dns-quick-route-script.html");

/// Already-authorized page inputs. The caller retains rule evaluation, fresh
/// state and access checks. These are parts of one future full-page renderer.
pub struct SmartDnsPageSectionsInput<'a> {
    pub draft: SmartDnsDraft<'a>,
    pub delivery: Option<&'a Value>,
    pub check: Option<&'a Value>,
    pub revision: Option<&'a str>,
    pub restricted: SmartDnsRestricted<'a>,
    pub smart_edge: Option<&'a Value>,
    pub rules_editor: Option<&'a Value>,
    pub geo_catalog: Option<&'a Value>,
    pub notices: SmartDnsNotices<'a>,
}

pub struct SmartDnsPageSections {
    pub draft: String,
    pub delivery: String,
    pub route_check: String,
    pub restricted_services: String,
    pub smart_edge: String,
    pub rules_editor: String,
    pub geo_catalog: String,
    pub notices: Vec<String>,
    // Preserve its original placement alongside the routing rules editor.
    pub quick_route_script: String,
}

pub(super) fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let (mut output, last) = values.iter().fold(
        (String::new(), template),
        |(mut output, remaining), (key, value)| {
            let (before, after) = remaining
                .split_once(key)
                .expect("static Smart DNS section slot");
            output.push_str(before);
            output.push_str(value);
            (output, after)
        },
    );
    output.push_str(last);
    output
}

fn field<'a>(input: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    input[key]
        .as_str()
        .ok_or("missing Smart DNS route result field")
}

fn tag(route: &str) -> &'static str {
    if route == "proxy" {
        "tag-info"
    } else {
        "tag-success"
    }
}

fn section_dimensions(
    check: &Value,
    lan: &str,
    public: &str,
    vpn: &str,
) -> Result<String, &'static str> {
    const KEYS: [&str; 4] = ["internalDns", "externalDns", "lan", "vpn"];
    let topology = &check["dimensions"];
    // JSON.stringify emits the producer's fixed field order, not Rust's map sort order.
    let values = if topology.is_null() {
        vec![lan, public, lan, vpn]
    } else {
        KEYS.iter()
            .map(|key| field(topology, key))
            .collect::<Result<Vec<_>, _>>()?
    };
    let rows = KEYS
        .iter()
        .zip(values)
        .map(|(key, value)| format!("  \"{key}\": {}", Value::String(value.to_owned())))
        .collect::<Vec<_>>()
        .join(",\n");
    Ok(format!("{{\n{rows}\n}}"))
}

fn route_verdict(check: &Value) -> Result<String, &'static str> {
    let route = field(check, "route")?;
    let lan = field(check, "localRoute")?;
    let public = field(check, "publicRoute")?;
    let vpn = check["vpnRoute"].as_str().unwrap_or("unknown");
    let (color, route_tag) = match route {
        "proxy" | "vusa-proxy" => ("var(--primary)", "tag-info"),
        "local-proxy" => ("var(--warning)", "tag-warning"),
        "direct" => ("var(--success)", "tag-success"),
        _ => return Err("unknown Smart DNS route result"),
    };
    let (title, extra) = match (lan, public, route) {
        ("proxy", "direct", _) => ("Yes — in the local network only.", " LAN DNS sends the domain to the local Xray SNI gateway; Public SmartDNS leaves the domain direct and is not an external DPI bypass."),
        (_, _, "vusa-proxy") => ("Yes — the VUSA (US) route, not via VPN2.", " VUSA — a separate route."),
        ("proxy", "proxy", _) => ("Yes — proxied via Smart Edge.", " Both profiles chose the proxy route."),
        ("direct", "direct", _) => ("No — the domain goes direct.", " Both profiles return direct."),
        _ => ("The LAN and Public routes differ.", ""),
    };
    let detail = format!("LAN — {lan}; Public SmartDNS — {public}.{extra}");
    let vpn_tag = match vpn {
        "unknown" => "tag-warning",
        "direct" => "tag-success",
        _ => "tag-info",
    };
    Ok(fill(
        VERDICT,
        &[
            ("@@COLOR@@", color),
            ("@@TAG@@", route_tag),
            ("@@ROUTE@@", &html_text(&route.to_uppercase())),
            ("@@TITLE@@", title),
            ("@@DETAIL@@", &html_text(&detail)),
            ("@@INPUT@@", &html_text(field(check, "input")?)),
            ("@@HOST@@", &html_text(field(check, "host")?)),
            ("@@REASON@@", &html_text(field(check, "reason")?)),
            (
                "@@MATCHED@@",
                &html_text(check["matched"].as_str().unwrap_or("—")),
            ),
            ("@@LAN_TAG@@", tag(lan)),
            ("@@LAN_ROUTE@@", &html_text(&lan.to_uppercase())),
            ("@@PUBLIC_TAG@@", tag(public)),
            ("@@PUBLIC_ROUTE@@", &html_text(&public.to_uppercase())),
            ("@@VPN_TAG@@", vpn_tag),
            ("@@VPN_ROUTE@@", &html_text(&vpn.to_uppercase())),
            (
                "@@VPN_MATCHED@@",
                &html_text(check["vpnMatched"].as_str().unwrap_or("no VPN rule")),
            ),
            (
                "@@DIMENSIONS@@",
                &html_text(&section_dimensions(check, lan, public, vpn)?),
            ),
        ],
    ))
}

fn route_check_form(check: Option<&Value>) -> Result<String, &'static str> {
    let verdict = check.map(route_verdict).transpose()?.unwrap_or_default();
    let value = check.map(|c| field(c, "input")).transpose()?.unwrap_or("");
    Ok(fill(
        FORM,
        &[
            ("@@VALUE@@", &html_text(value)),
            ("@@FOCUS@@", if check.is_none() { "autofocus" } else { "" }),
            ("@@VERDICT@@", &verdict),
        ],
    ))
}

/// Compose the verified islands in-process; absence is distinct from a
/// failed loader. This is not a router and must not be used as a fallback
/// for unresolved admin authentication or for missing page controls.
pub fn smart_dns_page_sections(
    input: SmartDnsPageSectionsInput<'_>,
) -> Result<SmartDnsPageSections, Box<dyn std::error::Error>> {
    Ok(SmartDnsPageSections {
        draft: smart_dns_draft_section_html(input.draft)?,
        delivery: smart_dns_delivery_section_html(input.delivery)?,
        route_check: route_check_form(input.check)?,
        restricted_services: restricted_section(input.restricted)?,
        smart_edge: edge_section(input.smart_edge)?,
        rules_editor: rules_editor_section(input.rules_editor)?,
        geo_catalog: geo_catalog_section(input.geo_catalog)?,
        notices: operator_notices(input.notices),
        quick_route_script: fill(
            QUICK,
            &[("@@REVISION@@", &script_string(input.revision.unwrap_or("")))],
        ),
    })
}
