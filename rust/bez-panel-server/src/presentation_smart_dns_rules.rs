use super::{smart_dns_delivery::script_string, smart_dns_sections::fill};
use crate::presentation_shell::html_text;
use serde_json::Value;
use std::collections::BTreeMap;

include!("presentation_smart_dns_rules_options.rs");

const EDITOR: &str = include_str!("presentation_assets/smart-dns-rules-editor.html");
const ROW: &str = include_str!("presentation_assets/smart-dns-rules-row.html");
const CIDR: &str = include_str!("presentation_assets/smart-dns-rules-cidr.html");
const GEO_BADGE: &str = include_str!("presentation_assets/smart-dns-rules-geo-badge.html");
const PROTECTED_BADGE: &str =
    include_str!("presentation_assets/smart-dns-rules-protected-badge.html");
const DUPLICATE_BADGE: &str =
    include_str!("presentation_assets/smart-dns-rules-duplicate-badge.html");
const REMOVE: &str = include_str!("presentation_assets/smart-dns-rules-remove.html");

struct Rule<'a> {
    id: &'a str,
    text: &'a str,
    matching: &'a str,
    through: Vec<&'a str>,
    conditions: Vec<&'a str>,
}

fn string<'a>(input: &'a Value, key: &str) -> Result<&'a str, &'static str> {
    input[key]
        .as_str()
        .ok_or("missing prepared routing rule text")
}

fn array<'a>(input: &'a Value, key: &str) -> Result<&'a [Value], &'static str> {
    input[key]
        .as_array()
        .map(Vec::as_slice)
        .ok_or("missing prepared routing rule list")
}

fn strings<'a>(input: &'a Value, key: &str) -> Result<Vec<&'a str>, &'static str> {
    array(input, key)?
        .iter()
        .map(|value| {
            value
                .as_str()
                .ok_or("invalid prepared routing rule list item")
        })
        .collect()
}

fn parse(input: &Value) -> Result<Rule<'_>, &'static str> {
    Ok(Rule {
        id: string(input, "id")?,
        text: string(input, "text")?,
        matching: string(input, "match")?,
        through: strings(input, "through")?,
        conditions: strings(input, "conditions")?,
    })
}

fn trim_host(text: &str) -> String {
    text.trim_matches(|ch: char| ch.is_whitespace() || ch == '\u{feff}')
        .to_lowercase()
}

fn protected(rule: &Rule<'_>, suffixes: &[&str]) -> bool {
    let host = trim_host(rule.text);
    rule.id.starts_with("protected:")
        || suffixes.iter().any(|suffix| {
            host == *suffix
                || host
                    .strip_suffix(*suffix)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

fn geo(rule: &Rule<'_>) -> bool {
    let host = trim_host(rule.text);
    rule.matching == "set" || host.starts_with("geoip:") || host.starts_with("geosite:")
}

fn target_name(name: &str) -> &str {
    match name {
        "vpn2" => "VPN 2",
        "vusa" => "VUSA",
        _ => name,
    }
}

fn route_phrase(through: &[&str]) -> String {
    match through {
        [] => "маршрут не задан".into(),
        ["direct", ..] => "напрямую, без туннеля".into(),
        [first, second, ..] => format!(
            "сначала {}, при сбое {}",
            target_name(first),
            target_name(second)
        ),
        [first] => format!("через {}", target_name(first)),
    }
}

fn condition_phrase(conditions: &[&str]) -> String {
    match conditions {
        [] => "не применяется ни при каких условиях".into(),
        [_, _, _, ..] => "применяется всегда".into(),
        values => format!(
            "только {}",
            values
                .iter()
                .map(|value| match *value {
                    "internalDns" => "в локальной сети",
                    "externalDns" => "во внешней сети",
                    _ => "при включённом VPN",
                })
                .collect::<Vec<_>>()
                .join(" и ")
        ),
    }
}

fn original(rule: &Rule<'_>) -> String {
    let mut conditions = rule.conditions.clone();
    conditions.sort_unstable();
    html_text(&format!(
        "{{\"text\":{},\"match\":{},\"through\":{},\"conditions\":{}}}",
        serde_json::json!(rule.text),
        serde_json::json!(rule.matching),
        serde_json::json!(rule.through),
        serde_json::json!(conditions)
    ))
}

fn on(condition: bool, fragment: &'static str) -> &'static str {
    if condition {
        fragment
    } else {
        ""
    }
}

fn option(value: &str, label: &str, selected: bool) -> String {
    format!(
        "<option value=\"{}\"{}>{}</option>",
        html_text(value),
        on(selected, " selected"),
        html_text(label)
    )
}

fn match_select(matching: &str, locked: bool) -> String {
    let options = MATCH_OPTIONS
        .into_iter()
        .map(|(value, label)| option(value, label, value == matching))
        .collect::<String>();
    format!("<select class=\"input rule-select\" data-field=\"match\"{} title=\"Как сопоставлять домен\">{options}</select>", on(locked, " disabled"))
}

fn route_select(through: &[&str], locked: bool, geo: bool) -> String {
    let selected = through.join(",");
    let choices = ROUTE_OPTIONS
        .into_iter()
        .filter(|(value, _)| !geo || *value != "direct");
    let known = choices.clone().any(|(value, _)| value == selected);
    let options = choices
        .map(|(value, label)| option(value, label, value == selected))
        .collect::<String>();
    let unknown = if known {
        String::new()
    } else {
        option(&selected, &selected, true)
    };
    format!("<select class=\"input rule-select\" data-field=\"through\"{} title=\"Куда направляется DNS-запрос: напрямую или через туннель\">{options}{unknown}</select>", on(locked, " disabled"))
}

fn chips(conditions: &[&str], locked: bool, geo: bool) -> String {
    let chips = CONDITION_OPTIONS.into_iter().map(|(value, label, hint)| {
        let checked = if geo { value == "vpn" } else { conditions.contains(&value) };
        let disabled = locked || (geo && value != "vpn");
        format!("<label class=\"chip\" title=\"{}\"><input type=\"checkbox\" data-condition=\"{value}\"{}{}><span>{label}</span></label>",
            html_text(hint), on(checked, " checked"), on(disabled, " disabled"))
    }).collect::<String>();
    format!("<div class=\"rule-conds\">{chips}</div>")
}

fn render_row(rule: &Rule<'_>, index: usize, suffixes: &[&str], duplicate: bool) -> String {
    let geo = geo(rule);
    let protected = protected(rule, suffixes);
    let locked = geo || protected;
    let badges = [
        on(geo, GEO_BADGE),
        on(protected, PROTECTED_BADGE),
        on(duplicate, DUPLICATE_BADGE),
    ]
    .concat();
    let summary = format!(
        "{} → {}, {}",
        rule.text,
        route_phrase(&rule.through),
        condition_phrase(&rule.conditions)
    );
    let text = html_text(rule.text);
    fill(
        ROW,
        &[
            ("@@LOCKED_CLASS@@", on(locked, " is-locked")),
            ("@@ID@@", &html_text(rule.id)),
            ("@@TEXT1@@", &text),
            ("@@ROUTE@@", &html_text(&rule.through.join(","))),
            ("@@CONDITIONS@@", &html_text(&rule.conditions.join(","))),
            ("@@LOCKED_BIT@@", if locked { "1" } else { "0" }),
            ("@@ORIGINAL@@", &original(rule)),
            ("@@INDEX@@", &(index + 1).to_string()),
            ("@@TEXT2@@", &text),
            ("@@TEXT3@@", &text),
            ("@@READONLY@@", on(locked, " readonly")),
            ("@@MATCH@@", &match_select(rule.matching, locked)),
            (
                "@@ROUTE_SELECT@@",
                &route_select(&rule.through, locked, geo),
            ),
            ("@@CHIPS@@", &chips(&rule.conditions, locked, geo)),
            ("@@REMOVE@@", on(!protected, REMOVE)),
            ("@@RULE_SUMMARY@@", &html_text(&summary)),
            ("@@BADGES@@", &badges),
        ],
    )
}

fn counts<'a>(values: impl Iterator<Item = &'a str>) -> BTreeMap<&'a str, usize> {
    values.fold(BTreeMap::new(), |mut totals, value| {
        *totals.entry(value).or_default() += 1;
        totals
    })
}

/// Render from the authoritative snapshot prepared by the existing policy
/// caller. No detection of configurable CIDRs, no revision minting, no writes.
pub(super) fn rules_editor_section(prepared: Option<&Value>) -> Result<String, &'static str> {
    let Some(prepared) = prepared else {
        return Ok(String::new());
    };
    let revision = string(prepared, "revision")?;
    let suffixes = strings(prepared, "protectedSuffixes")?;
    let cidrs = strings(prepared, "controlCidrs")?;
    let rules = array(prepared, "rules")?
        .iter()
        .map(parse)
        .collect::<Result<Vec<_>, _>>()?;
    let counts_by_domain = counts(rules.iter().map(|rule| rule.text));
    let rows = rules
        .iter()
        .enumerate()
        .map(|(index, rule)| render_row(rule, index, &suffixes, counts_by_domain[rule.text] > 1))
        .collect::<String>();
    let route_counts = counts(
        rules
            .iter()
            .filter_map(|rule| rule.through.first().copied()),
    );
    let summary = [("direct", "прямых"), ("vpn2", "VPN 2"), ("vusa", "VUSA")]
        .into_iter()
        .filter_map(|(key, name)| route_counts.get(key).map(|count| format!("{count} {name}")))
        .collect::<Vec<_>>()
        .join(" · ");
    let locked = rules
        .iter()
        .filter(|rule| protected(rule, &suffixes))
        .count();
    let locked_count = if locked == 0 {
        String::new()
    } else {
        format!(", {locked} из них закреплены политикой безопасности")
    };
    let system_rows = cidrs
        .iter()
        .map(|cidr| {
            let cidr = html_text(cidr);
            fill(CIDR, &[("@@CIDR1@@", &cidr), ("@@CIDR2@@", &cidr)])
        })
        .collect::<String>();
    let template = render_row(
        &Rule {
            id: "",
            text: "",
            matching: "suffix",
            through: vec!["direct"],
            conditions: vec!["externalDns", "internalDns", "vpn"],
        },
        0,
        &suffixes,
        false,
    );
    let total = (rules.len() + cidrs.len()).to_string();
    let cidrs_js = format!(
        "[{}]",
        cidrs
            .iter()
            .map(|cidr| script_string(cidr))
            .collect::<Vec<_>>()
            .join(",")
    );
    Ok(fill(
        EDITOR,
        &[
            ("@@COUNT@@", &rules.len().to_string()),
            ("@@SUMMARY@@", &summary),
            ("@@LOCKED_COUNT@@", &locked_count),
            ("@@TOTAL1@@", &total),
            ("@@TOTAL2@@", &total),
            ("@@SYSTEM_ROWS@@", &system_rows),
            ("@@ROWS@@", &rows),
            ("@@REVISION@@", &html_text(revision)),
            ("@@ADD_TEMPLATE@@", &template),
            ("@@SCRIPT_CIDRS@@", &cidrs_js),
        ],
    ))
}
