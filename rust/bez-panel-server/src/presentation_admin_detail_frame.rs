//! Exact interactive admin user detail frame. Only pure, admitted presentation inputs.
use super::{
    account_complete::admin_installer_card, admin_tests_chrome::admin_layout,
    PreparedAccountInstall,
};
use crate::presentation_shell::{html_text as esc, page};
use std::collections::{HashMap, HashSet};
macro_rules! asset {
    ($n:literal) => {
        include_str!(concat!("presentation_assets/admin-detail-", $n, ".html"))
    };
}
pub(super) fn fill(template: &str, values: &[&str]) -> String {
    let mut out = String::new();
    let mut tail = template;
    for (i, v) in values.iter().enumerate() {
        let marker = format!("@@{i}@@");
        let (head, rest) = tail.split_once(&marker).expect("source-derived marker");
        out.push_str(&head.replace("@@WS@@",""));
        out.push_str(v);
        tail = rest;
    }
    out.push_str(&tail.strip_suffix("@@END@@").unwrap_or(tail).replace("@@WS@@",""));
    out
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidAdminDetailFrame;
fn positive_id(v: &str) -> bool {
    !v.is_empty()
        && !v.starts_with('0')
        && v.bytes().all(|c| c.is_ascii_digit())
        && v.parse::<i64>().is_ok_and(|n| n > 0)
}
fn safe_inline(v: &str) -> bool {
    v.chars()
        .all(|c| !c.is_control() && !matches!(c, '\'' | '\\' | '\u{2028}' | '\u{2029}'))
}
pub(super) fn flag(id: &str) -> &'static str {
    if id.starts_with("de-") || id.contains("-de-") {
        "🇩🇪"
    } else if id.starts_with("us-") || id.contains("-us-") {
        "🇺🇸"
    } else if id.starts_with("ru-") {
        "🇷🇺"
    } else if id.starts_with("nl-") {
        "🇳🇱"
    } else {
        ""
    }
}
pub(super) fn time_ago(now: i64, checked: Option<i64>) -> String {
    let Some(t) = checked else {
        return "NaNd ago".into();
    };
    let mins = now.saturating_sub(t).div_euclid(60_000);
    if mins < 1 {
        "just now".into()
    } else if mins < 60 {
        format!("{mins}m ago")
    } else if mins < 1440 {
        format!("{}h ago", mins / 60)
    } else {
        format!("{}d ago", mins / 1440)
    }
}
pub struct EndpointView<'a> {
    pub id: &'a str,
    pub label: &'a str,
    pub kind: &'a str,
    pub enabled: bool,
}
pub struct SiteView<'a> {
    pub label: &'a str,
    pub code: Option<&'a str>,
    pub ms: Option<i32>,
    pub ok: bool,
}
pub struct HealthView<'a> {
    pub endpoint_id: &'a str,
    pub latency: Option<i32>,
    pub passed: u32,
    pub failed: u32,
    pub checked_at_ms: Option<i64>,
    pub legacy_checked_at_ms: Option<i64>,
    pub sites: &'a [SiteView<'a>],
}
pub(super) fn health_status(h: Option<&HealthView<'_>>, now: i64) -> Option<bool> {
    let h = h?;
    let age = now.checked_sub(h.legacy_checked_at_ms?)?;
    if !(0..=75 * 60 * 1000).contains(&age) {
        return None;
    }
    let total = u64::from(h.passed) + u64::from(h.failed);
    Some(total >= 3 && h.passed >= 2 && u64::from(h.passed) * 10 >= total * 7)
}
fn endpoint_row(
    e: &EndpointView<'_>,
    selected: bool,
    h: Option<&HealthView<'_>>,
    now: i64,
) -> String {
    let id = esc(e.id);
    let label = esc(e.label);
    let kind = esc(e.kind);
    let (health_class, health_text) = match health_status(h, now) {
        Some(true) => ("tag-success", "works"),
        Some(false) => ("tag-error", "fails"),
        None => ("tag-neutral", "no check"),
    };
    let latency = h.and_then(|h| h.latency);
    let ping = latency.map_or_else(|| "—".into(), |ms| format!("{ms}ms"));
    let class = match latency {
        Some(ms) if ms < 100 => "green",
        Some(ms) if ms < 300 => "blue",
        Some(_) => "red",
        None => "",
    };
    let pass = h.map_or_else(
        || "—".into(),
        |h| format!("{}/{}", h.passed, u64::from(h.passed) + u64::from(h.failed)),
    );
    let checked = h.map_or_else(|| "never".into(), |h| time_ago(now, h.checked_at_ms));
    let tags = h.filter(|h| !h.sites.is_empty()).map_or_else(
        || asset!("endpoint-sites-empty").into(),
        |h| {
            h.sites
                .iter()
                .take(4)
                .map(|s| {
                    let ms =
                        s.ms.filter(|v| *v != 0)
                            .map_or_else(String::new, |v| format!(" · {v}ms"));
                    fill(
                        asset!("endpoint-site"),
                        &[
                            if s.ok { "ok" } else { "fail" },
                            &esc(s.code.unwrap_or("")),
                            &ms,
                            &esc(s.label),
                        ],
                    )
                })
                .collect::<String>()
        },
    );
    fill(
        asset!("endpoint-row"),
        &[
            &id,
            if selected { "checked" } else { "" },
            &id,
            &id,
            flag(e.id),
            &label,
            if e.enabled {
                "tag-success"
            } else {
                "tag-error"
            },
            if e.enabled { "ON" } else { "OFF" },
            &kind,
            health_class,
            health_text,
            class,
            &esc(&ping),
            &esc(&pass),
            &esc(&checked),
            &tags,
        ],
    )
}
pub fn endpoint_checkboxes(
    endpoints: &[EndpointView<'_>],
    selected: &[&str],
    health: &[HealthView<'_>],
    user_facing: &[&str],
    now: i64,
) -> String {
    let map: HashMap<_, _> = health.iter().map(|h| (h.endpoint_id, h)).collect();
    let selected: HashSet<_> = selected.iter().copied().collect();
    let products: HashSet<_> = user_facing.iter().copied().collect();
    let mut primary = String::new();
    let mut diagnostic = String::new();
    let mut count = 0usize;
    for e in endpoints {
        let row = endpoint_row(e, selected.contains(e.id), map.get(e.id).copied(), now);
        if products.contains(e.id) {
            primary.push_str(&row)
        } else {
            diagnostic.push_str(&row);
            count += 1
        }
    }
    if count > 0 {
        primary.push_str(&fill(
            asset!("diagnostic-wrap"),
            &[&count.to_string(), &diagnostic],
        ))
    }
    primary
}
pub struct SlotView<'a> {
    pub label: &'a str,
    pub url: Option<&'a str>,
    pub reason: Option<&'a str>,
}
fn slot_rows(slots: &[SlotView<'_>]) -> Result<String, InvalidAdminDetailFrame> {
    if slots.is_empty() {
        return Ok(asset!("slot-empty").into());
    }
    slots
        .iter()
        .map(|s| {
            let label = esc(s.label);
            match s.url.filter(|v| !v.is_empty()) {
                None => Ok(fill(
                    asset!("slot-unavailable"),
                    &[
                        &label,
                        &esc(s
                            .reason
                            .filter(|s| !s.is_empty())
                            .unwrap_or("not configured")),
                    ],
                )),
                Some(url) if safe_inline(url) => {
                    let url = esc(url);
                    Ok(fill(asset!("slot-available"), &[&label, &url, &url]))
                }
                Some(_) => Err(InvalidAdminDetailFrame),
            }
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|rows| rows.concat())
}
pub struct TokenFrame<'a> {
    pub raw: &'a str,
    pub subscription: &'a str,
    pub managed_v2box: &'a str,
    pub v2box_deeplink: &'a str,
    pub happ_sub_deeplink: &'a str,
    pub legacy_macos: &'a str,
    pub xray_macos: &'a str,
    pub legacy_windows: &'a str,
    pub desktop: PreparedAccountInstall<'a>,
}
fn token_sections(
    account: &str,
    t: Option<TokenFrame<'_>>,
) -> Result<[String; 5], InvalidAdminDetailFrame> {
    let Some(t) = t else {
        return Ok([
            asset!("sub-absent").into(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        ]);
    };
    if t.raw.is_empty()
        || !t
            .raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        || ![t.subscription, t.happ_sub_deeplink]
            .into_iter()
            .all(safe_inline)
    {
        return Err(InvalidAdminDetailFrame);
    }
    let raw = esc(t.raw);
    let qr_btn = fill(asset!("sub-qr-btn"), &[&raw]);
    let links = fill(asset!("sub-config-links"), &[&raw, &raw, &raw]);
    let qr_img = fill(asset!("sub-qr-img"), &[&raw, &raw]);
    let sub = esc(t.subscription);
    let sub = fill(
        asset!("sub"),
        &[
            &sub,
            &esc(t.v2box_deeplink),
            &esc(t.managed_v2box),
            &sub,
            &esc(t.happ_sub_deeplink),
            &qr_btn,
            &links,
            &qr_img,
        ],
    );
    let mac = esc(t.legacy_macos);
    let xray = esc(t.xray_macos);
    let win = esc(t.legacy_windows);
    Ok([
        sub,
        fill(asset!("legacy-mac"), &[&mac, &mac]),
        fill(asset!("xray-mac"), &[&xray, &xray]),
        fill(asset!("legacy-windows"), &[&win, &win]),
        admin_installer_card(t.desktop, account),
    ])
}
pub struct AdminDetailFrame<'a> {
    pub account_id: &'a str,
    pub login: &'a str,
    pub display_name: &'a str,
    pub uuid: &'a str,
    pub account_enabled: bool,
    pub client_enabled: bool,
    pub working_scope: bool,
    pub routing_enabled: bool,
    pub endpoint_html: &'a str,
    pub dns_html: &'a str,
    pub happ_html: &'a str,
    pub support_html: &'a str,
    pub token: Option<TokenFrame<'a>>,
    pub slots: &'a [SlotView<'a>],
}
pub fn admin_detail_frame(view: AdminDetailFrame<'_>) -> Result<String, InvalidAdminDetailFrame> {
    if !positive_id(view.account_id) {
        return Err(InvalidAdminDetailFrame);
    }
    let account = esc(view.account_id);
    let name = esc(view.display_name);
    let login = esc(view.login);
    let initials = String::from_utf16_lossy(
        &view
            .display_name
            .split(' ')
            .filter_map(|s| s.encode_utf16().next())
            .collect::<Vec<_>>(),
    )
    .to_uppercase();
    let initials = esc(&String::from_utf16_lossy(
        &initials.encode_utf16().take(2).collect::<Vec<_>>(),
    ));
    let login_json = serde_json::to_string(view.login)
        .map_err(|_| InvalidAdminDetailFrame)?
        .replace('<', "\\u003c");
    let active = view.account_enabled && view.client_enabled;
    let routing = fill(
        asset!("routing"),
        &[
            if view.routing_enabled {
                "tag-warning"
            } else {
                "tag-success"
            },
            if view.routing_enabled {
                "Enabled"
            } else {
                "Disabled"
            },
            &account,
            if view.routing_enabled {
                "false"
            } else {
                "true"
            },
            if view.routing_enabled {
                "btn-warning"
            } else {
                "btn-success"
            },
            if view.routing_enabled {
                "Disable routing"
            } else {
                "Enable routing"
            },
        ],
    );
    let scope = view.working_scope;
    let [sub, mac, xray, win, desktop] = token_sections(view.account_id, view.token)?;
    let slots = slot_rows(view.slots)?;
    let frame = fill(
        asset!("frame"),
        &[
            &initials,
            &name,
            &login,
            if active { "tag-success" } else { "tag-error" },
            if active { "Active" } else { "Disabled" },
            if scope {
                "Tested only"
            } else {
                "All endpoints"
            },
            if scope {
                "btn-secondary"
            } else {
                "btn-primary"
            },
            if scope { "false" } else { "true" },
            &account,
            if scope {
                "btn-primary"
            } else {
                "btn-secondary"
            },
            if scope { "true" } else { "false" },
            &account,
            &account,
            &name,
            &login,
            if view.account_enabled {
                "true"
            } else {
                "false"
            },
            if view.account_enabled { "checked" } else { "" },
            view.endpoint_html,
            &login_json,
            &login,
            &account,
            &login,
            &account,
            view.dns_html,
            &routing,
            view.happ_html,
            &sub,
            &esc(view.uuid),
            &mac,
            &xray,
            &win,
            &desktop,
            view.support_html,
            &slots,
            asset!("qr-modal"),
        ],
    );
    Ok(page(
        &format!("User {}", view.login),
        &admin_layout("/admin", &frame),
    ))
}
