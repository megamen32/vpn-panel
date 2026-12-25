//! Source-derived admin detail Happ and DNS sections. Candidate presentation only.
use crate::presentation_shell::html_text as esc;
use serde_json::Value;
macro_rules! asset {
    ($n:literal) => {
        include_str!(concat!("presentation_assets/admin-detail-", $n, ".html"))
    };
}
fn fill(template: &str, values: &[&str]) -> String {
    let mut out = String::new();
    let mut tail = template;
    for (i, v) in values.iter().enumerate() {
        let marker = format!("@@{i}@@");
        let (head, rest) = tail.split_once(&marker).expect("source-derived marker");
        out.push_str(head);
        out.push_str(v);
        tail = rest;
    }
    out.push_str(tail.strip_suffix("@@END@@").unwrap_or(tail));
    out
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidDetailServices;
fn positive_id(v: &str) -> bool {
    !v.is_empty()
        && !v.starts_with('0')
        && v.bytes().all(|c| c.is_ascii_digit())
        && v.parse::<i64>().is_ok_and(|n| n > 0)
}
fn safe_copy(v: &str) -> bool {
    v.chars()
        .all(|c| !c.is_control() && !matches!(c, '\'' | '\\' | '\u{2028}' | '\u{2029}'))
}
pub struct DnsView<'a> {
    pub client_id: &'a str,
    pub enabled: bool,
    pub mobileconfig: Option<&'a str>,
}
pub fn dns_section(
    account: &str,
    dns: Option<DnsView<'_>>,
) -> Result<String, InvalidDetailServices> {
    if !positive_id(account) {
        return Err(InvalidDetailServices);
    };
    let account = esc(account);
    let Some(d) = dns else {
        return Ok(fill(
            asset!("dns"),
            &[
                asset!("dns-absent-status"),
                &fill(asset!("dns-absent"), &[&account]),
            ],
        ));
    };
    if d.client_id.len() != 48
        || !d
            .client_id
            .bytes()
            .all(|c| c.is_ascii_digit() || matches!(c, b'a'..=b'f'))
        || (!d.enabled && d.mobileconfig.is_some())
        || d.mobileconfig.is_some_and(|s| !safe_copy(s))
    {
        return Err(InvalidDetailServices);
    };
    let id = esc(d.client_id);
    let doh = esc(&format!(
        "https://dns.example.com/dns-query/{}",
        d.client_id
    ));
    let dot = esc(&format!("{}.dns.example.com", d.client_id));
    let mobile = d
        .mobileconfig
        .filter(|s| !s.is_empty())
        .map(|s| {
            let v = esc(s);
            fill(asset!("dns-mobile"), &[&v, &v, &v, &v])
        })
        .unwrap_or_default();
    let status = fill(
        asset!("dns-status"),
        if d.enabled {
            &["tag-success", "Enabled"]
        } else {
            &["tag-error", "Disabled"]
        },
    );
    let (next, button_class, button) = if d.enabled {
        ("false", "btn-ghost", "Disable")
    } else {
        ("true", "btn-success", "Enable")
    };
    let body = fill(
        asset!("dns-body"),
        &[
            &id,
            &id,
            &doh,
            &doh,
            &dot,
            &dot,
            &dot,
            &id,
            &mobile,
            &account,
            &account,
            next,
            button_class,
            button,
        ],
    );
    Ok(fill(asset!("dns"), &[&status, &body]))
}
pub struct HwidView<'a> {
    pub id: &'a str,
    pub hwid: &'a str,
    pub device_name: Option<&'a str>,
    pub device_model: Option<&'a str>,
    pub os_version: Option<&'a str>,
    pub app_version: Option<&'a str>,
    pub last_seen_ms: Option<i64>,
}
pub struct HappView<'a> {
    pub install_code: &'a str,
    pub install_deeplink: &'a str,
    pub subscription_deeplink: &'a str,
    pub status: i32,
    pub limit: i32,
    pub hwids: &'a [HwidView<'a>],
    pub settings: &'a Value,
    pub now_ms: i64,
}
fn hwid_row(account: &str, h: &HwidView<'_>, now: i64) -> Result<String, InvalidDetailServices> {
    if !positive_id(h.id) {
        return Err(InvalidDetailServices);
    };
    let days = h
        .last_seen_ms
        .and_then(|t| now.checked_sub(t))
        .map(|d| d.div_euclid(86_400_000));
    let class = match days {
        Some(d) if d <= 1 => "tag-success",
        Some(d) if d <= 7 => "tag-info",
        _ => "tag-neutral",
    };
    let label = match days {
        Some(0) => "Online today".into(),
        Some(1) => "Yesterday".into(),
        Some(d) => format!("{d}d ago"),
        None => "NaNd ago".into(),
    };
    let name = h
        .device_name
        .filter(|s| !s.is_empty())
        .map(|s| fill(asset!("hwid-name"), &[&esc(s)]))
        .unwrap_or_default();
    let mut info = Vec::new();
    for s in [h.device_model, h.os_version]
        .into_iter()
        .flatten()
        .filter(|s| !s.is_empty())
    {
        info.push(s.to_owned())
    }
    if let Some(s) = h.app_version.filter(|s| !s.is_empty()) {
        info.push(format!("Happ {s}"))
    }
    let info = if info.is_empty() {
        String::new()
    } else {
        fill(asset!("hwid-info"), &[&esc(&info.join(" / "))])
    };
    Ok(fill(
        asset!("hwid-row"),
        &[
            &esc(h.hwid),
            &name,
            &info,
            class,
            &label,
            &esc(account),
            &esc(h.id),
        ],
    ))
}
const OPTIONS: &[(&str, &str, &[&str])] = &[
    (
        "subscription-auto-update-enable",
        "Auto-update subscriptions",
        &[],
    ),
    (
        "subscription-autoconnect",
        "Auto-connect on subscription load",
        &[],
    ),
    (
        "subscription-autoconnect-type",
        "Auto-connect type",
        &["lastused", "lowestdelay"],
    ),
    ("subscription-ping-onopen-enabled", "Ping on open", &[]),
    ("subscription-always-hwid-enable", "Always send HWID", &[]),
    (
        "subscription-auto-update-open-enable",
        "Auto-update on open",
        &[],
    ),
    ("local-dns-enable", "Local DNS", &[]),
    ("fragmentation-enable", "Fragmentation", &[]),
    (
        "fragmentation-type",
        "Fragmentation type",
        &["xray", "advanced"],
    ),
    (
        "fragmentation-packets",
        "Fragmentation packets",
        &["tlshello", "1-3"],
    ),
    ("ping-type", "Ping type", &["proxy", "tcp", "icmp"]),
    ("app-auto-start", "App auto-start", &[]),
    (
        "notification-subs-expire",
        "Subscription expiry notification",
        &[],
    ),
    (
        "server-address-resolve-enable",
        "Server address resolve",
        &[],
    ),
    (
        "per-app-proxy-mode",
        "Per-app proxy mode",
        &["off", "on", "bypass"],
    ),
];
pub fn settings_html(settings: &Value) -> Result<String, InvalidDetailServices> {
    let s = settings.as_object().ok_or(InvalidDetailServices)?;
    let mut result = String::new();
    for &(key, label, options) in OPTIONS {
        let current = s.get(key);
        let row = if options.is_empty() {
            let on =
                current.is_some_and(|v| v.as_bool() == Some(true) || v.as_str() == Some("true"));
            fill(
                asset!("setting-bool"),
                &[
                    key,
                    label,
                    key,
                    if on { "true" } else { "false" },
                    if on { "checked" } else { "" },
                ],
            )
        } else {
            let opts = options
                .iter()
                .map(|o| {
                    fill(
                        asset!("setting-option"),
                        &[
                            o,
                            if current.and_then(Value::as_str) == Some(*o) {
                                "selected"
                            } else {
                                ""
                            },
                            o,
                        ],
                    )
                })
                .collect::<String>();
            fill(asset!("setting-select"), &[label, key, &opts])
        };
        result.push_str(&row)
    }
    Ok(result)
}
pub fn happ_section(
    account: &str,
    happ: Option<HappView<'_>>,
) -> Result<String, InvalidDetailServices> {
    if !positive_id(account) {
        return Err(InvalidDetailServices);
    };
    let Some(h) = happ else {
        return Ok(fill(
            asset!("happ"),
            &[
                asset!("happ-absent-status"),
                &fill(asset!("happ-absent"), &[&esc(account)]),
            ],
        ));
    };
    if ![h.install_code, h.install_deeplink, h.subscription_deeplink]
        .into_iter()
        .all(safe_copy)
    {
        return Err(InvalidDetailServices);
    };
    let rows = if h.hwids.is_empty() {
        asset!("hwids-empty").into()
    } else {
        h.hwids
            .iter()
            .map(|r| hwid_row(account, r, h.now_ms))
            .collect::<Result<Vec<_>, _>>()?
            .join("")
    };
    let reached = (h.hwids.len() as i64) >= i64::from(h.limit);
    let count = h.hwids.len().to_string();
    let limit = h.limit.to_string();
    let account = esc(account);
    let code = esc(h.install_code);
    let install = esc(h.install_deeplink);
    let sub = esc(h.subscription_deeplink);
    let settings = settings_html(h.settings)?;
    let active = h.status == 10;
    let body = fill(
        asset!("happ-body"),
        &[
            &code,
            &code,
            &install,
            &sub,
            &limit,
            &limit,
            &account,
            if reached {
                "var(--error)"
            } else {
                "var(--text)"
            },
            &count,
            &limit,
            if active { "tag-success" } else { "tag-error" },
            if active { "Active" } else { "Disabled" },
            if reached {
                "<span class=\"tag tag-error\">Limit reached!</span>"
            } else {
                ""
            },
            &account,
            &rows,
            &account,
            &account,
            &settings,
            &account,
            &account,
            if active {
                "Disable install"
            } else {
                "Enable install"
            },
        ],
    );
    Ok(fill(asset!("happ"), &[asset!("happ-status"), &body]))
}
