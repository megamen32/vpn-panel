use crate::{
    presentation_shell::{html_text as esc, page},
    smart_dns_allowlist_contract::Entry,
};
macro_rules! a {
    ($n:literal) => {
        include_str!(concat!("presentation_assets/allowlist-", $n, ".html"))
    };
}
fn fill(template: &str, values: &[&str]) -> String {
    let mut out = String::new();
    let mut tail = template;
    for (i, v) in values.iter().enumerate() {
        let key = format!("@@{i}@@");
        let (h, t) = tail
            .split_once(&key)
            .expect("source-derived allowlist marker");
        out.push_str(&h.replace("@@WS@@", ""));
        out.push_str(v);
        tail = t
    }
    out.push_str(&tail.replace("@@WS@@", ""));
    out
}
fn js_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}
pub fn normalize_display_ip(raw: &str) -> String {
    let s = js_trim(raw);
    let s = s.strip_prefix("::ffff:").unwrap_or(s);
    let s = js_trim(s.split(',').next().unwrap_or(""));
    s.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(s)
        .into()
}
/// The caller must qualify the transport peer and the overwrite-only forwarding contract.
pub fn detected_ip(
    peer: &str,
    xff: Option<&str>,
    xri: Option<&str>,
    trusted_proxy: bool,
) -> String {
    if trusted_proxy {
        if let Some(v) = xff.filter(|s| !js_trim(s).is_empty()) {
            return normalize_display_ip(v);
        }
        if let Some(v) = xri.filter(|s| !js_trim(s).is_empty()) {
            return normalize_display_ip(v);
        }
    }
    normalize_display_ip(peer)
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Public,
    Loopback,
    Private,
    Reserved,
    Invalid,
}
fn ipv4(s: &str) -> Scope {
    let ns = s
        .split('.')
        .map(|p| {
            if (1..=3).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_digit()) {
                p.parse::<u8>().ok()
            } else {
                None
            }
        })
        .collect::<Option<Vec<_>>>();
    let Some(n) = ns.filter(|n| n.len() == 4) else {
        return Scope::Invalid;
    };
    let (a, b, c) = (n[0], n[1], n[2]);
    match (a, b, c) {
        (127, _, _) => Scope::Loopback,
        (10, _, _) | (172, 16..=31, _) | (192, 168, _) => Scope::Private,
        (0, _, _)
        | (169, 254, _)
        | (100, 64..=127, _)
        | (192, 0, 0 | 2)
        | (198, 18 | 19, _)
        | (198, 51, 100)
        | (203, 0, 113)
        | (224..=255, _, _) => Scope::Reserved,
        _ => Scope::Public,
    }
}
pub fn classify(raw: &str) -> Scope {
    let ip = normalize_display_ip(raw);
    if ip.is_empty() {
        return Scope::Invalid;
    }
    if !ip.contains(':') {
        return ipv4(&ip);
    }
    let low = ip.to_ascii_lowercase();
    match low.as_str() {
        "::1" | "0:0:0:0:0:0:0:1" => return Scope::Loopback,
        "::" => return Scope::Reserved,
        _ => {}
    }
    if let Some(v4) = low.strip_prefix("::ffff:").filter(|s| s.contains('.')) {
        return ipv4(v4);
    }
    if low.parse::<std::net::Ipv6Addr>().is_err() {
        return Scope::Invalid;
    }
    if low.starts_with("fc") || low.starts_with("fd") {
        Scope::Private
    } else if ["fe8", "fe9", "fea", "feb", "ff", "2001:db8"]
        .iter()
        .any(|p| low.starts_with(p))
    {
        Scope::Reserved
    } else {
        Scope::Public
    }
}
fn scope_label(s: Scope) -> &'static str {
    match s {
        Scope::Loopback => "a loopback address",
        Scope::Private => "a private (RFC1918) address",
        Scope::Reserved => "a reserved address",
        Scope::Invalid => "not a valid IP address",
        Scope::Public => "a public address",
    }
}
fn scope_reason(s: Scope) -> &'static str {
    match s{Scope::Loopback=>"The request came from the panel host itself, so this address can never identify a remote DNS client.",Scope::Private=>"SmartDNS matches clients by their public source IP, so a LAN address is useless here.",Scope::Reserved=>"SmartDNS matches clients by their public source IP, so a reserved or link-local address is useless here.",Scope::Invalid=>"The request did not carry a usable IP address.",Scope::Public=>""}
}
fn duration(ms: i64) -> String {
    let sec = ms.max(0) / 1000;
    if sec < 60 {
        return format!("{sec}s");
    }
    let min = sec / 60;
    if min < 60 {
        return format!("{min} min");
    }
    let hr = min / 60;
    if hr < 48 {
        let rem = min % 60;
        return if rem == 0 {
            format!("{hr}h")
        } else {
            format!("{hr}h {rem}m")
        };
    }
    let days = hr / 24;
    let rem = hr % 24;
    if rem == 0 {
        format!("{days}d")
    } else {
        format!("{days}d {rem}h")
    }
}
fn local(ms: i64, format: &impl Fn(i64) -> String) -> String {
    if ms <= 0 {
        "—".into()
    } else {
        format(ms)
    }
}
fn inactivity(entries: &[Entry]) -> i64 {
    entries
        .iter()
        .find_map(|e| e.inactivity_ms.filter(|n| *n != 0))
        .unwrap_or(30 * 86_400_000)
}
fn manual_term(ms: i64) -> String {
    if ms > 0 {
        format!("auto-removed after {} without traffic", duration(ms))
    } else {
        "kept until an admin removes it (no inactivity limit configured)".into()
    }
}
fn manual(e: &Entry) -> bool {
    let s = js_trim(&e.source).to_lowercase();
    e.permanent == Some(true) || s.starts_with("panel") || s == "manual"
}
fn source_note(s: &str) -> &'static str {
    match js_trim(s).to_lowercase().as_str() {
        "panel:manual" => "manual entry",
        "auto" => "auto-seeded",
        "panel" => "panel entry",
        _ => "",
    }
}
pub enum Status<'a> {
    None,
    Ok(&'a str),
    Error(&'a str),
}
pub struct Input<'a> {
    pub status: Status<'a>,
    pub detected_ip: &'a str,
    pub entries: &'a [Entry],
    pub ttl_ms: i64,
    pub server_now: i64,
    pub owner_base: &'a str,
}
fn row(e: &Entry, now: i64, default_win: i64, format: &impl Fn(i64) -> String) -> String {
    let mut class = "";
    let (kind, due) = if e.permanent == Some(true) {
        let idle = e.idle_ms.unwrap_or(0);
        let win = e.inactivity_ms.filter(|n| *n != 0).unwrap_or(default_win);
        let expiry = e.expires_at.unwrap_or_else(|| {
            e.last_seen
                .filter(|n| *n != 0)
                .map(|t| t + win)
                .unwrap_or(0)
        });
        let left = (expiry - now).max(0);
        let kind = fill(a!("type-permanent"), &[&esc(&manual_term(win))]);
        let due = if win <= 0 {
            a!("due-no-limit").replace("@@WS@@", "")
        } else if left <= 0 {
            class = " class=\"warn\"";
            fill(
                a!("due-window-passed"),
                &[&esc(&duration(idle)), &esc(&local(expiry, format))],
            )
        } else if (left as i128) * 4 < i128::from(win) {
            class = " class=\"warn\"";
            fill(
                a!("due-near-window"),
                &[&esc(&duration(left)), &esc(&local(expiry, format))],
            )
        } else {
            fill(
                a!("due-window"),
                &[
                    &esc(&duration(left)),
                    &esc(&local(expiry, format)),
                    &esc(&duration(idle)),
                ],
            )
        };
        (kind, due)
    } else {
        let remaining = e.until - now;
        let kind = if manual(e) {
            a!("type-manual")
        } else {
            a!("type-auto")
        }
        .replace("@@WS@@", "");
        let due = if e.until > 0 && remaining <= 0 {
            class = " class=\"warn\"";
            fill(a!("due-expired"), &[&esc(&local(e.until, format))])
        } else {
            fill(
                a!("due-ttl"),
                &[&esc(&duration(remaining)), &esc(&local(e.until, format))],
            )
        };
        (kind, due)
    };
    let seen = e
        .last_seen
        .filter(|n| *n > 0)
        .map(|t| {
            fill(
                a!("seen"),
                &[&esc(&local(t, format)), &esc(&duration(now - t))],
            )
        })
        .unwrap_or_else(|| a!("never").replace("@@WS@@", ""));
    let note = source_note(&e.source);
    let note = if note.is_empty() {
        String::new()
    } else {
        fill(a!("source-note"), &[&esc(note)])
    };
    let source = fill(a!("source"), &[&esc(&e.source), &note]);
    let ip = esc(&e.ip);
    let confirm=esc(&serde_json::to_string(&format!("Remove the access for {}? The device loses access to DNS-over-UDP until the entry is back.",e.ip)).expect("serialize string"));
    fill(
        a!("row"),
        &[class, &ip, &kind, &due, &seen, &source, &confirm, &ip, &ip],
    )
}
pub fn allowlist_html(input: Input<'_>, format: impl Fn(i64) -> String) -> String {
    let win = inactivity(input.entries);
    let term = manual_term(win);
    let status = match input.status {
        Status::None => String::new(),
        Status::Ok(m) => fill(
            a!("status-ok"),
            &[&esc(if m.is_empty() { "saved" } else { m })],
        ),
        Status::Error(m) => fill(
            a!("status-error"),
            &[&esc(if m.is_empty() { "unknown" } else { m })],
        ),
    };
    let mut scope = classify(input.detected_ip);
    if scope == Scope::Public
        && normalize_display_ip(input.detected_ip)
            .parse::<std::net::IpAddr>()
            .is_err()
    {
        scope = Scope::Invalid;
    }
    let public = scope == Scope::Public;
    let ip = esc(input.detected_ip);
    let detected = if input.detected_ip.is_empty() {
        a!("detect-none").replace("@@WS@@", "")
    } else if public {
        fill(
            a!("detect-public"),
            &[&ip, &ip, "auto", &ip, "panel:manual", &esc(&term)],
        )
    } else {
        fill(
            a!("detect-nonpublic"),
            &[&ip, &esc(scope_label(scope)), &esc(scope_reason(scope))],
        )
    };
    let note = if public {
        input
            .entries
            .iter()
            .find(|e| e.ip == input.detected_ip)
            .map(|e| {
                fill(
                    a!("detect-note"),
                    &[if manual(e) { "manual" } else { "auto-seeded" }],
                )
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    let rows = if input.entries.is_empty() {
        a!("rows-empty").replace("@@WS@@", "")
    } else {
        input
            .entries
            .iter()
            .map(|e| row(e, input.server_now, win, &format))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let opts = [
        ("panel:manual", format!("Manual entry — {term}")),
        (
            "auto",
            "Auto-seeded — plain TTL entry, no inactivity rule".into(),
        ),
        ("panel", format!("Panel entry — {term}")),
    ]
    .iter()
    .map(|(value, label)| fill(a!("option"), &[&esc(value), &esc(label)]))
    .collect::<Vec<_>>()
    .join("\n            ");
    let ttl = (input.ttl_ms + 1_800_000).div_euclid(3_600_000).to_string();
    let count = input.entries.len().to_string();
    let term = esc(&term);
    let body = fill(
        a!("page"),
        &[
            &ttl,
            &term,
            &status,
            &detected,
            &note,
            &opts,
            &term,
            &count,
            &rows,
            &esc(input.owner_base),
        ],
    );
    page("SmartDNS — IP allow-list (UDP)", &body)
}
