use super::*;
use std::collections::BTreeSet;

fn checked(b: bool) -> &'static str {
    if b {
        " checked"
    } else {
        ""
    }
}
fn checkbox(name: &str, label: &str, on: bool) -> String {
    format!(
        r#"<label><input type="checkbox" name="{name}"{}> {label}</label>"#,
        checked(on)
    )
}
fn service(v: &Value, rev: &Value, targets: &[Value]) -> String {
    let route = &v["routeTo"];
    let pool = route["kind"] == "vps-pool";
    let lan = v["workIn"] != "external";
    let external = v["workIn"] != "lan-only";
    let controls=targets.iter().map(|t|{
 let c=&t["capabilities"];
 let reason=if !pool{"Direct routing does not use a VPS edge".into()}else{
 [(lan&&c["lanEgress"]!=true,"requires LAN egress"),(lan&&s(&c["lanBalancerTag"]).is_empty(),"requires a LAN balancer tag"),(external&&c["publicDnsEdge"]!=true,"requires a public DNS edge")].into_iter().filter_map(|(b,m)|b.then_some(m)).collect::<Vec<_>>().join(" and ")
 };
 let id=e(&t["id"]);
 let on=checked(pool&&list(&route["allowedVpsIds"]).contains(&t["id"]));
 let disabled=if reason.is_empty(){""}else{" disabled"};
 let why=if reason.is_empty(){String::new()}else{format!(r#" <span class="service-target-reason">({reason})</span>"#)};
 format!(r#"<div class="service-target"><label><input type="checkbox" name="allowedVpsIds" value="{id}"{on}{disabled}> {id}</label>{why}</div>"#)
 }).collect::<Vec<_>>().concat();
    let fallback = if pool {
        format!(
            r#"<p class="route-fallback">When no healthy target: {}</p>"#,
            if route["onNoHealthyTarget"] == "servfail" {
                "Fail closed"
            } else {
                "Fall back to direct"
            }
        )
    } else {
        String::new()
    };
    format!(
        include_str!("service.html"),
        action = "/api/admin/service-catalog",
        id = e(&v["id"]),
        revision = e(rev),
        label = e(&v["label"]),
        enabled = checkbox("enabled", "Enabled", v["enabled"] != false),
        lan = checkbox("workInLan", "LAN", lan),
        external = checkbox("workInExternal", "External", external),
        direct = checked(!pool),
        pool = checked(pool),
        fallback = fallback,
        controls = if controls.is_empty() {
            "<p>No VPS targets available.</p>"
        } else {
            &controls
        },
        domains = list(&v["domains"])
            .iter()
            .map(|d| format!(
                "<tr><td>{}</td><td>{}</td></tr>",
                e(&d["match"]),
                e(&d["value"])
            ))
            .collect::<Vec<_>>()
            .concat()
    )
}
pub(super) fn render(doc: &Value, targets: &[Value]) -> String {
    let forms = list(&doc["services"])
        .iter()
        .map(|v| service(v, &doc["updatedAt"], targets))
        .collect::<String>();
    let body = if forms.is_empty() {
        r#"<p class="empty-state">No services configured.</p>"#
    } else {
        &forms
    };
    format!(
        include_str!("services.html"),
        editor = format_args!(
            r#"<section class="card" id="service-catalog-editor"><h2>Service routes</h2><p>Direct routing does not use a SmartDNS edge or VPS.</p>{body}</section>"#
        )
    )
}

async fn asset(dir: &str, kind: &str, builtins: [&str; 2], rules: &Value) -> String {
    let tags = list(rules)
        .iter()
        .filter_map(|r| s(&r["text"]).split_once(':'))
        .filter(|(k, t)| {
            *k == kind
                && !t.is_empty()
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        })
        .map(|(_, t)| t.to_ascii_lowercase())
        .chain(builtins.map(str::to_owned))
        .collect::<BTreeSet<_>>();
    let tags = join(tags.iter().map(|t| format!("<code>{kind}:{t}</code>")), " ");
    let (size, tag, status) = match tokio::fs::metadata(format!("{dir}/{kind}.dat")).await {
        Ok(m) if m.is_file() => {
            let b = m.len();
            let size = match b {
                0..=1023 => format!("{b} B"),
                1024..=1048575 => format!("{:.1} KiB", b as f64 / 1024.),
                _ => format!("{:.2} MiB", b as f64 / 1048576.),
            };
            (
                format!("{size} <small>({b} bytes)</small>"),
                "success",
                "available",
            )
        }
        _ => ("not found".into(), "warning", "not found"),
    };
    format!(
        r#"<tr><td><code>{kind}</code></td><td><code>{kind}.dat</code></td><td>{size}</td><td><span class="tag tag-{tag}">{status}</span></td><td>{tags}</td></tr>"#
    )
}
pub(super) async fn geo(rules: &Value) -> String {
    let dir = std::env::var("VPN_PANEL_XRAY_GEO_DIR")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "/etc/vpn-panel/xray-geo".into());
    let mut files = Vec::new();
    if let Ok(mut entries) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(entry)) = entries.next_entry().await {
            files.push(h(&entry.file_name().to_string_lossy()))
        }
    }
    files.sort();
    let (ip, site) = tokio::join!(
        asset(&dir, "geoip", ["private", "ru"], rules),
        asset(&dir, "geosite", ["category-ru", "ru-inside"], rules)
    );
    format!(
        include_str!("geo.html"),
        directory = h(&dir),
        rows = ip + &site,
        time = now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        files = if files.is_empty() {
            "none".into()
        } else {
            files.join(", ")
        }
    )
}
