use super::{catalog, dns, edge_admin, Store};
use axum::{
    extract::{RawQuery, State},
    http::StatusCode,
    response::Html,
    Json,
};
use bez_panel_server::presentation::{admin_page, html_text as h};
use serde_json::{json, Value};
use std::time::SystemTime;
mod editor;
mod probes;
mod services;
#[cfg(test)]
mod tests;

fn list(v: &Value) -> &[Value] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}
fn e(v: &Value) -> String {
    if v.is_number() {
        v.to_string()
    } else {
        h(s(v))
    }
}
fn join(items: impl Iterator<Item = String>, sep: &str) -> String {
    items.collect::<Vec<_>>().join(sep)
}
fn script(v: &Value) -> String {
    v.to_string().replace('<', "\\u003c")
}
fn now() -> chrono::DateTime<chrono::Utc> {
    SystemTime::now().into()
}
const JSON_TYPE: [(axum::http::HeaderName, &str); 1] = [(
    axum::http::header::CONTENT_TYPE,
    "application/json; charset=utf-8",
)];
type Error = (
    StatusCode,
    [(axum::http::HeaderName, &'static str); 1],
    Json<Value>,
);
fn failure(message: impl AsRef<str>) -> Error {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        JSON_TYPE,
        Json(json!({"error":message.as_ref()})),
    )
}

pub(super) async fn page(
    State(store): State<Store>,
    RawQuery(raw): RawQuery,
) -> Result<Html<String>, Error> {
    let mut q = json!({});
    for (key, value) in url::form_urlencoded::parse(raw.as_deref().unwrap_or_default().as_bytes()) {
        if matches!(&*key, "check" | "edgeError" | "edgeMessage") {
            q[&*key] = if q.get(&*key).is_some() {
                Value::Null
            } else {
                json!(value)
            };
        }
    }
    let issues = ["check","edgeMessage","edgeError"].into_iter()
        .filter(|key| q.get(*key).is_some_and(Value::is_null))
        .map(|key|json!({"expected":"string","code":"invalid_type","path":[key],"message":"Invalid input: expected string, received array"}))
        .collect::<Vec<_>>();
    if !issues.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            JSON_TYPE,
            Json(json!({"error":format!("{:#}",Value::Array(issues))})),
        ));
    }
    let policy = dns::read_policy(&store.policy)
        .await
        .map_err(|_| failure("Cannot read Smart DNS policy"))?;
    let rules = json!(policy.rules);
    let geo = services::geo(&rules).await;
    let (edge, cidrs) = edge_admin::page_config().await.map_err(failure)?;
    let mut catalog = catalog::load(&catalog::path(
        "VPN_PANEL_RESTRICTED_SERVICES_CATALOG",
        "vpn-testing/restricted-services.json",
    ))
    .await
    .ok()
    .flatten()
    .filter(probes::valid_catalog)
    .ok_or_else(|| failure("Invalid restricted services catalog"))?;
    // Probe lanes follow the registry, including VPSs without a deploy target.
    catalog["publicEdges"] = probes::public_edges().await?;
    let draft = match catalog::load(&catalog::draft_path()).await {
        Ok(Some(v)) if catalog::valid_draft(&v) => v,
        Ok(None) => catalog::legacy(catalog.clone())
            .map_err(|_| failure("Invalid restricted services catalog"))?,
        _ => return Err(failure("Invalid service catalog")),
    };
    let status = catalog::load(&catalog::path(
        "VPN_PANEL_RESTRICTED_SERVICES_STATUS",
        "data/restricted-services-status.json",
    ))
    .await;
    let restricted = probes::render(&catalog, status, now().timestamp_millis());
    let input = s(&q["check"]);
    let requested = !input.trim().is_empty();
    let check = if requested {
        dns::route(input, &policy.rules)
    } else {
        None
    };
    let error = if requested && check.is_none() {
        "cannot parse host"
    } else {
        ""
    };
    let messages = [("error",error),("success",s(&q["edgeMessage"])),("error",s(&q["edgeError"]))]
        .into_iter()
        .filter(|(_,m)|!m.is_empty())
        .map(|(color,m)|format!(r#"<div class="card" style="border-color:var(--{color});color:var(--{color})">{}</div>"#,h(m))).collect::<Vec<_>>().concat();
    let state = &edge["state"];
    let last = if s(&state["lastAction"]).is_empty() {
        String::new()
    } else {
        format!(
            r#"<details style="margin-top:12px"><summary>Last action: {} / {}</summary><pre style="white-space:pre-wrap;font-size:12px">{}</pre></details>"#,
            e(&state["lastAction"]),
            e(&state["lastActionStatus"]),
            e(&state["lastActionOutput"])
        )
    };
    let targets = list(&edge["targets"]);
    let status = dns::delivery_status(&store, &policy).await;
    let body = format!(
        include_str!("page.html"),
        restricted = restricted,
        service = services::render(&draft, targets),
        geo = geo,
        messages = messages,
        active = e(&state["activeEdgeId"]),
        path = e(&edge["targetsPath"]),
        targets = targets
            .iter()
            .map(|t| target(t, t["id"] == state["activeEdgeId"]))
            .collect::<String>(),
        last = last,
        input = if check.is_some() {
            h(input)
        } else {
            String::new()
        },
        focus = if check.is_some() { "" } else { "autofocus" },
        check = check.as_ref().map(check_html).unwrap_or_default(),
        delivery = delivery(&status),
        editor = editor::render(list(&rules), &policy.revision, &cidrs)
    );
    Ok(Html(admin_page("Smart DNS", "/admin/smart-dns", &body)))
}

fn target(t: &Value, active: bool) -> String {
    let id = e(&t["id"]);
    let routes = join(
        list(&t["specialRoutes"])
            .iter()
            .map(|r| format!("{} -> {}", s(&r["sni"]), s(&r["backend"])))
            .chain(
                list(&t["ownSni"])
                    .iter()
                    .map(|v| format!("{} -> {}", s(v), s(&t["ownBackend"]))),
            )
            .chain([format!("default -> {}", s(&t["edgeBackend"]))]),
        "\n",
    );
    let select = if active {
        r#"<button class="btn btn-secondary btn-sm" type="button" disabled aria-disabled="true">Already primary</button>"#.into()
    } else {
        format!(
            r#"<form method="post" action="/api/admin/smart-edge/select-primary"><input type="hidden" name="targetId" value="{id}"><button class="btn btn-success btn-sm" type="submit">Set primary DNS edge</button></form>"#
        )
    };
    format!(
        include_str!("target.html"),
        border = if active {
            "var(--success)"
        } else {
            "var(--border)"
        },
        label = e(&t["label"]),
        tag = if active { "tag-success" } else { "tag-neutral" },
        primary = if active { "PRIMARY" } else { "standby" },
        id = id,
        user = e(&t["sshUser"]),
        host = e(&t["sshHost"]),
        ip = e(&t["publicIp"]),
        path = e(&t["streamConfigPath"]),
        routes = h(&routes),
        select = select
    )
}

fn check_html(v: &Value) -> String {
    let (route, l, p, vpn) = (
        s(&v["route"]),
        s(&v["localRoute"]),
        s(&v["publicRoute"]),
        s(&v["vpnRoute"]),
    );
    let (color, tag) = match route {
        "proxy" | "vusa-proxy" => ("primary", "info"),
        "local-proxy" => ("warning", "warning"),
        _ => ("success", "success"),
    };
    let (title,extra)=match (l,p,route){
 ("proxy","direct",_)=>("Yes — in the local network only."," LAN DNS sends the domain to the local Xray SNI gateway; Public SmartDNS leaves the domain direct and is not an external DPI bypass."),
 (_,_,"vusa-proxy")=>("Yes — the VUSA (US) route, not via VPN2."," VUSA — a separate route."),
 ("proxy","proxy",_)=>("Yes — proxied via Smart Edge."," Both profiles chose the proxy route."),
 ("direct","direct",_)=>("No — the domain goes direct."," Both profiles return direct."),
 _=>("The LAN and Public routes differ.","")};
    let badge = |r| match r {
        "direct" => "tag-success",
        "unknown" => "tag-warning",
        _ => "tag-info",
    };
    format!(
        include_str!("check.html"),
        color = format_args!("var(--{color})"),
        tag = format_args!("tag-{tag}"),
        route = h(&route.to_uppercase()),
        title = title,
        detail = h(&format!("LAN — {l}; Public SmartDNS — {p}.{extra}")),
        input = e(&v["input"]),
        host = e(&v["host"]),
        reason = e(&v["reason"]),
        matched = h(v["matched"].as_str().unwrap_or("—")),
        local_tag = badge(l),
        local = h(&l.to_uppercase()),
        public_tag = badge(p),
        public = h(&p.to_uppercase()),
        vpn_tag = badge(vpn),
        vpn = h(&vpn.to_uppercase()),
        vpn_match = h(v["vpnMatched"].as_str().unwrap_or("no VPN rule")),
        dimensions = h(&format!("{:#}", v["dimensions"]))
    )
}

fn delivery(v: &Value) -> String {
    let labels = json!({"pending":"Saved; waiting for delivery","applying":"Applying policy","applied":"Applied on HAOS and standby","failed":"Delivery failed","disabled":"Automatic delivery disabled"});
    let applied = v["state"] == "applied";
    let rev = &v["desiredRevision"];
    let confirmed = |key: &str| {
        if applied && v["targets"][key]["appliedPolicyRevision"] == *rev {
            "confirmed"
        } else {
            "unconfirmed"
        }
    };
    format!(
        include_str!("delivery.html"),
        tag = if applied {
            "tag-success"
        } else {
            "tag-warning"
        },
        label = e(&labels[s(&v["state"])]),
        haos = confirmed("haos"),
        standby = confirmed("standby"),
        error = e(&v["error"]),
        updated = e(&v["updatedAt"]),
        revision = e(rev),
        labels = labels,
        revision_json = script(rev),
        state = script(&v["state"])
    )
}
