use super::{
    super::{bootstrap, sid},
    *,
};
use crate::packages::{published, Catalog};
use axum::{
    http::{header, Uri},
    response::Html,
    Json,
};
use bez_panel_server::{
    presentation::*,
    session_admission::{read_session, Role},
};
use serde_json::json;

pub(super) fn routes() -> Router<Arc<Context>> {
    Router::new()
        .route("/account", get(read))
        .route("/api/user/links", get(read))
        .route("/api/admin/users/:id/links", get(read))
        .layer(axum::middleware::map_response(bootstrap::no_store))
}
fn personal_link(e: &Endpoint, uuid: &str, defaults: &Defaults) -> Option<String> {
    if e.kind != "hysteria2" {
        return link(e, uuid, defaults);
    }
    let sni = [&e.config["sni"], &e.config["query"]["sni"]]
        .into_iter()
        .filter_map(Value::as_str)
        .find(|s| !s.is_empty())
        .unwrap_or(&e.address);
    let title = if e.label.is_empty() { &e.id } else { &e.label };
    Some(format!(
        "hysteria2://{}@{}:{}/?sni={}#{}",
        encoded(uuid, false),
        e.address,
        e.port,
        encoded(sni, true),
        encoded(title, false)
    ))
}
fn slots(products: &[String], assigned: &[&Endpoint], uuid: &str, d: &Defaults) -> Vec<Value> {
    let mut extra = assigned
        .iter()
        .copied()
        .filter(|e| e.config["public_catalog"] == true && !products.contains(&e.id))
        .collect::<Vec<_>>();
    extra.sort_by_key(|e| (e.sort_order, &e.id));
    products.iter().chain(extra.iter().map(|e|&e.id)).map(|id|{
        let e=assigned.iter().copied().find(|e|&e.id==id);
        let url=e.and_then(|e|personal_link(e,uuid,d));
        let reason=if url.is_some(){None}else if e.is_none(){Some("not assigned")}else{Some("not configured")};
        json!({"id":id,"label":e.map(|e|&e.label).unwrap_or(id),"available":url.is_some(),"url":url,"reason":reason})
    }).collect()
}
async fn ready(platform: &str) -> bool {
    let (Some(root), Ok(version)) = (
        std::env::var_os("BEZ_DESKTOP_INSTALLERS_DIR"),
        std::env::var("BEZ_CLIENT_VERSION"),
    ) else {
        return false;
    };
    published(
        &Catalog {
            root: std::path::PathBuf::from(root).join(&version),
            version,
        },
        platform,
    )
    .await
}
async fn read(
    State(c): State<Arc<Context>>,
    uri: Uri,
    headers: HeaderMap,
    Path(params): Path<HashMap<String, String>>,
) -> Result<Response, StatusCode> {
    let page = uri.path() == "/account";
    let admin = uri.path().starts_with("/api/admin/");
    let role = if admin { Role::Admin } else { Role::User };
    let Some(actor) = read_session(&c.store, sid(&headers))
        .await?
        .filter(|a| a.role == role)
    else {
        return Ok(
            if headers
                .get(header::ACCEPT)
                .and_then(|s| s.to_str().ok())
                .is_some_and(|s| s.contains("text/html"))
            {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, if admin { "/admin" } else { "/login" })],
                )
                    .into_response()
            } else {
                (
                    StatusCode::UNAUTHORIZED,
                    Json(json!({"error":"unauthorized"})),
                )
                    .into_response()
            },
        );
    };
    let id = if admin {
        params.get("id").ok_or(StatusCode::NOT_FOUND)?
    } else {
        &actor.account_id
    }
    .parse::<i64>()
    .map_err(|_| StatusCode::NOT_FOUND)?;
    let row=sqlx::query_as::<_,(String,i64,String,String,bool,Option<bool>,Option<String>)>("SELECT a.display_name,v.id,v.xray_uuid::text,s.token,a.endpoint_scope='working',d.enabled,d.client_id FROM accounts a JOIN vpn_clients v ON v.account_id=a.id JOIN subscription_tokens s ON s.client_id=v.id LEFT JOIN smart_dns_clients d ON d.account_id=a.id WHERE a.id=$1 AND a.enabled AND v.enabled AND s.enabled AND s.token<>'' ORDER BY s.created_at DESC LIMIT 1").bind(id).fetch_optional(&c.store.db).await.map_err(|_|UNAVAILABLE)?;
    let Some((name, client, uuid, token, working, enabled, label)) = row else {
        return Ok(if page {
            (StatusCode::NOT_FOUND, "vpn client not found").into_response()
        } else {
            (StatusCode::NOT_FOUND, Json(json!({"error":"not found"}))).into_response()
        });
    };
    let rows = endpoints(&c, client).await?;
    let now = std::time::UNIX_EPOCH
        .elapsed()
        .map_err(|_| UNAVAILABLE)?
        .as_millis() as i64;
    let links = slots(
        &c.catalog.products,
        &order(&rows, working, now),
        &uuid,
        &c.secure.defaults,
    );
    let base = &c.base;
    let subscription = format!("{base}/sub/{}/plain", encoded(&token, false));
    if !page {
        return Ok(Json(json!({"subscription":subscription,"links":links})).into_response());
    }
    let slots = links
        .iter()
        .map(|v| {
            Ok(AccountSlotView {
                label: v["label"].as_str().ok_or(UNAVAILABLE)?,
                reported_available: v["available"] == true,
                link: v["url"]
                    .as_str()
                    .map(AccountCopyLink::parse)
                    .transpose()
                    .map_err(|_| UNAVAILABLE)?,
                reason: v["reason"].as_str(),
            })
        })
        .collect::<Result<Vec<_>, StatusCode>>()?;
    let profile = format!("{base}/sub/{token}/smart-dns.mobileconfig");
    let dns = match enabled {
        None => AccountDnsView::Absent,
        Some(false) => AccountDnsView::Disabled,
        Some(true) if c.store.site.dns_host.is_empty() => AccountDnsView::EnabledWithoutProfile,
        Some(true) => AccountDnsView::EnabledWithProfile {
            profile: AccountDnsProfileLink::parse(&profile).map_err(|_| UNAVAILABLE)?,
            label: AccountDnsLabel::parse(label.as_deref().ok_or(UNAVAILABLE)?)
                .map_err(|_| UNAVAILABLE)?,
            host: &c.store.site.dns_host,
        },
    };
    let qr = AccountQrReference::parse(&token).map_err(|_| UNAVAILABLE)?;
    let subscription =
        AccountSubscription::parse(&subscription, Some(qr)).map_err(|_| UNAVAILABLE)?;
    let macos_command;
    let windows_command;
    let desktop = if std::env::var_os("BEZ_BOOTSTRAP_DIR").is_some() {
        let mac = bootstrap::issue_for(&c.store, true, id, &token)?;
        let win = bootstrap::issue_for(&c.store, false, id, &token)?;
        macos_command=format!("(set -o pipefail && curl -q -fsSL --proto '=https' -H 'Authorization: Bearer {mac}' '{base}/install/bez' | /bin/bash -s -- bootstrap-install)");
        windows_command=format!("iwr -useb -Headers @{{Authorization='Bearer {win}'}} '{base}/install/bez-windows' | iex");
        let (macos_arm64, macos_x64, windows_x64, windows_arm64) = tokio::join!(
            ready("macos-arm64"),
            ready("macos-x64"),
            ready("windows-x64"),
            ready("windows-arm64")
        );
        Some(PreparedAccountInstall {
            macos_arm64,
            macos_x64,
            windows_x64,
            windows_arm64,
            macos_command: &macos_command,
            windows_command: &windows_command,
            invites: std::env::var("BEZ_CLIENT_VERSION")
                .is_ok_and(|version| bez_panel_server::invitation::read_by(&version)),
        })
    } else {
        None
    };
    Ok(Html(authorized_account_html(AuthorizedAccountView {
        account: AccountPageView {
            display_name: &name,
            slots: &slots,
        },
        dns,
        subscription,
        desktop,
    }))
    .into_response())
}
