use super::{
    header, private, subscription, Deserialize, Path, Query, Reply, Shared, State, StatusCode,
    UNAVAILABLE,
};
use axum::response::IntoResponse;
use percent_encoding::{utf8_percent_encode, NON_ALPHANUMERIC};
use sha2::{Digest, Sha256};

pub(super) fn component(value: &str) -> String {
    const SET: percent_encoding::AsciiSet = NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'_')
        .remove(b'.')
        .remove(b'~')
        .remove(b'!')
        .remove(b'*')
        .remove(b'\'')
        .remove(b'(')
        .remove(b')');
    utf8_percent_encode(value, &SET).to_string()
}
pub(super) async fn qr(State(c): State<Shared>, Path(token): Path<String>) -> Reply {
    if subscription(&c.store, &token).await?.is_none() {
        return Ok(private((StatusCode::NOT_FOUND, "subscription not found")));
    }
    let url = format!(
        "{}/sub/{}/plain",
        c.base.trim_end_matches('/'),
        component(&token)
    );
    let svg = qrcode::QrCode::new(url)
        .map_err(|_| UNAVAILABLE)?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(400, 400)
        .build();
    Ok(private(([(header::CONTENT_TYPE, "image/svg+xml")], svg)))
}
fn uuid(seed: &str) -> String {
    let h = hex::encode_upper(&Sha256::digest(seed)[..16]);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}
fn xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
fn profile(
    site: &bez_panel_server::operator::Site,
    login: &str,
    client: &str,
    smart: bool,
) -> String {
    let client = if smart {
        format!("smart-{client}")
    } else {
        client.to_owned()
    };
    let client = client.trim();
    let suffix: String = client
        .to_lowercase()
        .chars()
        .take(80)
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let identifier = format!("com.bezrabotnyi.vpn.smartdns.{suffix}");
    let name = format!(
        "BezVPN Smart DNS {} - {}",
        if smart { "Smart" } else { "Full" },
        xml(login.trim_end())
    );
    let url = xml(&component(client));
    let host = xml(&site.dns_host);
    let address = xml(&site.dns_address);
    let dns = uuid(&format!("dns:{client}"));
    let config = uuid(&format!("profile:{client}"));
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>PayloadContent</key><array><dict>
<key>DNSSettings</key><dict>
<key>DNSProtocol</key><string>HTTPS</string>
<key>ServerURL</key><string>https://{host}/dns-query/{url}</string>
<key>ServerAddresses</key><array><string>{address}</string></array>
</dict>
<key>PayloadDescription</key><string>Use BezVPN Smart DNS over HTTPS.</string>
<key>PayloadDisplayName</key><string>{name}</string>
<key>PayloadIdentifier</key><string>{identifier}.dns</string>
<key>PayloadScope</key><string>System</string>
<key>PayloadType</key><string>com.apple.dnsSettings.managed</string>
<key>PayloadUUID</key><string>{dns}</string>
<key>PayloadVersion</key><integer>1</integer>
</dict></array>
<key>PayloadDescription</key><string>BezVPN Smart DNS profile for iOS, iPadOS and macOS.</string>
<key>PayloadDisplayName</key><string>{name}</string>
<key>PayloadIdentifier</key><string>{identifier}</string>
<key>PayloadRemovalDisallowed</key><false/>
<key>PayloadScope</key><string>System</string>
<key>PayloadType</key><string>Configuration</string>
<key>PayloadUUID</key><string>{config}</string>
<key>PayloadVersion</key><integer>1</integer>
</dict></plist>
"#
    )
}
#[derive(Deserialize)]
pub(super) struct Options {
    mode: Option<String>,
}
pub(super) async fn mobile(
    State(c): State<Shared>,
    Path(token): Path<String>,
    Query(q): Query<Options>,
) -> Reply {
    let smart = match q.mode.as_deref() {
        None | Some("full") => false,
        Some("smart") => true,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let site = &c.store.site;
    if site.dns_host.is_empty() || site.dns_address.is_empty() {
        return Err(UNAVAILABLE);
    }
    let Some(id) = subscription(&c.store, &token).await? else {
        return Ok((StatusCode::NOT_FOUND, "subscription not found").into_response());
    };
    let Some((login,client))=sqlx::query_as::<_,(String,String)>("SELECT a.login,d.client_id FROM accounts a JOIN smart_dns_clients d ON d.account_id=a.id WHERE a.id=$1 AND a.enabled AND d.enabled").bind(id).fetch_optional(&c.store.db).await.map_err(|_|UNAVAILABLE)? else{return Ok((StatusCode::NOT_FOUND,"smart dns profile not found").into_response())};
    let label: String = login
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || "_-".contains(ch) {
                ch
            } else {
                '-'
            }
        })
        .collect();
    let disposition = format!("attachment; filename=\"bezvpn-smart-dns-{label}.mobileconfig\"");
    Ok((
        [
            (header::CONTENT_DISPOSITION, disposition.as_str()),
            (header::CONTENT_TYPE, "application/x-apple-aspen-config"),
        ],
        profile(site, &login, &client, smart),
    )
        .into_response())
}
