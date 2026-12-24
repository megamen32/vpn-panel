//! Share links: `vless://`, `vmess://`, `trojan://`, `ss://`, `hysteria2://`,
//! `tuic://`.
use crate::fields::{server, skipped, Fields};
use crate::{decode_base64, Entry};
use serde_json::Value;
use std::collections::BTreeMap;

struct Parts {
    user: String,
    address: String,
    port: String,
    query: BTreeMap<String, String>,
    name: String,
}

/// `None` means the line is not a link at all, for example a comment.
pub fn entry(line: &str) -> Option<Entry> {
    let (scheme, rest) = line.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !scheme.bytes().all(|b| b.is_ascii_alphanumeric()) || scheme.is_empty() {
        return None;
    }
    Some(match scheme.as_str() {
        "vmess" => vmess(rest),
        "ss" => shadowsocks(rest),
        "vless" | "trojan" | "hysteria2" | "hy2" | "tuic" => plain(&scheme, rest),
        "http" | "https" => return None,
        other => Err(skipped(
            &fragment(rest).1,
            format!("протокол {other} не поддерживается"),
        )),
    })
}

fn plain(scheme: &str, rest: &str) -> Entry {
    let parts =
        split(rest).ok_or_else(|| skipped(&fragment(rest).1, "ссылка записана с ошибкой"))?;
    let query = |name: &str| parts.query.get(name).cloned().unwrap_or_default();
    let either = |first: &str, second: &str| match query(first) {
        value if value.is_empty() => query(second),
        value => value,
    };
    let (id, password) = match parts.user.split_once(':') {
        Some((id, password)) if scheme == "tuic" => (id.to_owned(), password.to_owned()),
        _ => (parts.user.clone(), parts.user.clone()),
    };
    server(
        &Fields::default()
            .set(
                "protocol",
                if scheme == "hy2" { "hysteria2" } else { scheme },
            )
            .set("name", parts.name.as_str())
            .set("address", parts.address.as_str())
            .set("port", parts.port.as_str())
            .set("id", id)
            .set("password", password)
            .set("encryption", query("encryption"))
            .set("flow", query("flow"))
            .set("network", query("type"))
            .set("path", query("path"))
            .set("host", query("host"))
            .set("service", query("serviceName"))
            .set("mode", query("mode"))
            .set("header", query("headerType"))
            .set("security", query("security"))
            .set("sni", either("sni", "peer"))
            .set("alpn", query("alpn"))
            .set("fingerprint", query("fp"))
            .set("key", query("pbk"))
            .set("short_id", query("sid"))
            .set("spider", query("spx"))
            .set("insecure", either("allowInsecure", "insecure"))
            .set("obfs", query("obfs"))
            .set("obfs_password", query("obfs-password"))
            .set("congestion", query("congestion_control")),
    )
}

fn vmess(rest: &str) -> Entry {
    let (body, name) = fragment(rest);
    let Some(value) =
        decode_base64(body).and_then(|text| serde_json::from_str::<Value>(&text).ok())
    else {
        return Err(skipped(&name, "ссылка VMess записана с ошибкой"));
    };
    let text = |name: &str| scalar(&value[name]);
    let grpc = text("net") == "grpc";
    server(
        &Fields::default()
            .set("protocol", "vmess")
            .set("name", text("ps"))
            .set("address", text("add"))
            .set("port", text("port"))
            .set("id", text("id"))
            .set("alter_id", text("aid"))
            .set("cipher", text("scy"))
            .set("network", text("net"))
            .set("header", if grpc { String::new() } else { text("type") })
            .set("host", text("host"))
            .set("path", text("path"))
            .set("service", if grpc { text("path") } else { String::new() })
            .set("security", text("tls"))
            .set("sni", text("sni"))
            .set("alpn", text("alpn"))
            .set("fingerprint", text("fp"))
            .set("insecure", text("allowInsecure")),
    )
}

/// `ss://base64(method:password)@host:port`, the older form with everything in
/// base64, and the plain form of the 2022 ciphers.
fn shadowsocks(rest: &str) -> Entry {
    let (body, name) = fragment(rest);
    let broken = || skipped(&name, "ссылка Shadowsocks записана с ошибкой");
    let whole = if body.contains('@') {
        body.to_owned()
    } else {
        let (encoded, query) = body.split_once('?').unwrap_or((body, ""));
        format!(
            "{}?{query}",
            decode_base64(encoded.trim_end_matches('/')).ok_or_else(broken)?
        )
    };
    let (raw_user, host) = whole.rsplit_once('@').ok_or_else(broken)?;
    let user = decoded(raw_user);
    let user = if user.contains(':') {
        user
    } else {
        decode_base64(&user).ok_or_else(broken)?
    };
    let (method, password) = user.split_once(':').ok_or_else(broken)?;
    let parts = split(&format!("x@{host}")).ok_or_else(broken)?;
    let plugin = parts.query.get("plugin").cloned().unwrap_or_default();
    server(
        &Fields::default()
            .set("protocol", "shadowsocks")
            .set("name", name.as_str())
            .set("address", parts.address)
            .set("port", parts.port)
            .set("cipher", method)
            .set("password", password)
            .set("plugin", plugin.split(';').next().unwrap_or_default()),
    )
}

fn split(rest: &str) -> Option<Parts> {
    let (body, name) = fragment(rest);
    let (head, query) = body.split_once('?').unwrap_or((body, ""));
    let (user, host) = head.rsplit_once('@')?;
    let host = host.trim_end_matches('/');
    let (address, port) = match host.strip_prefix('[') {
        Some(rest) => {
            let (address, port) = rest.split_once(']')?;
            (address, port.strip_prefix(':')?)
        }
        None => host.rsplit_once(':')?,
    };
    // Hysteria2 may list several ports; the first one is always served.
    let port = port.split([',', '-']).next()?;
    Some(Parts {
        user: decoded(user),
        address: address.into(),
        port: port.into(),
        query: query
            .split('&')
            .filter_map(|pair| pair.split_once('='))
            .map(|(name, value)| (decoded(name), decoded(value)))
            .collect(),
        name,
    })
}
fn fragment(rest: &str) -> (&str, String) {
    rest.split_once('#')
        .map_or((rest, String::new()), |(body, name)| (body, decoded(name)))
}
fn decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut result = Vec::with_capacity(bytes.len());
    let mut position = 0;
    while position < bytes.len() {
        let hex = (bytes[position] == b'%')
            .then(|| bytes.get(position + 1..position + 3))
            .flatten()
            .and_then(|pair| std::str::from_utf8(pair).ok())
            .and_then(|pair| u8::from_str_radix(pair, 16).ok());
        result.push(hex.unwrap_or(bytes[position]));
        position += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&result).into_owned()
}
/// Spaces stay: they can belong to a password or to a path.
pub fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        Value::Bool(flag) => flag.to_string(),
        // Lists of names appear in ALPN and in HTTP hosts.
        Value::Array(items) => items.iter().map(scalar).collect::<Vec<_>>().join(","),
        _ => String::new(),
    }
}
