//! JSON profiles: sing-box, Xray (one or a list of them) and the Shadowsocks
//! server list. Only the servers are taken, never rules or local ports.
use crate::fields::{server, Fields};
use crate::link::scalar;
use crate::Entry;
use serde_json::Value;

pub fn entries(profile: &Value) -> Vec<Entry> {
    match profile {
        Value::Array(profiles) => profiles.iter().flat_map(entries).collect(),
        Value::Object(_) => {
            let name = scalar(&profile["remarks"]);
            let items = |name: &str| profile[name].as_array().into_iter().flatten();
            let outbounds = items("outbounds").chain(items("endpoints"));
            let listed = outbounds.filter_map(|item| {
                if item["protocol"].is_string() {
                    xray(item, &name)
                } else {
                    sing_box(item)
                }
            });
            listed
                .chain(
                    items("servers")
                        .filter(|s| s["method"].is_string())
                        .map(sip008),
                )
                .collect()
        }
        _ => Vec::new(),
    }
}

fn sip008(item: &Value) -> Entry {
    server(
        &Fields::default()
            .set("protocol", "shadowsocks")
            .set("name", scalar(&item["remarks"]))
            .set("address", scalar(&item["server"]))
            .set("port", scalar(&item["server_port"]))
            .set("cipher", scalar(&item["method"]))
            .set("password", scalar(&item["password"]))
            .set("plugin", scalar(&item["plugin"])),
    )
}

fn sing_box(item: &Value) -> Option<Entry> {
    let text = |name: &str| scalar(&item[name]);
    let kind = text("type");
    if matches!(
        kind.as_str(),
        "" | "direct" | "block" | "dns" | "selector" | "urltest"
    ) {
        return None;
    }
    let tls = &item["tls"];
    let reality = &tls["reality"];
    let transport = &item["transport"];
    let on = |value: &Value| value["enabled"].as_bool() == Some(true);
    let host = match scalar(&transport["headers"]["Host"]) {
        host if host.is_empty() => scalar(&transport["host"]),
        host => host,
    };
    Some(server(
        &Fields::default()
            .set("protocol", kind)
            .set("name", text("tag"))
            .set("address", text("server"))
            .set("port", text("server_port"))
            .set("id", text("uuid"))
            .set("password", text("password"))
            .set("alter_id", text("alter_id"))
            .set(
                "cipher",
                match text("method") {
                    method if method.is_empty() => text("security"),
                    method => method,
                },
            )
            .set("flow", text("flow"))
            .set("plugin", text("plugin"))
            .set("network", scalar(&transport["type"]))
            .set("path", scalar(&transport["path"]))
            .set("host", host)
            .set("service", scalar(&transport["service_name"]))
            .set(
                "security",
                match (on(tls), on(reality)) {
                    (true, true) => "reality",
                    (true, false) => "tls",
                    _ => "none",
                },
            )
            .set("sni", scalar(&tls["server_name"]))
            .set("alpn", scalar(&tls["alpn"]))
            .set("fingerprint", scalar(&tls["utls"]["fingerprint"]))
            .set("key", scalar(&reality["public_key"]))
            .set("short_id", scalar(&reality["short_id"]))
            .set("insecure", scalar(&tls["insecure"]))
            .set("obfs", scalar(&item["obfs"]["type"]))
            .set("obfs_password", scalar(&item["obfs"]["password"]))
            .set("congestion", text("congestion_control")),
    ))
}

fn xray(item: &Value, profile: &str) -> Option<Entry> {
    let protocol = scalar(&item["protocol"]);
    if matches!(
        protocol.as_str(),
        "freedom" | "blackhole" | "dns" | "loopback" | "http" | "socks"
    ) {
        return None;
    }
    let settings = &item["settings"];
    let stream = &item["streamSettings"];
    // VLESS and VMess keep servers in `vnext`, others in `servers`, and the
    // newest profiles put the only server right into the settings.
    let place = ["vnext", "servers"]
        .iter()
        .map(|name| &settings[name][0])
        .find(|place| place.is_object())
        .unwrap_or(settings);
    let user = if place["users"][0].is_object() {
        &place["users"][0]
    } else {
        place
    };
    let network = scalar(&stream["network"]);
    let options = match network.as_str() {
        "ws" | "websocket" => &stream["wsSettings"],
        "httpupgrade" => &stream["httpupgradeSettings"],
        "xhttp" => &stream["xhttpSettings"],
        "splithttp" => &stream["splithttpSettings"],
        "grpc" => &stream["grpcSettings"],
        "raw" => &stream["rawSettings"],
        _ => &stream["tcpSettings"],
    };
    let security = scalar(&stream["security"]);
    let tls = if security == "reality" {
        &stream["realitySettings"]
    } else {
        &stream["tlsSettings"]
    };
    let own = |value: &Value, names: &[&str]| {
        names
            .iter()
            .map(|name| scalar(&value[name]))
            .find(|value| !value.is_empty())
            .unwrap_or_default()
    };
    let mask = &stream["finalmask"]["udp"][0];
    let hysteria = protocol == "hysteria";
    let password = match own(user, &["password"]) {
        password if password.is_empty() => scalar(&stream["hysteriaSettings"]["auth"]),
        password => password,
    };
    Some(server(
        &Fields::default()
            .set("protocol", if hysteria { "hysteria2" } else { &protocol })
            // A list of profiles names each profile, the tag is just "proxy".
            .set(
                "name",
                if profile.is_empty() {
                    scalar(&item["tag"])
                } else {
                    profile.to_owned()
                },
            )
            .set("address", scalar(&place["address"]))
            .set("port", scalar(&place["port"]))
            .set("id", scalar(&user["id"]))
            .set("password", password)
            .set("alter_id", scalar(&user["alterId"]))
            .set("cipher", own(user, &["method", "security"]))
            .set("encryption", scalar(&user["encryption"]))
            .set("flow", scalar(&user["flow"]))
            .set("network", if hysteria { "" } else { &network })
            .set("header", scalar(&options["header"]["type"]))
            .set("path", scalar(&options["path"]))
            .set(
                "host",
                match scalar(&options["host"]) {
                    host if host.is_empty() => scalar(&options["headers"]["Host"]),
                    host => host,
                },
            )
            .set("service", scalar(&options["serviceName"]))
            .set("mode", scalar(&options["mode"]))
            .set("security", security)
            .set("sni", scalar(&tls["serverName"]))
            .set("alpn", scalar(&tls["alpn"]))
            .set("fingerprint", scalar(&tls["fingerprint"]))
            .set("key", own(tls, &["publicKey", "password"]))
            .set("short_id", scalar(&tls["shortId"]))
            .set("spider", scalar(&tls["spiderX"]))
            .set("insecure", scalar(&tls["allowInsecure"]))
            .set("obfs", scalar(&mask["type"]))
            .set("obfs_password", scalar(&mask["settings"]["password"])),
    ))
}
