//! `proxies` of a Clash or Mihomo profile. Rules and groups are not taken:
//! where traffic goes is decided by the person's own BezVPN settings.
use crate::fields::{server, Fields};
use crate::link::scalar;
use crate::Entry;
use serde_json::Value;

pub fn entries(profile: &Value) -> Vec<Entry> {
    profile["proxies"]
        .as_array()
        .into_iter()
        .flatten()
        .map(entry)
        .collect()
}

fn entry(proxy: &Value) -> Entry {
    let text = |name: &str| scalar(&proxy[name]);
    let first = |names: &[&str]| {
        names
            .iter()
            .map(|name| text(name))
            .find(|value| !value.is_empty())
            .unwrap_or_default()
    };
    let kind = text("type");
    let network = text("network");
    let http_host = |options: &Value| {
        ["Host", "host"]
            .iter()
            .map(|name| scalar(&options["headers"][name]))
            .find(|value| !value.is_empty())
            .unwrap_or_else(|| scalar(&options["host"]))
    };
    let options = &proxy[match network.as_str() {
        "xhttp" => "xhttp-opts",
        "h2" => "h2-opts",
        "grpc" => "grpc-opts",
        _ => "ws-opts",
    }];
    let reality = &proxy["reality-opts"];
    let tls = proxy["tls"].as_bool().unwrap_or(false);
    let security = match kind.as_str() {
        _ if reality.is_object() => "reality",
        "vless" | "vmess" if tls => "tls",
        _ => "",
    };
    // Mihomo writes HTTPUpgrade as a flag of the WebSocket transport.
    let upgrade = options["v2ray-http-upgrade"].as_bool() == Some(true);
    server(
        &Fields::default()
            .set(
                "protocol",
                match kind.as_str() {
                    "ss" => "shadowsocks",
                    "hy2" => "hysteria2",
                    other => other,
                },
            )
            .set("name", text("name"))
            .set("address", text("server"))
            .set("port", text("port"))
            .set("id", text("uuid"))
            .set("password", first(&["password", "auth"]))
            .set("alter_id", text("alterId"))
            .set("cipher", text("cipher"))
            .set("encryption", text("encryption"))
            .set("flow", text("flow"))
            .set("plugin", text("plugin"))
            .set("network", if upgrade { "httpupgrade" } else { &network })
            .set("path", scalar(&options["path"]))
            .set("host", http_host(options))
            .set("service", scalar(&options["grpc-service-name"]))
            .set("mode", scalar(&options["mode"]))
            .set("security", security)
            .set("sni", first(&["servername", "sni"]))
            .set("alpn", text("alpn"))
            .set("fingerprint", text("client-fingerprint"))
            .set("key", scalar(&reality["public-key"]))
            .set("short_id", scalar(&reality["short-id"]))
            .set("insecure", text("skip-cert-verify"))
            .set("obfs", text("obfs"))
            .set("obfs_password", text("obfs-password"))
            .set("congestion", text("congestion-controller")),
    )
}
