use super::{sing_box, Defaults, Endpoint};
use serde_json::{json, Value as V};
use std::io::{self, Result};

fn invalid() -> io::Error {
    io::Error::other(
        "server-44 requires an assigned FullDE client and compatible regional endpoints",
    )
}

// A single statement pins both catalog and assignment to one snapshot.
pub(in crate::sessions) async fn render(db: &sqlx::PgPool, cfg: &V, infra: &V) -> Result<V> {
    let snapshot: V = sqlx::query_scalar(
        "SELECT json_build_object(
'endpoints',(SELECT json_agg(e ORDER BY e.sort_order,e.id) FROM endpoints e WHERE e.enabled),
'clients',(SELECT json_agg(CASE WHEN a.role='user' AND a.enabled AND vc.enabled
 AND (a.expires_at IS NULL OR a.expires_at>now()) AND EXISTS
 (SELECT 1 FROM client_profiles cp WHERE cp.client_id=vc.id AND cp.endpoint_id='full-de-relay')
 THEN vc.xray_uuid::text END)
 FROM accounts a LEFT JOIN vpn_clients vc ON vc.account_id=a.id WHERE a.login='haos-smart-edge-router'))"
    )
.fetch_one(db).await.map_err(|_|invalid())?;
    assemble(cfg, &snapshot, infra)
}

fn assemble(cfg: &V, snapshot: &V, infra: &V) -> Result<V> {
    let [client] = snapshot["clients"]
        .as_array()
        .ok_or_else(invalid)?
        .as_slice()
    else {
        return Err(invalid());
    };
    let uuid = client
        .as_str()
        .filter(|s| {
            s.len() == 36
                && s.bytes().enumerate().all(|(i, b)| {
                    if matches!(i, 8 | 13 | 18 | 23) {
                        b == b'-'
                    } else {
                        b.is_ascii_hexdigit()
                    }
                })
        })
        .ok_or_else(invalid)?;
    let relay = &cfg["server_configs"]["regional-relays"];
    let us_id = relay["relay_uuid"]
        .as_str()
        .or_else(|| relay["relay_client"]["id"].as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(invalid)?;
    let defaults: Defaults =
        serde_json::from_value(cfg["defaults"].clone()).map_err(|_| invalid())?;
    let endpoints: Vec<Endpoint> =
        serde_json::from_value(snapshot["endpoints"].clone()).map_err(|_| invalid())?;
    let nodes = cfg["nodes"].as_array().ok_or_else(invalid)?;
    let full = "full-de-relay";
    let german = |exit: &V| {
        exit.as_str()
            .and_then(|name| bez_panel_server::operator::registered(infra, &[name]))
            .is_some_and(|vps| vps["id"] == "vpn2")
    };
    let mut matches = nodes.iter().filter(|n| n["id"] == full);
    let n = matches.next().ok_or_else(invalid)?;
    let e = endpoints
        .iter()
        .find(|e| e.id == full)
        .ok_or_else(invalid)?;
    if matches.next().is_some()
        || n["enabled"] != true
        || e.kind != "vless-reality"
        || n["kind"] != e.kind
        || n["address"] != e.address
        || n["port"] != e.port
        || !german(&n["exit_vps_id"])
        || ["sni", "exit_vps_id", "public_key", "short_id"]
            .iter()
            .any(|&k| n[k] != e.config[k] || n[k].as_str().unwrap_or("").is_empty())
    {
        return Err(invalid());
    }
    let de = sing_box::outbound(e, uuid, &defaults)
        .filter(|o| o["flow"] == "xtls-rprx-vision")
        .ok_or_else(invalid)?;
    let us: Vec<_> = endpoints
        .iter()
        .filter(|e| {
            e.id.starts_with("us-")
                && e.kind.starts_with("vless-")
                && nodes.iter().any(|n| {
                    n["enabled"] == true
                        && n["id"] == e.id
                        && matches!(
                            n["kind"].as_str(),
                            Some(
                                "vless-ws"
                                    | "vless-reality"
                                    | "vless-httpupgrade"
                                    | "vless-xhttp"
                                    | "vless-grpc"
                            )
                        )
                })
        })
        .filter_map(|e| {
            let mut out = sing_box::outbound(e, us_id, &defaults)?;
            if e.id == "us-reality" {
                out["server_port"] = json!(23443)
            }
            Some(out)
        })
        .collect();
    if us.is_empty() {
        return Err(invalid());
    }
    let pool = |tag: &str, tags: Vec<V>| json!({"type":"urltest","tag":tag,"outbounds":tags,"url":"https://www.gstatic.com/generate_204","interval":"10s"});
    let pools = [
        pool("de-regional", vec![json!(full)]),
        pool("us-regional", us.iter().map(|o| o["tag"].clone()).collect()),
    ];
    let outbounds: Vec<_> = [
        json!({"type":"direct","tag":"direct"}),
        json!({"type":"block","tag":"block"}),
        de,
    ]
    .into_iter()
    .chain(us)
    .chain(pools)
    .collect();
    let inbounds = [
        ("http", "us", 3127),
        ("socks", "us", 1080),
        ("http", "de", 3128),
        ("socks", "de", 1081),
        ("http", "smart", 3129),
    ]
    .map(|(kind, region, port)| {
        let mut item = json!({
            "type": kind, "tag": format!("in-{kind}-{region}"),
            "listen": "0.0.0.0", "listen_port": port
        });
        if kind == "socks" {
            item["udp_fragment"] = json!(true);
        }
        item
    });
    Ok(
        json!({"log":{"level":"info"},"inbounds":inbounds,"outbounds":outbounds,"route":{"rules":[
            {"inbound":["in-socks-us","in-socks-de"],"action":"sniff"},
            {"ip_is_private":true,"outbound":"direct"},
            {"inbound":["in-http-us","in-socks-us"],"outbound":"us-regional"},
            {"inbound":["in-http-de","in-socks-de"],"outbound":"de-regional"},
            {"domain_suffix":["telegram.org","t.me","tdesktop.com","telesco.pe","openai.com","api.openai.com","chatgpt.com","oaistatic.com","oaiusercontent.com","googlevideo.com","youtube.com","youtu.be","ytimg.com","googleapis.com","instagram.com","cdninstagram.com","fbcdn.net"],"outbound":"de-regional"},
            {"inbound":["in-http-smart"],"outbound":"de-regional"}],"final":"direct","auto_detect_interface":true}}),
    )
}
