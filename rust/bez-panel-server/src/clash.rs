use super::{endpoint_icon_name, Defaults, Endpoint};
use bez_panel_server::{subscription_clash::*, subscription_sing_box::Mode as ClientMode};
use serde_json::{json, Value};
use std::collections::HashSet;

const AUTO: &str = "⚡ Авто · по пингу";
const BACKUP: &str = "🛟 Резерв · по порядку";
const SELECT: &str = "🔀 Все серверы";
pub(super) const PRIVATE: [&str; 18] = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
];

fn proxy(e: &Endpoint, name: &str, uuid: &str, d: &Defaults) -> Result<Value, String> {
    let field = |key: &str| e.config[key].as_str().filter(|s| !s.is_empty());
    let query = |key: &str| e.config["query"][key].as_str().filter(|s| !s.is_empty());
    let sni = field("sni").or_else(|| query("sni"));
    if e.kind == "hysteria2" {
        let mut p = json!({"name":name,"type":"hysteria2","server":e.address,"port":e.port,"password":uuid,"sni":sni.unwrap_or(&e.address),"alpn":["h3"],"udp":true,"skip-cert-verify":false});
        if let Some(o) = field("obfs") {
            p["obfs"] = json!(o);
            if let Some(password) = field("obfs_password") {
                p["obfs-password"] = json!(password);
            }
        }
        return Ok(p);
    }
    let mut p =
        json!({"name":name,"type":"vless","server":e.address,"port":e.port,"uuid":uuid,"udp":true});
    if e.kind == "vless-reality" {
        let key = field("public_key")
            .or_else(|| query("pbk"))
            .ok_or("не задан ключ Reality")?;
        let sid = field("short_id")
            .or_else(|| query("sid"))
            .ok_or("не задан ключ Reality")?;
        p["network"] = json!("tcp");
        p["tls"] = json!(true);
        p["flow"] = json!(field("flow").or_else(|| query("flow")).unwrap_or(&d.flow));
        p["servername"] = json!(sni.unwrap_or(&d.sni));
        p["client-fingerprint"] = json!(field("fingerprint")
            .or_else(|| query("fp"))
            .unwrap_or(&d.fingerprint));
        p["reality-opts"] = json!({"public-key":key,"short-id":sid});
        return Ok(p);
    }
    let network = query("type").unwrap_or("");
    match network {
        "ws" | "httpupgrade" => {
            let mut opts = json!({"path":query("path").unwrap_or("/")});
            if let Some(host) = query("host") {
                opts["headers"] = json!({"Host":host});
            }
            p[if network == "ws" {
                "ws-opts"
            } else {
                "http-upgrade-opts"
            }] = opts;
        }
        "grpc" => p["grpc-opts"] = json!({"grpc-service-name":query("serviceName").unwrap_or("")}),
        _ => {
            return Err(format!(
                "транспорт {} не поддерживается Clash.Meta",
                match network {
                    "" => &e.kind,
                    "xhttp" => "XHTTP",
                    s => s,
                }
            ))
        }
    }
    let tls = query("security") != Some("none");
    p["tls"] = json!(tls);
    p["network"] = json!(network);
    if tls {
        p["servername"] = json!(query("sni").unwrap_or(&d.sni));
        p["client-fingerprint"] = json!(query("fp").unwrap_or(&d.fingerprint));
        if let Some(a) = query("alpn").or((network == "ws").then_some("http/1.1")) {
            p["alpn"] = json!([a]);
        }
    }
    Ok(p)
}

pub(super) fn document(
    rows: &[&Endpoint],
    uuid: &str,
    d: &Defaults,
    mode: ClientMode,
    base: &str,
) -> Result<String, ShapeError> {
    let ru = mode == ClientMode::Ru;
    let mut used = HashSet::new();
    let entries = rows
        .iter()
        .map(|e| {
            let label = endpoint_icon_name(&e.id, &e.label);
            let name = (0..)
                .map(|n| match n {
                    0 => label.clone(),
                    1 => format!("{label} [{}]", e.id),
                    _ => format!("{label} [{} {n}]", e.id),
                })
                .find(|n| used.insert(n.clone()))
                .expect("finite catalog");
            proxy(e, &name, uuid, d)
                .map(|p| (&e.id, name, p))
                .map_err(|reason| format!("Пропущено: {} — {reason}", e.id))
        })
        .collect::<Vec<_>>();
    let names = entries
        .iter()
        .flatten()
        .map(|(_, name, _)| name.as_str())
        .collect::<Vec<_>>();
    let first = entries
        .iter()
        .flatten()
        .find(|(id, _, _)| id.contains("relay"))
        .map(|(_, name, _)| name.as_str())
        .or_else(|| names.first().copied())
        .ok_or(ShapeError::NoCompatibleEndpoints)?;
    let backup = std::iter::once(first)
        .chain(names.iter().copied().filter(|n| *n != first))
        .collect::<Vec<_>>();
    let select = [AUTO, BACKUP]
        .into_iter()
        .chain(names.iter().copied())
        .collect::<Vec<_>>();
    let url = "https://www.gstatic.com/generate_204";
    let groups = vec![
        json!({"name":AUTO,"type":"url-test","proxies":names,"url":url,"interval":300,"tolerance":50}),
        json!({"name":BACKUP,"type":"fallback","proxies":backup,"url":url,"interval":300}),
        json!({"name":SELECT,"type":"select","proxies":select}),
    ];
    let mut rules = if ru {
        vec![
            "GEOIP,RU,DIRECT".into(),
            "GEOSITE,category-ru,DIRECT".into(),
        ]
    } else {
        vec![]
    };
    rules.extend(PRIVATE.map(|cidr| format!("IP-CIDR,{cidr},DIRECT,no-resolve")));
    rules.push(format!("MATCH,{SELECT}"));
    let mut comments = vec![
        "BezVPN · подписка Clash.Meta (mihomo)".into(),
        if ru {
            "Режим: ru (российские адреса напрямую, остальное через VPN)"
        } else {
            "Режим: all (весь трафик через VPN)"
        }
        .into(),
    ];
    if ru {
        comments.push("Geo-базы обновляются с панели: GEOIP,RU и GEOSITE,category-ru работают на любом клиенте.".into());
    }
    comments.extend(entries.iter().filter_map(|e| e.as_ref().err().cloned()));
    let geoip = format!("{base}/geo/geoip.dat");
    let geosite = format!("{base}/geo/geosite.dat");
    let doc = shape(
        if ru { Mode::Ru } else { Mode::All },
        base,
        PreparedSections {
            proxies: entries.into_iter().flatten().map(|(_, _, p)| p).collect(),
            groups,
            rules,
            geo: ru.then_some(PreparedGeo {
                geoip: &geoip,
                geosite: &geosite,
            }),
            comments,
        },
    )?;
    // JSON flow collections preserve scalar types in YAML, including numeric-looking short IDs.
    let comments = doc.comments.iter().map(|s| {
        format!(
            "# {}\n",
            s.replace(['\n', '\r', '\u{85}', '\u{2028}', '\u{2029}'], " ")
        )
    });
    let sections = doc.sections.iter().map(|(k, v)| format!("{k}: {v}\n"));
    Ok(comments.chain(sections).collect())
}
