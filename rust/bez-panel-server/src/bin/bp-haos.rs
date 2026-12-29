use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde_json::{json, Value as V};
use std::{
    env, fs,
    io::{self, Write},
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
};
type Result<T> = std::result::Result<T, &'static str>;
const AUTO: [&str; 3] = ["de-panel-auto", "us-panel-auto", "fi-panel-auto"];
const MANAGED: [&str; 2] = ["us-hysteria2", "us-cloudflare"];
fn text<'a>(v: &'a V, fallback: &'a str) -> &'a str {
    v.as_str().filter(|s| !s.is_empty()).unwrap_or(fallback)
}
fn required(v: &V) -> Result<&str> {
    v.as_str()
        .filter(|s| !s.is_empty())
        .ok_or("missing required transport field")
}
fn port(v: &V, default: u16) -> Result<u16> {
    if v.is_null() || v == "" {
        return Ok(default);
    }
    text(v, &v.to_string())
        .parse::<u16>()
        .ok()
        .filter(|n| *n > 0)
        .ok_or("invalid transport port")
}
fn array(v: &V) -> &[V] {
    v.as_array().map(Vec::as_slice).unwrap_or_default()
}
fn tag(v: &V) -> &str {
    text(&v["tag"], "")
}
fn unique<'a>(items: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    let mut seen = std::collections::HashSet::new();
    items.filter(|s| seen.insert(*s)).collect()
}
fn node<'a>(cfg: &'a V, id: &str) -> Option<&'a V> {
    array(&cfg["nodes"])
        .iter()
        .find(|n| n["id"] == id && n["enabled"] != false)
}
fn public_key(key: &V) -> Result<String> {
    let err = "invalid relay private key";
    let raw = B64.decode(required(key)?).map_err(|_| err)?;
    if raw.len() != 32 {
        return Err(err);
    }
    let mut child = Command::new("openssl")
        .args(["pkey", "-inform", "DER", "-pubout", "-outform", "DER"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| err)?;
    let mut stdin = child.stdin.take().ok_or(err)?;
    stdin
        .write_all(&hex::decode("302e020100300506032b656e04220420").unwrap())
        .and_then(|_| stdin.write_all(&raw))
        .map_err(|_| err)?;
    drop(stdin);
    let out = child.wait_with_output().map_err(|_| err)?;
    if !out.status.success() || out.stdout.len() != 44 {
        return Err(err);
    }
    Ok(B64.encode(&out.stdout[12..]))
}
fn relay(
    tag: &str,
    (server, port): (&str, u16),
    id: &str,
    sni: &str,
    fp: &str,
    key: &str,
    short: &str,
) -> V {
    json!({"type":"vless","tag":tag,"server":server,"server_port":port,"uuid":id,"flow":"xtls-rprx-vision","tls":{"enabled":true,"server_name":sni,"utls":{"enabled":true,"fingerprint":fp},"reality":{"enabled":true,"public_key":key,"short_id":short}}})
}
fn normalize(leaves: &[V], server: &str) -> Result<Vec<V>> {
    if leaves.is_empty() {
        return Ok(vec![]);
    }
    let err = "invalid protected regional AUTO leaves";
    if leaves.len() != 3 {
        return Err(err);
    }
    AUTO.iter()
        .zip([23444, 23446, 23448])
        .map(|(&name, p)| {
            let l = leaves.iter().find(|v| tag(v) == name).ok_or(err)?;
            let tls = &l["tls"];
            let r = &tls["reality"];
            let u = &tls["utls"];
            let id = required(&l["uuid"])?;
            let sni = required(&tls["server_name"])?;
            let fp = required(&u["fingerprint"])?;
            let key = required(&r["public_key"])?;
            let short = r["short_id"].as_str().ok_or(err)?;
            let valid = |pat: &str, s: &str| regex::Regex::new(pat).unwrap().is_match(s);
            if l["uuid"] != leaves[0]["uuid"]
                || l["type"] != "vless"
                || l["server"] != server
                || l["server_port"] != p
                || l["flow"] != "xtls-rprx-vision"
                || tls["enabled"] != true
                || tls["insecure"] == true
                || u["enabled"] != true
                || r["enabled"] != true
                || l.get("detour").is_some()
                || l.get("transport").is_some()
                || !valid(r"^[a-fA-F0-9]{8}(-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$", id)
                || !valid(r"^[a-zA-Z0-9][a-zA-Z0-9.-]*[a-zA-Z0-9]$", sni)
                || !valid(r"^[a-zA-Z0-9_-]{1,40}$", fp)
                || !valid(r"^[a-zA-Z0-9_-]{43}$", key)
                || !valid(r"^([a-fA-F0-9]{2}){0,8}$", short)
            {
                return Err(err);
            }
            Ok(relay(name, (server, p), id, sni, fp, key, short))
        })
        .collect()
}
fn render(mut input: V, cfg: &V, infra: &V, account: Option<Option<String>>) -> Result<V> {
    let panel = required(&infra["networkMap"]["serverAddress"])?;
    let fi_host = array(&infra["vpsRegistry"])
        .iter()
        .find(|vps| vps["id"] == "finland")
        .map_or("", |vps| text(&vps["domain"], ""));
    let source = input["outbounds"].as_array().ok_or("missing outbounds")?;
    if !source.iter().all(V::is_object) {
        return Err("invalid outbounds");
    }
    let configs = &cfg["server_configs"];
    let regional = &configs["regional-relays"];
    let mut fields = configs["ru"].as_object().cloned().unwrap_or_default();
    if let Some(overrides) = regional.as_object() {
        fields.extend(overrides.clone())
    }
    let c = V::Object(fields);
    let defaults = &cfg["defaults"];
    let fp = text(&defaults["fingerprint"], "firefox");
    let inherited = normalize(
        &source
            .iter()
            .filter(|v| AUTO.contains(&tag(v)))
            .cloned()
            .collect::<Vec<_>>(),
        panel,
    )?;
    let leaves = match account {
        None => inherited,
        Some(None) if inherited.is_empty() => vec![],
        Some(None) => return Err("missing regional AUTO account"),
        Some(Some(id)) => {
            if regional["geo_auto_enabled"] != true {
                return Err("regional AUTO disabled");
            }
            let key = public_key(&c["private_key"])?;
            let fresh = [
                ("full-de-relay", "full_de_listen_port", 23444),
                ("full-us-relay", "full_us_listen_port", 23446),
                ("fi-helsinki-relay", "fi_listen_port", 23448),
            ]
            .iter()
            .zip(AUTO)
            .map(|(&(endpoint, field, p), name)| {
                let n = node(cfg, endpoint).ok_or("missing AUTO endpoint")?;
                let sni = text(&n["sni"], text(&n["query"]["sni"], ""));
                if !array(&c["server_names"]).iter().any(|v| v == sni) {
                    return Err("AUTO SNI mismatch");
                }
                Ok(relay(
                    name,
                    (panel, port(&c[field], p)?),
                    &id,
                    sni,
                    fp,
                    &key,
                    c["short_ids"][0].as_str().ok_or("missing short ID")?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
            normalize(&fresh, panel)?
        }
    };
    let members = |name: &str| -> Result<Vec<&str>> {
        let g = source
            .iter()
            .find(|v| tag(v) == name)
            .ok_or("missing regional group")?;
        let m: Vec<_> = array(&g["outbounds"])
            .iter()
            .filter_map(V::as_str)
            .filter(|s| !s.is_empty() && !AUTO.contains(s))
            .collect();
        if g["type"] != "urltest" || m.is_empty() {
            return Err("invalid regional group");
        }
        Ok(m)
    };
    let de = members("de-regional")?;
    let us = members("us-regional")?;
    let id = required(&c["fi_relay_uuid"])?;
    let server = text(&c["fi_connect_address"], text(&c["fi_address"], ""));
    if server.is_empty() {
        return Err("missing Finland address");
    }
    let mut fi = vec![
        json!({"type":"vless","tag":"fi-helsinki","server":server,"server_port":port(&c["fi_port"],443)?,"uuid":id,"flow":text(&c["fi_flow"],text(&defaults["flow"],"xtls-rprx-vision")),"tls":{"enabled":true,"server_name":text(&c["fi_sni"],"www.google.com"),"utls":{"enabled":true,"fingerprint":text(&c["fi_fingerprint"],fp)},"reality":{"enabled":true,"public_key":required(&c["fi_public_key"])?,"short_id":required(&c["fi_short_id"])?}}}),
    ];
    let cdn_port = port(&c["fi_cdn_port"], 443)?;
    for (prefix, name, path) in [
        ("fi_cdn", "fi-cdn", "/cdn-ws"),
        ("fi_cdn2", "fi-cdn2", "/cdn2-ws"),
    ] {
        let addr = text(&c[format!("{prefix}_address")], "");
        if !addr.is_empty() {
            fi.push(json!({"type":"vless","tag":name,"server":addr,"server_port":cdn_port,"connect_timeout":text(&c["fi_cdn_connect_timeout"],"10s"),"uuid":id,"tls":{"enabled":true,"server_name":text(&c["fi_cdn_sni"],fi_host),"utls":{"enabled":true,"fingerprint":text(&c["fi_cdn_fingerprint"],"ios")}},"transport":{"type":"ws","path":text(&c[format!("{prefix}_path")],path),"headers":{"Host":addr}}}))
        }
    }
    let mut managed = vec![];
    for name in MANAGED {
        let Some(n) = node(cfg, name) else { continue };
        let q = &n["query"];
        let addr = required(&n["address"])?;
        let p = port(&n["port"], 0)?;
        if p == 0 {
            return Err("missing US port");
        }
        let sni = text(&n["sni"], text(&q["sni"], ""));
        if name == MANAGED[0] {
            if n["kind"] != "hysteria2" {
                return Err("wrong Hysteria kind");
            }
            let password = required(&c["us_hysteria_auth"])
                .map_err(|_| "missing required US Hysteria 2 credential")?;
            managed.push(json!({"type":"hysteria2","tag":name,"server":addr,"server_port":p,"password":password,"tls":{"enabled":true,"server_name":if sni.is_empty(){text(&c["us_hysteria_sni"],addr)}else{sni},"alpn":["h3"]}}));
        } else {
            if n["kind"] != "vless-ws" || text(&q["security"], "tls") != "tls" {
                return Err("invalid Cloudflare endpoint");
            }
            let machine = source
                .iter()
                .find(|v| tag(v) == "us-cdn" && v["type"] == "vless")
                .ok_or("missing US CDN")?;
            managed.push(json!({"type":"vless","tag":name,"server":addr,"server_port":p,"uuid":required(&machine["uuid"])?,"tls":{"enabled":true,"server_name":if sni.is_empty(){addr}else{sni},"utls":{"enabled":true,"fingerprint":text(&q["fp"],fp)},"alpn":text(&q["alpn"],"http/1.1").split(',').map(str::trim).filter(|s|!s.is_empty()).collect::<Vec<_>>()},"transport":{"type":"ws","path":text(&q["path"],"/cdn-ws"),"headers":{"Host":text(&q["host"],addr)}}}));
        }
    }
    let telegram = unique(de.into_iter().chain(fi.iter().map(tag)));
    let world = unique(
        telegram
            .iter()
            .copied()
            .chain(us.iter().copied())
            .chain(managed.iter().map(tag)),
    );
    let group = |name: &str, m: Vec<&str>, interval: &str| json!({"type":"urltest","tag":name,"outbounds":m,"url":if name=="telegram-auto"{"https://t.me/s/telegram"}else{"https://www.gstatic.com/generate_204"},"interval":interval});
    let groups = [
        group("world-auto", world, "30s"),
        group("telegram-auto", telegram, "30s"),
        json!({"type":"direct","tag":"direct"}),
    ];
    let mut out: Vec<_> = source
        .iter()
        .filter(|v| {
            !matches!(
                tag(v),
                "fi-helsinki"
                    | "fi-cdn"
                    | "fi-cdn2"
                    | "fi-regional"
                    | "world-auto"
                    | "telegram-auto"
                    | "direct"
            ) && !MANAGED.contains(&tag(v))
                && !AUTO.contains(&tag(v))
        })
        .cloned()
        .collect();
    for g in out.iter_mut().filter(|v| tag(v) == "us-regional") {
        g["outbounds"] = json!(us
            .iter()
            .copied()
            .filter(|s| !MANAGED.contains(s))
            .chain(managed.iter().map(tag))
            .collect::<Vec<_>>())
    }
    out.extend(managed);
    if let (Ok(uuid), Ok(_)) = (
        required(&c["telegram_proxy5_client"]["id"]),
        required(&c["private_key"]),
    ) {
        out.push(relay(
            "telegram-proxy5-panel",
            (panel, 23447),
            uuid,
            required(&infra["regionalRelays"]["names"]["smart-us-relay"])?,
            "chrome",
            &public_key(&c["private_key"])?,
            text(&c["short_ids"][0], ""),
        ))
    }
    let regional_fi = fi.len() > 1 || !leaves.is_empty();
    if regional_fi {
        fi.push(group("fi-regional", fi.iter().map(tag).collect(), "10s"))
    }
    out.extend(fi);
    out.extend(groups);
    if !leaves.is_empty() {
        if unique(out.iter().map(tag)).len() != out.len() {
            return Err("duplicate outbound tags");
        }
        for g in &mut out {
            let extra = match tag(g) {
                "de-regional" => &AUTO[..1],
                "us-regional" => &AUTO[1..2],
                "fi-regional" => &AUTO[2..],
                "world-auto" => &AUTO[..],
                _ => continue,
            };
            let pool = g["outbounds"].as_array_mut().ok_or("missing AUTO pool")?;
            if pool.iter().any(|s| {
                !s.is_string()
                    || AUTO.contains(&s.as_str().unwrap()) && !extra.contains(&s.as_str().unwrap())
            }) {
                return Err("invalid AUTO pool");
            }
            pool.retain(|v| !AUTO.contains(&text(v, "")));
            pool.extend(extra.iter().map(|s| json!(s)));
        }
        out.extend(leaves)
    }
    input["outbounds"] = V::Array(out);
    if !input["route"].is_object() {
        input["route"] = json!({})
    }
    let route = &mut input["route"];
    let mut rules = vec![
        json!({"inbound":["transparent-edge-http"],"domain_suffix":["telegram.org","telegram.me","t.me","tdesktop.com","telesco.pe","telegra.ph"],"outbound":"telegram-auto"}),
    ];
    for rule in array(&route["rules"]) {
        let inbound = array(&rule["inbound"]);
        if inbound.contains(&json!("transparent-edge-http"))
            && array(&rule["domain_suffix"]).contains(&json!("t.me"))
        {
            continue;
        }
        let mut r = rule.clone();
        if regional_fi
            && r["outbound"] == "fi-helsinki"
            && inbound
                .iter()
                .any(|v| v == "lan-fi-http" || v == "wan-fi-http")
        {
            r["outbound"] = json!("fi-regional")
        }
        rules.push(r)
    }
    route["rules"] = V::Array(rules);
    route["final"] = json!("world-auto");
    Ok(input)
}

#[cfg(feature = "subscription-pg-sqlx")]
async fn service(url: &str) -> Result<Option<String>> {
    let mut db = <sqlx::PgConnection as sqlx::Connection>::connect(url)
        .await
        .map_err(|_| "AUTO database unavailable")?;
    let rows:Vec<Option<String>>=sqlx::query_scalar("SELECT CASE WHEN a.role='user' AND a.enabled AND vc.enabled AND (a.expires_at IS NULL OR a.expires_at>now()) AND (SELECT count(distinct e.id) FROM client_profiles cp JOIN endpoints e ON cp.endpoint_id=e.id WHERE cp.client_id=vc.id AND e.enabled AND e.id IN ('full-de-relay','full-us-relay','fi-helsinki-relay'))=3 THEN vc.xray_uuid::text END FROM accounts a LEFT JOIN vpn_clients vc ON vc.account_id=a.id WHERE a.login='haos-smart-edge-router'").fetch_all(&mut db).await.map_err(|_|"AUTO account lookup failed")?;
    match rows.as_slice() {
        [] => Ok(None),
        [Some(id)] => Ok(Some(id.clone())),
        _ => Err("invalid AUTO service account"),
    }
}
#[cfg(not(feature = "subscription-pg-sqlx"))]
async fn service(_: &str) -> Result<Option<String>> {
    Err("DATABASE_URL requires subscription-pg-sqlx build")
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let file = match env::args().nth(1) {
        Some(arg) => fs::read_to_string(
            arg.strip_prefix("--env-file=")
                .ok_or("expected --env-file")?,
        )
        .map_err(|_| "cannot read env file")?,
        None => String::new(),
    };
    let setting = |key: &str| {
        env::var(key)
            .ok()
            .or_else(|| {
                file.lines()
                    .rev()
                    .filter_map(|line| line.trim().trim_start_matches("export ").split_once('='))
                    .find(|(k, _)| k.trim() == key)
                    .map(|(_, v)| v.trim().trim_matches(['\'', '"']).to_owned())
            })
            .filter(|s| !s.is_empty())
    };
    let path =
        setting("VPN_PANEL_SECURE_CONFIG").unwrap_or_else(|| "/etc/vpn-panel/secure.json".into());
    let f = fs::File::open(path).map_err(|_| "cannot open secure config")?;
    if f.metadata()
        .map_err(|_| "cannot stat secure config")?
        .permissions()
        .mode()
        & 0o077
        != 0
    {
        return Err("secure config must be private");
    }
    let cfg: V = serde_json::from_reader(f).map_err(|_| "invalid secure config")?;
    let infra =
        setting("VPN_PANEL_INFRA_CONFIG").unwrap_or_else(|| "private/infrastructure.json".into());
    let infra: V = fs::read(infra)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .ok_or("invalid infrastructure config")?;
    let input =
        serde_json::from_reader(io::stdin().lock()).map_err(|_| "invalid transport JSON")?;
    let account = match setting("DATABASE_URL") {
        Some(url) => Some(service(&url).await?),
        None => None,
    };
    println!("{}", render(input, &cfg, &infra, account)?);
    Ok(())
}
