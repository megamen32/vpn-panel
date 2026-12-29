#[cfg(not(feature = "subscription-pg-sqlx"))]
fn main() {
    eprintln!("bp-policy requires --features subscription-pg-sqlx");
    std::process::exit(2)
}

#[cfg(feature = "subscription-pg-sqlx")]
#[allow(dead_code)]
#[path = "probe-restricted-services/catalog.rs"]
mod catalog;

#[cfg(feature = "subscription-pg-sqlx")]
#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(error) = ops::run().await {
        eprintln!("{error}");
        std::process::exit(1)
    }
}

#[cfg(feature = "subscription-pg-sqlx")]
mod ops {
    use super::catalog::Catalog;
    use bez_panel_server::private_json;
    use bez_platform::{routing::*, smart_dns::default_smart_dns_policy};
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use sqlx::{Connection, PgConnection};
    use std::{env, fs, path::PathBuf, process::Command, time::SystemTime};
    use url::Url;
    type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

    fn normalized(source: &[RoutingRule]) -> Result<Vec<RoutingRule>> {
        let protected: Value = serde_json::from_str(include_str!(
            "../../../../deploy/smartdns/protected-policy.json"
        ))?;
        let suffixes: Vec<String> = serde_json::from_value(protected["proxyOnlySuffixes"].clone())?;
        let lan = serde_json::from_str(include_str!("../../../../deploy/haos/transparent-smart-edge-addon/rootfs/etc/transparent-smart-edge/openai-us-policy.json"))?;
        let defaults = suffixes
            .iter()
            .map(|s| suffix(format!("protected:{s}"), s, RoutingTarget::Vpn2));
        let kept = source.iter().filter(|r| {
            !r.id.starts_with("protected:")
                && (r.through.first() == Some(&RoutingTarget::Vpn2)
                    || !suffixes
                        .iter()
                        .any(|s| &r.text == s || r.text.ends_with(&format!(".{s}"))))
        });
        let combined: Vec<_> = defaults.chain(kept.cloned()).collect();
        Ok(
            normalize_routing_rules(&apply_open_ai_lan_policy(&combined, &lan))
                .map_err(|_| "invalid policy rules")?,
        )
    }

    fn suffix(id: String, text: &str, target: RoutingTarget) -> RoutingRule {
        RoutingRule {
            id,
            text: text.into(),
            match_kind: RoutingMatch::Suffix,
            through: vec![target],
            conditions: vec![
                RoutingCondition::ExternalDns,
                RoutingCondition::InternalDns,
                RoutingCondition::Vpn,
            ],
        }
    }

    fn merged(input: Value, catalog: &Catalog) -> Result<Vec<RoutingRule>> {
        let source = match input.get("rules") {
            Some(rows) => {
                normalize_routing_rules(&serde_json::from_value::<Vec<RoutingRule>>(rows.clone())?)
                    .map_err(|_| "invalid rules")?
            }
            None => {
                migrate_legacy_smart_dns_policy_to_routing_rules(&serde_json::from_value(input)?)
                    .map_err(|_| "invalid legacy policy")?
            }
        };
        let base = normalized(&source)?;
        let (manual, defaults): (Vec<_>, Vec<_>) = base
            .into_iter()
            .filter(|r| !r.id.starts_with("restricted:"))
            .partition(|r| !r.id.starts_with("default:"));
        let generated = catalog
            .services
            .iter()
            .filter(|s| s.route != "monitor")
            .flat_map(|s| {
                s.domains.iter().map(move |d| {
                    suffix(
                        format!("restricted:{}:{d}", s.id),
                        d,
                        if s.route == "vusa-proxy" {
                            RoutingTarget::Vusa
                        } else {
                            RoutingTarget::Vpn2
                        },
                    )
                })
            });
        let rows: Vec<_> = manual
            .into_iter()
            .chain(generated)
            .chain(defaults)
            .collect();
        normalized(&normalize_routing_rules(&rows).map_err(|_| "invalid merged rules")?)
    }

    async fn sync() -> Result<()> {
        let setting = |key, default: &str| {
            env::var(key)
                .ok()
                .filter(|v| !v.is_empty())
                .unwrap_or_else(|| default.into())
        };
        let mut catalog: Catalog = serde_json::from_slice(&fs::read(setting(
            "VPN_PANEL_RESTRICTED_SERVICES_CATALOG",
            "vpn-testing/restricted-services.json",
        ))?)?;
        for domain in catalog.services.iter_mut().flat_map(|s| &mut s.domains) {
            *domain = domain.trim().trim_matches('.').to_ascii_lowercase();
        }
        catalog.lanes(serde_json::from_value(json!({"vpsRegistry":[]}))?)?;
        let path = PathBuf::from(setting(
            "VPN_PANEL_SMART_DNS_POLICY",
            "/etc/vpn-panel/smart-dns-policy.json",
        ));
        let path = match path.canonicalize() {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !path.is_symlink() => path,
            result => result?,
        };
        let _lock = private_json::lock(path.clone()).await?;
        let input: Value = match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                serde_json::to_value(default_smart_dns_policy())?
            }
            Err(e) => return Err(e.into()),
        };
        let rules = merged(input.clone(), &catalog)?;
        let revision = hex::encode(Sha256::digest(serde_json::to_vec(&rules)?));
        if input["revision"] != revision || input["rules"] != serde_json::to_value(&rules)? {
            let stamp = chrono::DateTime::<chrono::Utc>::from(SystemTime::now())
                .to_rfc3339_opts(chrono::SecondsFormat::Millis, true);
            private_json::atomic(
                &path,
                &json!({"rules":rules,"revision":revision,"updatedAt":stamp}),
            )?;
        }
        println!(
            "SmartDNS policy synchronized: {} unified rules",
            rules.len()
        );
        Ok(())
    }

    async fn plain(base: &str, token: &str) -> Result<(String, String)> {
        use axum::body::{to_bytes, Body};
        let mut url = Url::parse(base).map_err(|_| "invalid base URL")?;
        if url.scheme() != "http" {
            return Err("expected HTTP base URL".into());
        }
        url.path_segments_mut()
            .map_err(|_| "invalid URL")?
            .clear()
            .extend(["sub", token, "plain"]);
        let stream = tokio::net::TcpStream::connect((
            url.host_str().ok_or("missing host")?,
            url.port_or_known_default().unwrap(),
        ))
        .await?;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(stream)).await?;
        tokio::spawn(connection);
        let req = hyper::Request::get(url.path())
            .header(
                "host",
                &url[url::Position::BeforeHost..url::Position::AfterPort],
            )
            .body(Body::empty())?;
        let response = sender.send_request(req).await?;
        if response.status() != 200 {
            return Err(format!("subscription HTTP status {}", response.status().as_u16()).into());
        }
        let routing = response
            .headers()
            .get("routing")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("undefined")
            .chars()
            .take(32)
            .collect::<String>()
            + "…";
        let body = to_bytes(Body::new(response.into_body()), 16 * 1024 * 1024).await?;
        Ok((
            String::from_utf8(body.to_vec()).map_err(|_| "invalid subscription encoding")?,
            routing,
        ))
    }

    fn check(
        client: &Value,
        endpoints: &[Value],
        xray: &Value,
        links: &[Url],
    ) -> Result<Vec<String>> {
        let mut errors = Vec::new();
        for key in ["token", "client"] {
            if client[format!("{key}_enabled")] != true {
                errors.push(format!("{key} is disabled"))
            }
        }
        for link in links {
            let name = percent_encoding::percent_decode_str(link.fragment().unwrap_or_default())
                .decode_utf8()?;
            let query: Value = link
                .query_pairs()
                .map(|(k, v)| (k.into_owned(), Value::String(v.into_owned())))
                .collect();
            let host = link.host_str().ok_or("invalid VLESS host")?;
            let port = link.port().unwrap_or(443);
            let mut row = json!({"name":name,"host":host,"port":port,"uuid":link.username()});
            for k in ["sni", "sid"] {
                if let Some(v) = query.get(k) {
                    row[k] = v.clone()
                }
            }
            println!("{row:#}");
            if client["uuid"] != link.username() {
                errors.push(format!("{name} uuid: mismatch"))
            }
            let Some(ep) = endpoints
                .iter()
                .find(|e| e["label"].as_str().is_some_and(|s| name.contains(s)))
            else {
                errors.push(format!("{name}: no matching DB endpoint by label"));
                continue;
            };
            let id = ep["id"].as_str().ok_or("missing endpoint id")?;
            let mut compare = |field: &str, actual: Value, expected: &Value| {
                if &actual != expected {
                    errors.push(format!("{id} {field}: expected {expected}, got {actual}"))
                }
            };
            compare("address", json!(host), &ep["address"]);
            compare("port", json!(port), &ep["port"]);
            if ep["kind"] == "vless-reality" {
                let cfg = &ep["config"];
                for (key, field, default) in [
                    ("pbk", "public_key", None),
                    ("sid", "short_id", None),
                    ("sni", "sni", Some("ya.ru")),
                    ("flow", "flow", Some("xtls-rprx-vision")),
                ] {
                    let expected = cfg[field]
                        .as_str()
                        .filter(|s| !s.is_empty() || default.is_none())
                        .or(default);
                    compare(key, query[key].clone(), &json!(expected));
                }
            }
        }
        for id in [
            "smart-de-relay",
            "full-de-relay",
            "smart-us-relay",
            "full-us-relay",
        ] {
            let Some(inbound) = xray["inbounds"]
                .as_array()
                .and_then(|rows| rows.iter().rev().find(|r| r["tag"] == id))
            else {
                errors.push(format!("{id}: missing in xray config"));
                continue;
            };
            if !inbound["settings"]["clients"]
                .as_array()
                .is_some_and(|rows| rows.iter().any(|c| c["id"] == client["uuid"]))
            {
                errors.push(format!("{id}: xray inbound does not include client uuid"))
            }
            if let Some(ep) = endpoints.iter().find(|e| e["id"] == id) {
                for (field, list) in [("short_id", "shortIds"), ("sni", "serverNames")] {
                    let value = &ep["config"][field];
                    if value.as_str().is_some_and(|v| !v.is_empty())
                        && !inbound["streamSettings"]["realitySettings"][list]
                            .as_array()
                            .is_some_and(|rows| rows.contains(value))
                    {
                        errors.push(format!("{id}: xray {list} do not include endpoint {field}"))
                    }
                }
            }
        }
        Ok(errors)
    }

    async fn subscription(token: &str, base: &str, path: &str) -> Result<()> {
        let mut db = PgConnection::connect(&env::var("DATABASE_URL")?)
            .await
            .map_err(|_| "database connection failed")?;
        let data:String=sqlx::query_scalar("select json_build_object('client',json_build_object('id',vc.id::text,'login',a.login,'uuid',vc.xray_uuid,'token_enabled',st.enabled,'client_enabled',vc.enabled),'endpoints',(select json_agg(e order by e.sort_order,e.id) from client_profiles cp join endpoints e on e.id=cp.endpoint_id where cp.client_id=vc.id))::text from subscription_tokens st join vpn_clients vc on vc.id=st.client_id join accounts a on a.id=vc.account_id where st.token=$1").bind(token).fetch_optional(&mut db).await?.ok_or("subscription token not found")?;
        drop(db);
        let doc: Value = serde_json::from_str(&data)?;
        let (body, routing) =
            tokio::time::timeout(std::time::Duration::from_secs(30), plain(base, token)).await??;
        let links = body
            .lines()
            .map(str::trim)
            .filter(|s| s.starts_with("vless://"))
            .map(Url::parse)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let bytes = match fs::read(path) {
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let output = Command::new("timeout")
                    .args(["30", "sudo", "-n", "cat", "--", path])
                    .output()?;
                if !output.status.success() {
                    return Err("cannot read xray config via sudo".into());
                }
                output.stdout
            }
            result => result?,
        };
        let xray = serde_json::from_slice(&bytes)?;
        let masked = if token.is_ascii() && token.len() > 12 {
            format!("{}…{}", &token[..6], &token[token.len() - 6..])
        } else {
            "…".into()
        };
        println!(
            "{:#}",
            json!({"token":masked,"client":doc["client"],"subscription":{"statusCode":200,"routingHeader":routing,"linkCount":links.len()}})
        );
        let errors = check(
            &doc["client"],
            doc["endpoints"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default(),
            &xray,
            &links,
        )?;
        if !errors.is_empty() {
            return Err(format!("CONSISTENCY CHECK FAILED\n- {}", errors.join("\n- ")).into());
        }
        println!("CONSISTENCY CHECK OK");
        Ok(())
    }

    pub async fn run() -> Result<()> {
        let args: Vec<_> = env::args().skip(1).collect();
        let option = |prefix: &str| {
            args.iter()
                .find_map(|a| a.strip_prefix(prefix))
                .filter(|s| !s.is_empty())
        };
        match args.first().map(String::as_str) {
            Some("sync:restricted-service-policy") if args.len() == 1 => return sync().await,
            Some("check:subscription") => {
                if let Some(token) = option("--token=").or_else(|| {
                    args.get(1)
                        .map(String::as_str)
                        .filter(|s| !s.is_empty() && !s.starts_with('-'))
                }) {
                    return subscription(
                        token,
                        option("--base-url=").unwrap_or("http://127.0.0.1:3129"),
                        option("--xray-config=").unwrap_or("/etc/vpn-panel/xray-relay/config.json"),
                    )
                    .await;
                }
            }
            _ => {}
        }
        eprintln!("usage: bp-policy sync:restricted-service-policy | check:subscription --token=<token> [--base-url=http://...] [--xray-config=<path>]");
        std::process::exit(2)
    }
}
