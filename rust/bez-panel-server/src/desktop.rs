use super::{
    super::{dns, endpoint_icon_name, endpoints, order},
    *,
};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, Uri},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use subtle::ConstantTimeEq;
#[path = "recommendations.rs"]
mod recommendations;
#[path = "shared_policy.rs"]
mod shared_policy;

pub(super) fn routes() -> Router<Arc<Context>> {
    Router::new()
        .route("/api/user/client-policy", get(read))
        .route(
            "/api/user/shared-policy",
            post(shared_policy::share).delete(shared_policy::withdraw),
        )
        .route("/api/user/shared-policy/:id", get(shared_policy::read))
        // REMOVE_AFTER(2027-12-31): the three macos-* addresses, together with the
        // last client of 1.4; client-policy and client-xray-config replace them.
        .route("/api/user/macos-config", get(read))
        .route("/api/user/macos-policy", get(read))
        .route("/api/user/client-xray-config", get(read))
        .route("/api/user/macos-xray-config", get(read))
        .layer(axum::middleware::map_response(
            |mut r: Response| async move {
                r.headers_mut()
                    .insert("cache-control", "no-store".parse().unwrap());
                r
            },
        ))
}
fn identifier(s: &str) -> bool {
    (1..=96).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}
fn inventory<'a>(c: &'a Catalog, value: &str) -> Option<&'a Value> {
    let normalize = |s: &str| s.trim().to_ascii_lowercase().replace('_', "-");
    let needle = normalize(value);
    c.inventory.iter().find(|v| {
        v["aliases"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|s| normalize(s) == needle)
    })
}
fn route(c: &Catalog, e: &Endpoint) -> Option<Value> {
    if !identifier(&e.id)
        || !identifier(&e.kind)
        || e.address.is_empty()
        || e.address.len() > 253
        || e.address
            .chars()
            .any(|ch| ch.is_whitespace() || "/@?#".contains(ch))
        || e.label.len() > 512
        || e.port == 0
    {
        return None;
    }
    let entry = inventory(c, &e.address);
    let raw = e.config["exit_vps_id"]
        .as_str()
        .map(str::trim)
        .filter(|s| identifier(s));
    let exit = raw.and_then(|s| inventory(c, s));
    let ip = exit
        .and_then(|v| v["publicIp"].as_str())
        .and_then(|s| s.parse::<std::net::IpAddr>().ok());
    let relay = e.config["relay_entry"].as_bool().or_else(|| {
        exit.filter(|v| v["clientAddress"] == e.address && v["clientPort"] == e.port)
            .and_then(|v| v["relay"].as_bool())
    });
    Some(
        json!({"id":e.id,"label":e.label,"transport":e.kind,"entry":{"address":e.address,"port":e.port,"vpsId":entry.map(|v|&v["id"])},
        "declared":{"exitVpsId":exit.and_then(|v|v["id"].as_str()).or(raw),"exitCountry":exit.map(|v|&v["countryCode"]),"expectedExitIpv4":ip.filter(|a|a.is_ipv4()).into_iter().collect::<Vec<_>>(),"expectedExitIpv6":ip.filter(|a|a.is_ipv6()).into_iter().collect::<Vec<_>>(),"relay":relay,"protocolScope":"tcp-primary"}}),
    )
}
fn catalog(c: &Catalog, rows: &[&Endpoint]) -> Option<(Value, String)> {
    let mut public = rows
        .iter()
        .filter(|e| e.config["public_catalog"] != false)
        .collect::<Vec<_>>();
    if public.len() > 1024 {
        return None;
    }
    public.sort_by_key(|e| &e.id);
    let routes = public
        .into_iter()
        .map(|e| route(c, e))
        .collect::<Option<Vec<_>>>()?;
    let revision = hex::encode(Sha256::digest(
        json!({"schema":1,"routes":routes}).to_string(),
    ));
    Some((
        json!({"schema":1,"revision":revision,"routes":routes}),
        revision,
    ))
}
fn regional(tag: &str, cc: &str) -> bool {
    tag.starts_with(&format!("{cc}-"))
        || tag.starts_with(&format!("smart-{cc}-"))
        || tag.starts_with(&format!("full-{cc}-"))
}
fn smart_main_selector<'a>(de: &[&'a str], candidates: &[(&'a str, bool)]) -> Vec<&'a str> {
    let mut selector = de
        .iter()
        .copied()
        .filter(|tag| *tag != "block")
        .collect::<Vec<_>>();
    // Xray matches selector entries as prefixes, not as exact outbound tags.
    // Keep the legacy regional entries, but do not use a new public prefix
    // that would also admit an otherwise excluded outbound.
    selector.extend(
        candidates
            .iter()
            .filter(|(tag, public)| {
                *public
                    && !de.contains(tag)
                    && !candidates.iter().any(|(other, public)| {
                        !public && !de.contains(other) && other.starts_with(*tag)
                    })
            })
            .map(|(tag, _)| *tag),
    );
    if selector.is_empty() {
        selector.push("block");
    }
    selector
}

fn balancer(tag: &str, items: &[&str], prefer: Option<&str>) -> Value {
    json!({"tag":tag,"selector":items,"fallbackTag":prefer.filter(|s|items.contains(s)).unwrap_or(items[0]),"strategy":{"type":"leastPing"}})
}
fn owner(groups: &[Value], presets: &[Value], selector: &str, ip: bool) -> Option<usize> {
    if ip || selector.starts_with("geosite:") {
        let key = if ip {
            "ipSelectors"
        } else {
            "otherDomainSelectors"
        };
        return groups.iter().position(|g| {
            presets.iter().any(|p| {
                p["id"] == g["id"]
                    && p[key]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|v| *v == selector)
            })
        });
    }
    let host = selector
        .strip_prefix("domain:")
        .or_else(|| selector.strip_prefix("full:"))
        .unwrap_or(selector);
    groups
        .iter()
        .enumerate()
        .flat_map(|(i, g)| {
            g["domains"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(move |d| (i, d))
        })
        .filter(|(_, d)| host == *d || host.strip_suffix(*d).is_some_and(|s| s.ends_with('.')))
        .max_by_key(|(_, d)| d.len())
        .map(|(i, _)| i)
}
fn config(
    publication: &Value,
    c: &Catalog,
    assigned: &[&Endpoint],
    uuid: &str,
    d: &Defaults,
    mode: &str,
    policy: &[RoutingRule],
) -> Option<Value> {
    let smart = mode == "smart";
    let main = if smart { "bez-de" } else { "bez-all" };
    let mut ordered = assigned.to_vec();
    ordered.sort_by_key(|e| {
        c.order
            .iter()
            .position(|id| id == &e.id)
            .unwrap_or(usize::MAX)
    });
    let pairs = ordered
        .iter()
        .filter_map(|e| {
            let address = c.addresses.get(&e.address).unwrap_or(&e.address);
            let mapped = Endpoint {
                address: address.clone(),
                ..(*e).clone()
            };
            Some((*e, xray::outbound(&mapped, uuid, d)?))
        })
        .collect::<Vec<_>>();
    if pairs.is_empty() {
        return None;
    }
    let tags = pairs.iter().map(|(e, _)| e.id.as_str()).collect::<Vec<_>>();
    let auto = pairs
        .iter()
        .filter(|(e, _)| sing_box::automatic(e))
        .map(|(e, _)| e.id.as_str())
        .collect::<Vec<_>>();
    let auto = if auto.is_empty() { &tags } else { &auto };
    let de = tags
        .iter()
        .copied()
        .filter(|t| regional(t, "de") || t.starts_with("fi-"))
        .collect::<Vec<_>>();
    let de = if de.is_empty() { vec!["block"] } else { de };
    let mut groups = publication["groups"].as_array()?.clone();
    let mut rules = Vec::new();
    if !c.control.is_empty() {
        rules.push(json!({"type":"field","ruleTag":"bez-control-direct","ip":c.control,"outboundTag":"direct"}));
    }
    rules.extend(direct());
    rules.push(json!({"type":"field","domain":c.local,"outboundTag":"direct"}));
    let mut domains = Vec::new();
    let mut ips = Vec::new();
    let mut balancers = Vec::new();
    if smart {
        let candidates = pairs
            .iter()
            .map(|(e, _)| (e.id.as_str(), e.config["public_catalog"] != false))
            .collect::<Vec<_>>();
        let selector = smart_main_selector(&de, &candidates);
        balancers.push(balancer("bez-de", &selector, Some("de-httpupgrade")));
    }
    for g in &groups {
        let id = g["id"].as_str()?;
        let enabled = g["enabled"] == true;
        let tag = if enabled {
            g["routingTag"]
                .as_str()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("bez-user-{id}"))
        } else {
            main.into()
        };
        let preset = c
            .presets
            .iter()
            .find(|p| p["id"] == id)
            .unwrap_or(&Value::Null);
        for host in g["domains"].as_array()? {
            let host = host.as_str()?;
            let exact = format!("full:{host}");
            let selector = if preset["domainSelectors"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|v| *v == exact)
            {
                exact
            } else {
                format!("domain:{host}")
            };
            domains.push((host.len(), id.to_owned(), selector, tag.clone()));
        }
        let ranges = preset["ipSelectors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|s| !s.starts_with("geoip:"))
            .collect::<Vec<_>>();
        if !ranges.is_empty() {
            ips.push(json!({"type":"field","ruleTag":format!("bez-group-{id}-ips"),"ip":ranges,"balancerTag":tag}));
        }
        if enabled {
            let cc = g["country"].as_str()?;
            let region = tags
                .iter()
                .copied()
                .filter(|t| regional(t, cc))
                .collect::<Vec<_>>();
            let selector = if cc == "auto" {
                auto
            } else if !region.is_empty() {
                &region
            } else if smart {
                &de
            } else {
                auto
            };
            balancers.push(balancer(&tag, selector, None));
        }
    }
    domains.sort_by_key(|d| std::cmp::Reverse(d.0));
    rules.extend(domains.into_iter().enumerate().map(|(i,(_,id,s,tag))|json!({"type":"field","ruleTag":format!("bez-group-{id}-domain-{i}"),"domain":[s],"balancerTag":tag})));
    rules.extend(ips);
    for preset in c
        .presets
        .iter()
        .filter(|p| !groups.iter().any(|g| g["id"] == p["id"]))
    {
        let ips = preset["ipSelectors"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .filter(|s| !s.starts_with("geoip:"))
            .collect::<Vec<_>>();
        if !ips.is_empty() {
            rules.push(json!({"type":"field","ruleTag":format!("bez-group-{}-retired-ips",preset["id"].as_str()?),"ip":ips,"balancerTag":main}));
        }
    }
    if smart {
        let sources = compile_vpn_routing_rules(policy);
        for (target, tag) in [
            (RoutingTarget::Vusa, "bez-ai-us"),
            (RoutingTarget::Vpn2, "bez-de"),
        ] {
            for (i, r) in sources
                .iter()
                .filter(|r| r.through.first() == Some(&target))
                .enumerate()
            {
                let mut item = json!({"type":"field","balancerTag":tag});
                if target == RoutingTarget::Vusa {
                    let fallback = groups.iter().position(|g| g["id"] == "bez-ai-us");
                    let mut owners = r
                        .domain
                        .iter()
                        .map(|s| owner(&groups, &c.presets, s, false))
                        .chain(r.ip.iter().map(|s| owner(&groups, &c.presets, s, true)))
                        .map(|i| i.or(fallback));
                    let first = owners.next().unwrap_or(fallback);
                    let index = if owners.all(|i| i == first) {
                        first
                    } else {
                        fallback
                    };
                    let Some(index) = index else {
                        item["ruleTag"] = json!(format!("bez-group-main-source-{i}"));
                        item["balancerTag"] = json!(main);
                        if !r.domain.is_empty() {
                            item["domain"] = json!(r.domain);
                        }
                        if !r.ip.is_empty() {
                            item["ip"] = json!(r.ip);
                        }
                        rules.push(item);
                        continue;
                    };
                    let group = groups.get_mut(index)?;
                    let id = group["id"].as_str()?.to_owned();
                    item["balancerTag"] = if group["enabled"] == true {
                        group
                            .get("routingTag")
                            .cloned()
                            .unwrap_or_else(|| json!(format!("bez-user-{id}")))
                    } else {
                        json!(main)
                    };
                    let hosts = group["domains"].as_array_mut()?;
                    for domain in &r.domain {
                        if let Some(host) = domain
                            .strip_prefix("domain:")
                            .or_else(|| domain.strip_prefix("full:"))
                        {
                            if host.contains('.') && !hosts.iter().any(|v| *v == host) {
                                hosts.push(json!(host));
                            }
                        }
                    }
                    item["ruleTag"] = json!(format!("bez-group-{id}-source-{i}"));
                }
                if !r.domain.is_empty() {
                    item["domain"] = json!(r.domain);
                }
                if !r.ip.is_empty() {
                    item["ip"] = json!(r.ip);
                }
                rules.push(item);
            }
        }
        rules.push(json!({"type":"field","domain":["domain:cline.bot","domain:api.cline.bot"],"balancerTag":"bez-de"}));
    } else {
        if mode == "ru" {
            rules.extend(ru());
        }
        balancers.push(balancer("bez-all", auto, None));
    }
    rules.push(if smart {
        json!({"type":"field","network":"tcp,udp","outboundTag":"direct"})
    } else {
        json!({"type":"field","network":"tcp,udp","balancerTag":main})
    });
    let outputs = pairs
        .into_iter()
        .map(|(_, o)| o)
        .chain([
            json!({"tag":"direct","protocol":"freedom"}),
            json!({"tag":"block","protocol":"blackhole"}),
        ])
        .collect::<Vec<_>>();
    Some(
        json!({"bezPolicy":{"schema":1,"groups":groups},"log":{"loglevel":"warning"},"inbounds":inbounds(true),"outbounds":outputs,"observatory":{"subjectSelector":tags,"probeUrl":"https://www.gstatic.com/generate_204","probeInterval":"10s","enableConcurrency":true},"routing":{"domainStrategy":d.domain_strategy.as_deref().unwrap_or("IPIfNonMatch"),"rules":rules,"balancers":balancers}}),
    )
}
#[derive(Deserialize)]
struct Options {
    token: Option<String>,
    mode: Option<String>,
    schema: Option<String>,
}
async fn read(
    State(ctx): State<Arc<Context>>,
    uri: Uri,
    headers: HeaderMap,
    Query(q): Query<Options>,
) -> Result<Response, StatusCode> {
    let policy = uri.path().ends_with("-policy");
    let legacy = uri.path() == "/api/user/macos-config";
    let mode = q.mode.as_deref().unwrap_or("");
    let bad = |s: &str| Ok((StatusCode::BAD_REQUEST, Json(json!({"error":s}))).into_response());
    if !legacy && !policy && !matches!(mode, "smart" | "all" | "ru") {
        return bad("mode must be smart, all or ru");
    }
    let token = if legacy {
        q.token.as_deref()
    } else {
        crate::runtime::bearer(&headers)
    }
    .unwrap_or("");
    let fixed = !legacy
        && ctx
            .store
            .mac_key
            .as_ref()
            .is_some_and(|k| bool::from(k.as_bytes().ct_eq(token.as_bytes())));
    let sql = if fixed {
        "SELECT v.id,v.xray_uuid::text,a.endpoint_scope='working' FROM accounts a JOIN vpn_clients v ON v.account_id=a.id JOIN subscription_tokens s ON s.client_id=v.id WHERE a.login=$1 AND a.role='user' AND a.enabled AND v.enabled AND s.enabled AND s.token<>'' ORDER BY s.created_at DESC LIMIT 1"
    } else {
        "UPDATE subscription_tokens s SET last_used_at=now() FROM vpn_clients v JOIN accounts a ON a.id=v.account_id WHERE s.token=$1 AND s.token<>'' AND s.client_id=v.id AND s.enabled AND v.enabled AND a.enabled RETURNING v.id,v.xray_uuid::text,a.endpoint_scope='working'"
    };
    let key = if fixed {
        std::env::var("BEZ_FIXED_CLIENT_LOGIN").map_err(|_| UNAVAILABLE)?
    } else {
        token.into()
    };
    let Some((client, uuid, working)) = sqlx::query_as::<_, (i64, String, bool)>(sql)
        .bind(key)
        .fetch_optional(&ctx.store.db)
        .await
        .map_err(|_| UNAVAILABLE)?
    else {
        return Ok((
            StatusCode::UNAUTHORIZED,
            [("www-authenticate", "Bearer realm=\"BezVPN\"")],
            Json(json!({"error":"unauthorized"})),
        )
            .into_response());
    };
    if policy && !matches!(q.schema.as_deref(), None | Some("1" | "2")) {
        return bad("unsupported policy schema");
    }
    let c = &ctx.catalog;
    let rows = endpoints(&ctx, client).await?;
    let now = std::time::UNIX_EPOCH
        .elapsed()
        .map_err(|_| UNAVAILABLE)?
        .as_millis() as i64;
    let assigned = order(&rows, working, now);
    let p = dns::read_policy(&ctx.store.policy).await?;
    if legacy {
        let doc =
            sing_box::macos(&assigned, &uuid, &ctx.secure.defaults, &p.rules).ok_or(UNAVAILABLE)?;
        return Ok(Json(doc).into_response());
    }
    let (routes, revision) = catalog(c, &assigned).ok_or(UNAVAILABLE)?;
    let publication = recommendations::load(&c.publication)
        .await
        .unwrap_or(Value::Null);
    let doc = if policy {
        let mut doc = serde_json::to_value(&p).map_err(|_| UNAVAILABLE)?;
        if let Some(time) = p.updated {
            doc["updatedAt"] = json!(time);
        }
        doc["protectedDirectCidrs"] = json!(c.control);
        doc["routeCatalog"] = routes;
        doc["bezRecommendations"] = if q.schema.as_deref() == Some("2") {
            let labels = assigned
                .iter()
                .filter(|e| xray::outbound(e, &uuid, &ctx.secure.defaults).is_some())
                .map(|e| {
                    let mut name = endpoint_icon_name(&e.id, &e.label);
                    if e.kind == "hysteria2" && !name.to_ascii_lowercase().contains("hysteria2") {
                        name.push_str(" (Hysteria2)");
                    }
                    (e.id.clone(), json!(name))
                })
                .collect::<serde_json::Map<_, _>>();
            doc["endpointLabels"] = Value::Object(labels);
            doc["sharedPolicy"] = shared_policy::own(&ctx.store, token).await?;
            if let Some(id) = shared_policy::default_author() {
                doc["defaultAuthor"] = json!(id);
            }
            publication
        } else {
            // A client that cannot enforce a guard keeps its previous
            // recommendations; the rest of the policy still reaches it.
            if publication["groups"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|g| g["enabled"] == true && !g["egressGuard"].is_null())
            {
                Value::Null
            } else {
                recommendations::legacy(&publication).unwrap_or(Value::Null)
            }
        };
        doc
    } else {
        config(
            &publication,
            c,
            &assigned,
            &uuid,
            &ctx.secure.defaults,
            mode,
            &p.rules,
        )
        .ok_or(UNAVAILABLE)?
    };
    Ok(([("x-bez-route-catalog-revision", revision)], Json(doc)).into_response())
}

#[cfg(test)]
mod tests {
    use super::smart_main_selector;

    #[test]
    fn smart_auto_excludes_public_prefixes_that_also_match_non_public_exits() {
        let routes = [
            ("de-near", false),
            ("us-cdn", true),
            ("us-cdn-private", false),
            ("us-other", true),
        ];
        assert_eq!(
            smart_main_selector(&["de-near"], &routes),
            ["de-near", "us-other"]
        );
        assert_eq!(smart_main_selector(&["block"], &routes[1..3]), ["block"]);
    }
}
