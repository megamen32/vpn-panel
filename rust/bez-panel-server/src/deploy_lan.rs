use super::*;
const MARK: &str = "vpn-panel:service-catalog-lan";
const SMART: [&str; 2] = ["in-lan-smart-http", "in-lan-smart-tls"];
const US: [&str; 2] = [
    "domain:antigravity.google",
    "domain:gweb-jetski.appspot.com",
];

fn smart(r: &V) -> bool {
    r["inboundTag"]
        .as_array()
        .is_some_and(|tags| tags.len() == 2 && SMART.iter().all(|t| tags.contains(&json!(t))))
}
fn generic(r: &V) -> bool {
    smart(r) && r["balancerTag"] == "proxy" && r["domain"].as_array().map_or(true, Vec::is_empty)
}
fn previous(r: &V) -> bool {
    smart(r)
        && r["balancerTag"] == "us-auto"
        && r["domain"].as_array().is_some_and(|ds| {
            !ds.is_empty()
                && ds.iter().all(|d| {
                    d == "domain:challenges.cloudflare.com"
                        || US.contains(&d.as_str().unwrap_or(""))
                })
        })
}
fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}
fn canonical(v: &V) -> Result<&str> {
    let s = string(v)?;
    require(s.trim() == s)?;
    Ok(s)
}
fn keys(v: &V, allowed: &[&str]) -> Result<()> {
    require(
        v.as_object()
            .is_some_and(|obj| obj.keys().all(|k| allowed.contains(&k.as_str()))),
    )
}
fn projected(p: &V, balances: &[V]) -> Result<Vec<V>> {
    keys(
        p,
        &[
            "schemaVersion",
            "sourceCatalogRevision",
            "activePublicDnsEdgeId",
            "domains",
        ],
    )?;
    require(p["schemaVersion"] == 1)?;
    canonical(&p["sourceCatalogRevision"])?;
    canonical(&p["activePublicDnsEdgeId"])?;
    let mut seen = std::collections::HashSet::new();
    let mut entries = vec![];
    for e in array(&p["domains"])? {
        keys(e, &["serviceId", "match", "domain", "lan", "external"])?;
        let service = canonical(&e["serviceId"])?;
        let domain = canonical(&e["domain"])?;
        let kind = canonical(&e["match"])?;
        require(
            valid_label(service)
                && !service.contains("--")
                && domain.len() <= 253
                && domain.contains('.')
                && domain.split('.').all(|l| l.len() <= 63 && valid_label(l))
                && matches!(kind, "exact" | "suffix")
                && seen.insert((kind, domain))
                && (e.get("lan").is_some() || e.get("external").is_some()),
        )?;
        for scope in ["lan", "external"] {
            let Some(route) = e.get(scope) else { continue };
            if route["kind"] == "direct" {
                keys(route, &["kind"])?;
                continue;
            }
            require(route["kind"] == "proxy")?;
            let target = canonical(&route["targetId"])?;
            if scope == "external" {
                keys(route, &["kind", "targetId", "profileId"])?;
                require(
                    matches!(route["profileId"].as_str(), Some("public" | "vusa"))
                        && e["lan"]["kind"] == "proxy"
                        && e["lan"]["targetId"] == target,
                )?;
            } else {
                keys(route, &["kind", "targetId", "balancerTag"])?;
                let tag = canonical(&route["balancerTag"])?;
                require(
                    kind == "suffix"
                        && e["external"]["kind"] != "direct"
                        && balances.iter().any(|b| b["tag"] == tag),
                )?;
                entries.push((std::cmp::Reverse(domain.len()), domain, tag));
            }
        }
    }
    entries.sort();
    Ok(entries.into_iter().map(|(_,domain,tag)|json!({"type":"field","inboundTag":SMART,"domain":[format!("domain:{domain}")],"balancerTag":tag,"comment":MARK})).collect())
}

pub(super) fn assemble(mut base: V, regional: &V, cfg: &V, projection: Option<&V>) -> Result<V> {
    let nodes = array(&cfg["nodes"])?;
    let enabled = |id: &str| nodes.iter().any(|n| n["enabled"] == true && n["id"] == id);
    let inputs = array(&base["inbounds"])?;
    require([3127, 3128, 1080, 1081].iter().all(|p| {
        inputs
            .iter()
            .any(|i| i["port"] == *p || i["listen_port"] == *p)
    }))?;
    let de: Vec<_> = ["de-xhttp-h2", "de-grpc"]
        .into_iter()
        .filter(|t| enabled(t))
        .collect();
    let out = base["outbounds"].as_array_mut().ok_or_else(invalid)?;
    require(!de.is_empty() && de.iter().all(|t| out.iter().any(|v| v["tag"] == *t)))?;
    let mut balance = array(&regional["routing"]["balancers"])?
        .iter()
        .find(|b| b["tag"] == "us-auto")
        .ok_or_else(invalid)?
        .clone();
    let selected = array(&balance["selector"])?;
    let us_out: Vec<_> = array(&regional["outbounds"])?
        .iter()
        .filter(|v| {
            let tag = v["tag"].as_str().unwrap_or("");
            match tag {
                "to-us-ws" => enabled("us-direct-ws"),
                "to-us-reality" | "to-us-xhttp" | "to-us-xhttp-h2-443" | "to-us-httpupgrade"
                | "to-us-grpc" | "to-us-cdn" | "to-us-cdn2" | "to-us-xhttp-h2" => {
                    enabled(&tag[3..])
                }
                _ => false,
            }
        })
        .collect();
    require(us_out.iter().all(|o| selected.contains(&o["tag"])))?;
    let us: Vec<_> = ["to-us-reality", "to-us-cdn", "to-us-cdn2", "to-us-xhttp-h2"]
        .into_iter()
        .filter(|tag| us_out.iter().any(|o| o["tag"] == *tag))
        .collect();
    require(!us.is_empty())?;
    balance["selector"] = json!(us);
    balance["fallbackTag"] = json!(if us.contains(&"to-us-xhttp-h2") {
        "to-us-xhttp-h2"
    } else {
        us[0]
    });
    out.retain(|v| {
        v["tag"] != "us-xhttp-h2" && !v["tag"].as_str().unwrap_or("").starts_with("to-us-")
    });
    out.extend(us_out.into_iter().cloned());
    let balances = base["routing"]["balancers"]
        .as_array_mut()
        .ok_or_else(invalid)?;
    balances.retain(|b| b["tag"] != "us-auto");
    let proxy = balances
        .iter_mut()
        .find(|b| b["tag"] == "proxy")
        .ok_or_else(invalid)?;
    proxy["selector"] = json!(de);
    proxy["fallbackTag"] = json!(de[0]);
    balances.push(balance);
    let catalog = projection
        .map(|p| projected(p, balances))
        .transpose()?
        .unwrap_or_default();
    let rules = base["routing"]["rules"]
        .as_array_mut()
        .ok_or_else(invalid)?;
    let mut found = false;
    for r in rules.iter_mut().filter(|r| {
        r["inboundTag"]
            .as_array()
            .is_some_and(|a| a.contains(&json!("in-http-us")))
    }) {
        found = true;
        *r = json!({"type":"field","inboundTag":["in-http-us"],"network":"tcp,udp","balancerTag":"us-auto"});
    }
    require(found)?;
    rules.retain(|r| !previous(r) && (projection.is_none() || r["comment"] != MARK));
    let at = rules.iter().position(generic).ok_or_else(invalid)?;
    let special = json!({"type":"field","inboundTag":SMART,"domain":US,"balancerTag":"us-auto"});
    rules.splice(at..at, std::iter::once(special).chain(catalog));
    let obs = &mut base["observatory"];
    let mut tags = vec![];
    for v in array(&obs["subjectSelector"])? {
        let tag = string(v)?;
        if !tag.starts_with("de-") && !tag.starts_with("to-us-") && !tags.contains(&tag) {
            tags.push(tag)
        }
    }
    tags.extend(de);
    tags.extend(us);
    obs["subjectSelector"] = json!(tags);
    obs["probeInterval"] = json!("10s");
    if let Ok(url) = string(&regional["observatory"]["probeUrl"]) {
        obs["probeUrl"] = json!(url)
    }
    Ok(base)
}

#[test]
fn catalog_rejects_unrepresentable_and_duplicate_routes() {
    let mut p = json!({"schemaVersion":1,"sourceCatalogRevision":"v1","activePublicDnsEdgeId":"edge","domains":[{"serviceId":"qa","match":"exact","domain":"qa.example","lan":{"kind":"proxy","targetId":"us","balancerTag":"us-auto"}}]});
    let balances = [json!({"tag":"us-auto"})];
    assert!(projected(&p, &balances).is_err());
    p["domains"][0]["match"] = json!("suffix");
    assert!(projected(&p, &[]).is_err());
    assert_eq!(projected(&p, &balances).unwrap().len(), 1);
    p["domains"][0]["external"] = json!({"kind":"direct"});
    assert!(projected(&p, &balances).is_err());
    p["domains"][0].as_object_mut().unwrap().remove("external");
    let duplicate = p["domains"][0].clone();
    p["domains"].as_array_mut().unwrap().push(duplicate);
    assert!(projected(&p, &balances).is_err());
}

// Keep the server-88 policy, but expose only the two LAN listeners on server-44.
pub(super) fn fi_edge(mut base: V, regional: &V, listen: &str) -> Result<V> {
    require(listen.parse::<std::net::Ipv4Addr>().is_ok())?;
    let inputs = base["inbounds"].as_array_mut().ok_or_else(invalid)?;
    inputs.retain(|v| SMART.iter().any(|tag| v["tag"] == *tag));
    require(
        inputs.len() == SMART.len()
            && SMART
                .iter()
                .all(|tag| inputs.iter().any(|v| v["tag"] == *tag)),
    )?;
    for input in inputs {
        input["listen"] = json!(listen);
    }

    let fi = ["to-fi-reality", "to-fi-ssh-dialer"];
    let regional_out = array(&regional["outbounds"])?;
    require(
        fi.iter()
            .all(|tag| regional_out.iter().any(|v| v["tag"] == *tag)),
    )?;
    let out = array(&base["outbounds"])?;
    let us = array(&base["routing"]["balancers"])?
        .iter()
        .find(|v| v["tag"] == "us-auto")
        .ok_or_else(invalid)?;
    let mut selector = vec![json!(fi[0])];
    selector.extend(
        array(&us["selector"])?
            .iter()
            .filter(|tag| tag.is_string() && out.iter().any(|v| v["tag"] == **tag))
            .cloned(),
    );
    require(selector.len() > 1)?;

    let is_fi = |v: &V| fi.iter().any(|tag| v["tag"] == *tag);
    let out = base["outbounds"].as_array_mut().ok_or_else(invalid)?;
    out.retain(|v| !is_fi(v));
    out.extend(regional_out.iter().filter(|v| is_fi(v)).cloned());
    let balances = base["routing"]["balancers"]
        .as_array_mut()
        .ok_or_else(invalid)?;
    balances.retain(|b| b["tag"] != "telegram-auto");
    balances.push(json!({
        "tag":"telegram-auto", "selector":selector, "fallbackTag":fi[0],
        "strategy":{"type":"leastPing"}
    }));

    let obs = &mut base["observatory"];
    require(obs.is_null() || obs.is_object())?;
    let mut subjects = Vec::new();
    for tag in obs["subjectSelector"]
        .as_array()
        .into_iter()
        .flatten()
        .chain(&selector)
    {
        if !subjects.contains(tag) {
            subjects.push(tag.clone());
        }
    }
    obs["subjectSelector"] = V::Array(subjects);
    obs["probeUrl"] = json!("https://t.me/s/telegram");
    obs["probeInterval"] = json!("30s");
    Ok(base)
}
