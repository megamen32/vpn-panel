//! Authenticated route inventory and bindings to fetched outbound configurations.
use super::*;
use bez_platform::model::route_catalog::RouteCatalog;
use bez_platform::runtime_update::hash_bytes;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub(super) const CATALOG: &str = "route-catalog.json";
pub(super) const BINDINGS: &str = "route-catalog-bindings.json";
const ENDPOINT_LABELS: &str = "endpoint-labels.json";
const CATALOG_LIMIT: u64 = 1_048_576;

pub(super) struct BoundCatalog {
    pub catalog: RouteCatalog,
    bound_routes: BTreeSet<String>,
}
impl BoundCatalog {
    pub(super) fn declared_country(&self, tag: &str) -> Option<&str> {
        self.bound_routes
            .contains(tag)
            .then(|| self.catalog.declared_country(tag))
            .flatten()
    }
    pub(super) fn is_bound(&self, tag: &str) -> bool {
        self.bound_routes.contains(tag)
    }
    pub(super) fn exit_path(&self, tag: &str) -> Option<bez_core::route_choice::ExitPath> {
        use bez_core::route_choice::ExitPath;
        if !self.is_bound(tag) {
            return None;
        }
        let route = self.catalog.route(tag)?;
        let exit = route.declared.exit_vps_id.as_ref()?;
        let entry = route.entry.vps_id.as_ref();
        // A different entry (e.g. Finland for Germany) proves an extra hop.
        if route.declared.relay == Some(true) || entry.is_some_and(|id| id != exit) {
            Some(ExitPath::Relay(exit.clone()))
        } else if entry.is_some() || route.declared.relay == Some(false) {
            Some(ExitPath::Direct(exit.clone()))
        } else {
            None
        }
    }
    /// Probe-priority hint only. Affinity and admission require observed egress.
    pub(super) fn may_share_exit(&self, left: &str, right: &str) -> bool {
        if !self.is_bound(left) || !self.is_bound(right) {
            return false;
        }
        let exit = |tag: &str| {
            self.catalog
                .route(tag)
                .and_then(|route| route.declared.exit_vps_id.as_deref())
                .filter(|value| !value.is_empty())
        };
        match (exit(left), exit(right)) {
            (Some(left), Some(right)) => left == right,
            _ => false,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileBindings {
    schema: u32,
    profiles: BTreeMap<String, ProfileBinding>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProfileBinding {
    revision: String,
    outbounds: BTreeMap<String, String>,
}
fn revision_valid(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn bindings(root: &Path) -> Result<ProfileBindings> {
    let path = root.join(BINDINGS);
    let value = match read_file(&path, CATALOG_LIMIT, false) {
        Ok(bytes) => serde_json::from_slice::<ProfileBindings>(&bytes)?,
        Err(error) if !path.try_exists()? => {
            let _ = error;
            ProfileBindings {
                schema: 1,
                profiles: BTreeMap::new(),
            }
        }
        Err(error) => return Err(error),
    };
    if value.schema != 1
        || value.profiles.len() > 8
        || value.profiles.values().any(|entry| {
            !revision_valid(&entry.revision)
                || entry.outbounds.len() > 2048
                || entry.outbounds.values().any(|hash| !revision_valid(hash))
        })
    {
        return Err("invalid route catalog bindings".into());
    }
    Ok(value)
}
fn fingerprints(config: &Value) -> Result<BTreeMap<String, String>> {
    let mut result = BTreeMap::new();
    for row in config["outbounds"].as_array().into_iter().flatten() {
        let tag = row["tag"].as_str().ok_or("outbound tag missing")?;
        if result
            .insert(tag.to_owned(), hash_bytes(&serde_json::to_vec(row)?))
            .is_some()
        {
            return Err("duplicate outbound tag".into());
        }
    }
    Ok(result)
}

/// Curl's --include output can contain a proxy CONNECT response and the final
/// origin response. Only the final origin's revision binds the JSON body.
pub(super) fn decode_response(response: &str) -> Result<(Value, Option<String>)> {
    let (body, revision, _) = split_response(response)?;
    Ok((serde_json::from_str(body)?, revision))
}

pub(super) fn split_response(response: &str) -> Result<(&str, Option<String>, Option<u16>)> {
    if response.len() > MAX_FILE as usize + 65_536 {
        return Err("HTTP JSON response exceeds the size limit".into());
    }
    let mut remaining = response.trim_start_matches('\u{feff}');
    let mut revision = None;
    let mut status = None;
    let mut header_bytes = 0;
    while remaining.starts_with("HTTP/") {
        let (end, separator) = if let Some(end) = remaining.find("\r\n\r\n") {
            (end, 4)
        } else if let Some(end) = remaining.find("\n\n") {
            (end, 2)
        } else {
            return Err("incomplete HTTP response headers".into());
        };
        header_bytes += end + separator;
        if header_bytes > 65_536 {
            return Err("HTTP response headers exceed the size limit".into());
        }
        let mut lines = remaining[..end].lines();
        let code = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .ok_or("missing HTTP response status")?
            .parse::<u16>()?;
        status = Some(code);
        revision = None;
        for line in lines {
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            if name.eq_ignore_ascii_case("x-bez-route-catalog-revision") {
                let value = value.trim();
                if !revision_valid(value)
                    || revision
                        .as_deref()
                        .is_some_and(|previous| previous != value)
                {
                    return Err("invalid route catalog revision header".into());
                }
                revision = Some(value.to_owned());
            }
        }
        remaining = &remaining[end + separator..];
    }
    if status.is_some_and(|code| !(200..300).contains(&code)) {
        return Err("HTTP JSON response was not successful".into());
    }
    Ok((remaining, revision, status))
}

/// Policy publication and topology have independent revisions. Keep the
/// authenticated catalog even when the recommendation itself did not change.
pub(super) fn sync_from_policy(root: &Path, value: &Value, revision: Option<&str>) -> Result<bool> {
    let Some(value) = value.get("routeCatalog").filter(|value| !value.is_null()) else {
        return Ok(false);
    };
    let catalog = RouteCatalog::from_json(&serde_json::to_vec(value)?)?;
    if let Some(revision) = revision {
        catalog.validate_binding(revision)?;
    }
    let bytes = serde_json::to_vec(&catalog)?;
    let path = root.join(CATALOG);
    if path.try_exists()? && read_file(&path, CATALOG_LIMIT, false)? == bytes {
        return Ok(false);
    }
    atomic_write(&path, &bytes)?;
    Ok(true)
}

fn validated_endpoint_labels(value: &Value) -> Option<BTreeMap<String, String>> {
    let labels = value.as_object().filter(|labels| labels.len() <= 1024)?;
    Some(
        labels
            .iter()
            .filter_map(|(id, value)| {
                let label = value.as_str()?.trim();
                if id.is_empty()
                    || id.len() > 96
                    || !id
                        .bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
                    || label.is_empty()
                    || label.len() > 512
                    || label.chars().any(char::is_control)
                {
                    return None;
                }
                Some((id.clone(), label.to_owned()))
            })
            .collect(),
    )
}

pub(super) fn sync_endpoint_labels(root: &Path, policy: &Value) {
    let path = root.join(ENDPOINT_LABELS);
    // New labels are display-only. A missing map on an older server clears
    // names saved under an earlier subscription and falls back to inventory.
    let labels = validated_endpoint_labels(&policy["endpointLabels"]).unwrap_or_default();
    if let Ok(bytes) = serde_json::to_vec(&labels) {
        if read_file(&path, CATALOG_LIMIT, false).ok().as_deref() != Some(bytes.as_slice()) {
            let _ = atomic_write(&path, &bytes);
        }
    }
}

pub(super) fn candidate_rows(root: &Path, config: &Value, ids: Vec<String>) -> Vec<Value> {
    let labels = read_file(&root.join(ENDPOINT_LABELS), CATALOG_LIMIT, false)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|value| validated_endpoint_labels(&value))
        .unwrap_or_default();
    let inventory = load_bound(root, config).ok().flatten();
    let foreign = super::sources::load(root).unwrap_or_default();
    ids.into_iter().map(|id| {
        let imported = bez_import::sources::label(&foreign, &id);
        let explicit = labels.get(&id).map(String::as_str);
        let label = explicit
            .or_else(|| inventory.as_ref().filter(|bound| bound.is_bound(&id))
                .and_then(|bound| bound.catalog.route(&id)).map(|route| route.label.as_str()))
            .or(imported.as_deref());
        // The validated display-only map is explicit, so do not apply the
        // catalog/import name heuristic to a distinct one-word owner label.
        let label = if let Some(name) = explicit.filter(|name| *name != id.as_str()) {
            name.to_owned()
        } else {
            bez_platform::policy::server_name::server_name(&id, label)
        };
        json!({"id":id,"tag":id,"label":label,"eligible":true,"latencyMs":null,"speedMbps":null})
    }).collect()
}

pub(super) fn bind_profile(
    root: &Path,
    profile: &str,
    config: &Value,
    revision: Option<&str>,
) -> Result<()> {
    if !matches!(profile, "smart" | "all" | "ru" | "custom") {
        return Err("unsupported route catalog profile".into());
    }
    let mut all = bindings(root)?;
    if let Some(revision) = revision {
        if !revision_valid(revision) {
            return Err("invalid route catalog revision".into());
        }
        all.profiles.insert(
            profile.to_owned(),
            ProfileBinding {
                revision: revision.to_owned(),
                outbounds: fingerprints(config)?,
            },
        );
    } else {
        // A legacy server cannot attest to the metadata of this download.
        all.profiles.remove(profile);
    }
    atomic_write(&root.join(BINDINGS), &serde_json::to_vec(&all)?)?;
    Ok(())
}

/// None means no catalog was ever supplied. A present but unbound catalog
/// returns Some with no declared country, so callers cannot guess from tags.
pub(super) fn load_bound(root: &Path, config: &Value) -> Result<Option<BoundCatalog>> {
    let path = root.join(CATALOG);
    if !path.try_exists()? {
        return Ok(None);
    }
    let catalog = RouteCatalog::from_json(&read_file(&path, CATALOG_LIMIT, false)?)?;
    let bindings = bindings(root)?;
    let fingerprints = fingerprints(config)?;
    let bound_routes = catalog
        .routes
        .iter()
        .filter(|route| {
            let Some(fingerprint) = fingerprints.get(&route.id) else {
                return false;
            };
            bindings.profiles.values().any(|binding| {
                binding.revision == catalog.revision
                    && binding.outbounds.get(&route.id) == Some(fingerprint)
            })
        })
        .map(|route| route.id.clone())
        .collect();
    Ok(Some(BoundCatalog {
        catalog,
        bound_routes,
    }))
}

pub(super) fn status(root: &Path) -> Result<Value> {
    let config = optional_json(&root.join("config.json"), json!({}))?;
    let catalog = load_bound(root, &config)?;
    let measurements = super::egress::status(root)?;
    let current = fingerprints(&config)?;
    let observed = |tag: &str| -> Option<Value> {
        let row = measurements["routes"].get(tag)?.as_object()?;
        let route_matches = row
            .get("routeRevision")
            .and_then(Value::as_str)
            .is_some_and(|hash| current.get(tag).is_some_and(|value| value == hash));
        Some(json!({
            "ip":row.get("ip"),
            "country":row.get("country"),
            "checkedAtUnixMs":row.get("checkedAtUnixMs"),
            "fresh":row.get("fresh").and_then(Value::as_bool).unwrap_or(false) && route_matches,
            "scope":row.get("scope"),
        }))
    };
    let mut rows = Vec::new();
    if let Some(bound) = &catalog {
        for route in &bound.catalog.routes {
            let mut row = serde_json::to_value(route)?;
            row["bound"] = json!(bound.is_bound(&route.id));
            row["observed"] = observed(&route.id).unwrap_or(Value::Null);
            rows.push(row);
        }
    }
    // A measured external/system exit need not appear in the server inventory.
    // Preserve that distinction rather than inventing a VPS or expected IP.
    for tag in current.keys() {
        if rows.iter().any(|row| row["id"] == *tag) {
            continue;
        }
        let observation = observed(tag);
        if tag == "bez-system" || observation.is_some() {
            rows.push(
                json!({"id":tag,"label":if tag=="bez-system"{"Системный выход"}else{tag},
                "entry":null,"declared":null,"bound":false,"observed":observation}),
            );
        }
    }
    Ok(json!({
        "schema":1,
        "available":catalog.is_some(),
        "legacyFallback":catalog.is_none(),
        "revision":catalog.as_ref().map(|bound| &bound.catalog.revision),
        "routes":rows,
        "scope":"Declared TCP topology and measured TCP egress are separate; UDP and IPv6 are not verified here."
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn root() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "bez-route-catalog-{}-{}",
            std::process::id(),
            secure_token().unwrap()
        ));
        fs::create_dir(&path).unwrap();
        path
    }
    fn catalog() -> RouteCatalog {
        let mut value: RouteCatalog = serde_json::from_value(json!({
            "schema":1,"revision":"",
            "routes":[{"id":"custom-route","label":"Custom","transport":"hysteria2",
                "entry":{"address":"192.0.2.16","port":24444,"vpsId":"finland"},
                "declared":{"exitVpsId":"vpn2","exitCountry":"DE","expectedExitIpv4":["192.0.2.15"],
                    "expectedExitIpv6":[],"relay":true,"protocolScope":"tcp-primary"}}]
        }))
        .unwrap();
        value.revision = value.content_revision().unwrap();
        value
    }
    fn config() -> Value {
        json!({"outbounds":[{"tag":"custom-route","protocol":"hysteria2","settings":{"server":"192.0.2.16","port":24444}}],
            "routing":{"rules":[]}})
    }
    #[test]
    fn candidate_names_are_display_only_and_never_add_routes() {
        let root = root();
        sync_endpoint_labels(
            &root,
            &json!({"endpointLabels":{
                "fi-helsinki-relay":"🇫🇮 Finland Helsinki","unrelated":"Other","bad":"bad\nlabel"
            }}),
        );
        let ids = vec!["fi-helsinki-relay".into(), "unknown".into(), "bad".into()];
        let rows = candidate_rows(&root, &config(), ids.clone());
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["id"], "fi-helsinki-relay");
        assert_eq!(rows[0]["tag"], "fi-helsinki-relay");
        assert_eq!(rows[0]["label"], "🇫🇮 Finland Helsinki");
        assert_eq!(rows[1]["label"], "unknown");
        assert_eq!(rows[2]["label"], "bad");
        sync_endpoint_labels(&root, &json!({}));
        assert_eq!(
            candidate_rows(&root, &config(), ids)[0]["label"],
            "Финляндия · через реле, Хельсинки"
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn explicit_one_word_labels_keep_their_spelling_without_changing_candidates() {
        let root = root();
        let ids = vec![
            "de-direct".into(),
            "fi-helsinki-relay".into(),
            "de-grpc".into(),
        ];
        sync_endpoint_labels(
            &root,
            &json!({"endpointLabels":{
                "de-direct":"Home",
                "fi-helsinki-relay":"Helsinki",
                "de-grpc":"de-grpc",
                "unrelated":"Other"
            }}),
        );
        let rows = candidate_rows(&root, &config(), ids.clone());
        assert_eq!(rows.len(), ids.len());
        for (row, id) in rows.iter().zip(&ids) {
            assert_eq!(row["id"].as_str(), Some(id.as_str()));
            assert_eq!(row["tag"].as_str(), Some(id.as_str()));
        }
        assert_eq!(rows[0]["label"], "Home");
        assert_eq!(rows[1]["label"], "Helsinki");
        // A repeated identifier is not a user-facing name.
        assert_eq!(rows[2]["label"], "Германия · gRPC");
        sync_endpoint_labels(&root, &json!({}));
        let cleared = candidate_rows(&root, &config(), ids);
        assert_eq!(cleared[0]["label"], "Германия · прямой вход");
        assert_eq!(cleared[1]["label"], "Финляндия · через реле, Хельсинки");
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn route_catalog_http_parser_uses_final_response_headers() {
        let revision = "a".repeat(64);
        let wire=format!("HTTP/1.1 200 Connection established\r\n\r\nHTTP/2 200\r\nX-Bez-Route-Catalog-Revision: {revision}\r\nContent-Type: application/json\r\n\r\n{{\"outbounds\":[]}}");
        let (body, header) = decode_response(&wire).unwrap();
        assert_eq!(body["outbounds"], json!([]));
        assert_eq!(header.as_deref(), Some(revision.as_str()));
        assert!(
            decode_response("HTTP/2 200\r\nx-bez-route-catalog-revision: wrong\r\n\r\n{}").is_err()
        );
    }
    #[test]
    fn route_catalog_sync_is_independent_of_recommendation_revision() {
        let root = root();
        let data = catalog();
        let payload = json!({"bezRecommendations":{"revision":"unchanged"},"routeCatalog":data});
        assert!(sync_from_policy(&root, &payload, Some(&data.revision)).unwrap());
        assert!(!sync_from_policy(&root, &payload, Some(&data.revision)).unwrap());
        let present = load_bound(&root, &config()).unwrap().unwrap();
        assert_eq!(present.declared_country("custom-route"), None);
        assert!(sync_from_policy(&root, &payload, Some(&"b".repeat(64))).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn route_catalog_bindings_allow_rule_changes_but_reject_changed_outbounds() {
        let root = root();
        let data = catalog();
        sync_from_policy(&root, &json!({"routeCatalog":data}), Some(&data.revision)).unwrap();
        bind_profile(&root, "smart", &config(), Some(&data.revision)).unwrap();
        let bound = load_bound(&root, &config()).unwrap().unwrap();
        assert_eq!(bound.declared_country("custom-route"), Some("DE"));
        assert_eq!(bound.declared_country("us-hysteria2"), None);
        let mut rules_changed = config();
        rules_changed["routing"]["rules"] =
            json!([{"domain":["domain:claude.ai"],"outboundTag":"block"}]);
        assert_eq!(
            load_bound(&root, &rules_changed)
                .unwrap()
                .unwrap()
                .declared_country("custom-route"),
            Some("DE")
        );
        let mut changed = config();
        changed["outbounds"][0]["settings"]["port"] = json!(443);
        assert_eq!(
            load_bound(&root, &changed)
                .unwrap()
                .unwrap()
                .declared_country("custom-route"),
            None
        );
        let mut newer = data.clone();
        newer.routes[0].declared.exit_country = Some("FI".into());
        newer.revision = newer.content_revision().unwrap();
        sync_from_policy(&root, &json!({"routeCatalog":newer}), Some(&newer.revision)).unwrap();
        assert_eq!(
            load_bound(&root, &config())
                .unwrap()
                .unwrap()
                .declared_country("custom-route"),
            None
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn route_catalog_absence_and_invalid_content_are_distinct() {
        let root = root();
        assert!(load_bound(&root, &config()).unwrap().is_none());
        atomic_write(&root.join(CATALOG), b"broken").unwrap();
        assert!(load_bound(&root, &config()).is_err());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn route_catalog_same_exit_hint_requires_both_routes_to_be_bound() {
        let root = root();
        let mut data = catalog();
        let mut alternate = data.routes[0].clone();
        alternate.id = "alternate-route".into();
        alternate.entry.port = 443;
        alternate.entry.vps_id = Some("vpn2".into());
        alternate.declared.relay = None;
        data.routes[0].declared.relay = Some(false);
        data.routes.push(alternate);
        data.revision = data.content_revision().unwrap();
        let mut config = config();
        let mut alternate = config["outbounds"][0].clone();
        alternate["tag"] = json!("alternate-route");
        alternate["settings"]["port"] = json!(443);
        config["outbounds"].as_array_mut().unwrap().push(alternate);
        sync_from_policy(&root, &json!({"routeCatalog":data}), Some(&data.revision)).unwrap();
        bind_profile(&root, "smart", &config, Some(&data.revision)).unwrap();
        let bound = load_bound(&root, &config).unwrap().unwrap();
        assert!(bound.may_share_exit("custom-route", "alternate-route"));
        assert!(!bound.may_share_exit("custom-route", "not-in-catalog"));
        let history = json!({"runs":[{"configRevision":"v","network":{"key":"wifi","path":"lan"},"finishedAtUnixMs":1000,"results":[
            {"endpoint":"custom-route","reachable":true,"latencyMs":5},
            {"endpoint":"alternate-route","reachable":true,"latencyMs":300}]}]});
        let pick = |catalog: &BoundCatalog| {
            super::super::configuration::warm_pick(
                &history,
                "v",
                &json!({"key":"wifi","path":"lan"}),
                1100,
                &["custom-route".into(), "alternate-route".into()],
                &bez_core::route_choice::group_policy(&json!({}), "default", "auto").unwrap(),
                Some(catalog),
            )
        };
        assert_eq!(pick(&bound).as_deref(), Some("alternate-route"));
        config["outbounds"][1]["settings"]["port"] = json!(8443);
        let unbound = load_bound(&root, &config).unwrap().unwrap();
        assert_eq!(pick(&unbound).as_deref(), Some("custom-route"));
        assert!(!unbound.may_share_exit("custom-route", "alternate-route"));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn route_catalog_system_exit_is_local_and_never_invents_inventory() {
        let root = root();
        let config = json!({"outbounds":[{"tag":"bez-system","protocol":"freedom","settings":{}}],
            "routing":{"rules":[]}});
        atomic_write(
            &root.join("config.json"),
            &serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        let value = status(&root).unwrap();
        let row = value["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "bez-system")
            .unwrap();
        assert_eq!(row["label"], "Системный выход");
        assert!(row["entry"].is_null());
        assert!(row["declared"].is_null());
        assert!(row["observed"].is_null());
        let outbound = bez_platform::runtime_update::hash_bytes(
            &serde_json::to_vec(&config["outbounds"][0]).unwrap(),
        );
        atomic_write(&root.join("egress-observations.json"),&serde_json::to_vec(&json!({"schema":1,"routes":{
            "bez-system":{"ip":"198.51.100.8","country":"US","checkedAtUnixMs":0,
                "configRevision":"old","networkKey":"old","routeRevision":outbound,"source":"test"}
        }})).unwrap()).unwrap();
        let value = status(&root).unwrap();
        let row = value["routes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "bez-system")
            .unwrap();
        assert_eq!(row["observed"]["ip"], "198.51.100.8");
        assert_eq!(row["observed"]["country"], "US");
        assert_eq!(row["observed"]["fresh"], false);
        assert!(row["declared"].is_null());
        fs::remove_dir_all(root).unwrap();
    }
}
