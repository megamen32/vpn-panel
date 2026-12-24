use super::*;
use bez_platform::policy::{exit_country as country, site_rules as sites};

mod groups;

// Match the installer receipt bound for binary engine assets. JSON and other
// desktop state continue to use the separate 8 MiB MAX_FILE limit.
const MAX_GEO_ASSET: u64 = 256 * 1024 * 1024;
const GEO_ASSET_PATHS: [(&str, &str); 2] = [
    ("geoip.dat", "bin/geoip.dat"),
    ("geosite.dat", "bin/geosite.dat"),
];

fn profile_saved_paths(assets: &BTreeMap<String, Vec<u8>>) -> Vec<&'static str> {
    let mut names = vec!["config-base.json", "config.json", "state"];
    for (name, path) in GEO_ASSET_PATHS {
        if assets.contains_key(name) {
            names.push(path);
        }
    }
    names
}

fn saved_file_limit(name: &str) -> u64 {
    if GEO_ASSET_PATHS.iter().any(|(_, path)| *path == name) {
        MAX_GEO_ASSET
    } else {
        MAX_FILE
    }
}

fn read_geo_asset(path: &Path) -> Result<Vec<u8>> {
    let bytes = read_file(path, MAX_GEO_ASSET, true)?;
    if bytes.is_empty() {
        return Err("empty geo asset".into());
    }
    Ok(bytes)
}

fn decode_country(config: &Value) -> Result<country::ExitPolicyInput> {
    Ok(country::ExitPolicyInput {
        outbounds: serde_json::from_value(config["outbounds"].clone())?,
        balancers: serde_json::from_value(config["routing"]["balancers"].clone())?,
        rules: config["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| country::ExitRoutingRuleInput {
                balancer_tag: r["balancerTag"].as_str().map(str::to_owned),
                inbound_tag: if r.get("inboundTag").is_some() {
                    Some("scoped".into())
                } else {
                    None
                },
            })
            .collect(),
    })
}
fn site_config(root: &Path, config: &Value) -> Result<sites::SiteRoutingConfig> {
    let outbounds = config["outbounds"]
        .as_array()
        .ok_or("missing outbounds")?
        .iter()
        .filter_map(|o| {
            let tag = o["tag"].as_str()?.to_owned();
            let protocol = match o["protocol"].as_str() {
                Some("vless") => sites::SiteOutboundProtocol::Vless,
                Some("hysteria") => sites::SiteOutboundProtocol::Hysteria,
                Some("hysteria2") => sites::SiteOutboundProtocol::Hysteria2,
                other if bez_domain::is_server_protocol(other) => {
                    sites::SiteOutboundProtocol::OtherServer
                }
                _ => sites::SiteOutboundProtocol::Other,
            };
            Some(sites::SiteOutboundInput { tag, protocol })
        })
        .collect();
    let balancers = config["routing"]["balancers"]
        .as_array()
        .ok_or("missing balancers")?
        .iter()
        .map(|b| {
            Ok(sites::SiteBalancerInput {
                tag: b["tag"].as_str().ok_or("invalid balancer")?.into(),
                selector: serde_json::from_value(b["selector"].clone())?,
                fallback_tag: b["fallbackTag"].as_str().map(str::to_owned),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let catalog = super::route_catalog::load_bound(root, config)?;
    let countries = candidates(config)
        .into_iter()
        .filter_map(|tag| {
            let value = if let Some(catalog) = &catalog {
                catalog.declared_country(&tag)?.to_ascii_lowercase()
            } else {
                // Compatibility for servers that have never supplied a catalog.
                serde_json::to_value(country::known_exit_country(&tag)?)
                    .ok()?
                    .as_str()?
                    .to_owned()
            };
            let parsed: sites::SiteCountry = serde_json::from_value(json!(value)).ok()?;
            Some((tag, parsed))
        })
        .collect();
    Ok(sites::SiteRoutingConfig {
        outbounds,
        balancers,
        countries,
    })
}
pub(super) fn merged_site_policy(root: &Path) -> Result<sites::SitePolicy> {
    groups::effective(root, None)
}
pub(super) fn recommended_site_policy(root: &Path) -> Result<sites::SitePolicy> {
    groups::recommended(root, None)
}
pub(super) fn historical_site_groups(root: &Path) -> Result<Value> {
    groups::historical(root)
}
fn custom_domains(policy: &Value, key: &str) -> Result<Vec<String>> {
    let values = policy[key].as_array().cloned().unwrap_or_default();
    let mut output = Vec::new();
    for v in values {
        let raw = v
            .as_str()
            .ok_or("custom domains must be strings")?
            .trim()
            .to_lowercase();
        let exact = raw.starts_with('=');
        let host = raw.trim_start_matches('=').trim_matches('.');
        let host = sites::site_host(host)?;
        let value = format!(
            "{}{}",
            if exact { "full:" } else { "domain:" },
            host.as_str()
        );
        if !output.contains(&value) {
            output.push(value);
        }
    }
    Ok(output)
}
pub(super) fn materialize(
    root: &Path,
    base: &Value,
    profile: &str,
    endpoint: &str,
) -> Result<Value> {
    let d = DesktopSnapshot::read(root)?;
    let mut config = base.clone();
    if !config["inbounds"].is_array()
        || !config["outbounds"].is_array()
        || !config["routing"]["rules"].is_array()
        || !config["routing"]["balancers"].is_array()
    {
        return Err("incomplete Xray base configuration".into());
    }
    for inbound in config["inbounds"]
        .as_array_mut()
        .ok_or("invalid inbounds")?
    {
        match inbound["protocol"].as_str() {
            Some("http") => inbound["port"] = json!(d.http_port),
            Some("socks") => inbound["port"] = json!(d.socks_port),
            _ => {}
        }
    }
    let policy: country::ExitCountrySettings =
        serde_json::from_value(optional_json(&root.join("exit-country.json"), json!({}))?)?;
    let country_input = decode_country(&config)?;
    let constrained = country::apply_main_country(
        &country_input,
        country::stored_main_country(&policy, profile),
    )?;
    for b in config["routing"]["balancers"]
        .as_array_mut()
        .ok_or("invalid balancers")?
    {
        if let Some(changed) = constrained
            .balancers
            .iter()
            .find(|x| Some(x.tag.as_str()) == b["tag"].as_str())
        {
            b["selector"] = json!(changed.selector);
            b["fallbackTag"] = json!(changed.fallback_tag);
        }
    }
    let all = candidates(&config);
    if !matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced")
        && !all.contains(&endpoint.into())
    {
        return Err("unknown endpoint".into());
    }
    if config["observatory"].is_object() {
        config["observatory"]["subjectSelector"] = json!([]);
    }
    // Disabling Xray's observer is safe only while Bez preserves the last known
    // fallback or manually selected endpoint. Background measurements are separate.
    config["api"] = json!({"tag":"bez-api","services":["RoutingService"]});
    let main = if config["routing"]["balancers"]
        .as_array()
        .ok_or("invalid balancers")?
        .iter()
        .any(|b| b["tag"] == "bez-de")
    {
        "bez-de"
    } else {
        "bez-all"
    };
    let defaults = groups::recommended(root, Some(base))?;
    let defaults = groups::routing_defaults(root, base, &defaults)?;
    let effective = groups::effective(root, Some(base))?;
    let managed = groups::materialized_policy(root, &defaults, &effective)?;
    let input = site_config(root, &config)?;
    let subscription = site_config(root, base)?;
    let overlay = sites::site_materialize(&input, &managed, main, Some(&subscription))?;
    let routed = groups::retarget_source(&config, &defaults, &effective, main);
    let mut group_overlay = overlay
        .overlay
        .iter()
        .map(serde_json::to_value)
        .collect::<std::result::Result<Vec<_>, _>>()?;
    groups::preserve_exact_selectors(&mut group_overlay, base, &defaults, &effective);
    let existing = config["routing"]["balancers"]
        .as_array()
        .ok_or("invalid balancers")?
        .clone();
    config["routing"]["balancers"] = json!(overlay
        .balancers
        .iter()
        .map(|b| {
            let mut v = existing
                .iter()
                .find(|old| old["tag"] == b.tag)
                .cloned()
                .unwrap_or_else(|| json!({"tag":b.tag,"strategy":{"type":"leastPing"}}));
            v["selector"] = json!(b.selector);
            v["fallbackTag"] = json!(b.fallback_tag);
            v
        })
        .collect::<Vec<_>>());
    let infrastructure = bez_platform::adapters::infrastructure::load_infrastructure()?;
    let mut rules = vec![
        json!({"ruleTag":"bez-api","type":"field","inboundTag":["bez-api"],"outboundTag":"bez-api"}),
    ];
    if !infrastructure.routing.control_direct_cidrs.is_empty() {
        rules.push(json!({"ruleTag":"bez-control-direct","type":"field",
            "ip":infrastructure.routing.control_direct_cidrs,"outboundTag":"direct"}));
    }
    if profile == "custom" {
        let policy = optional_json(
            &root.join("custom-policy.json"),
            json!({"block":[],"direct":[],"proxy":[]}),
        )?;
        for key in ["block", "direct", "proxy"] {
            let domains = custom_domains(&policy, key)?;
            if domains.is_empty() {
                continue;
            }
            let mut r =
                json!({"type":"field","ruleTag":format!("bez-custom-{key}"),"domain":domains});
            if key == "proxy" {
                r["balancerTag"] = json!(main);
            } else if key == "block" {
                let target = config["outbounds"]
                    .as_array()
                    .ok_or("outbounds missing")?
                    .iter()
                    .find(|o| o["protocol"] == "blackhole")
                    .and_then(|o| o["tag"].as_str())
                    .unwrap_or("bez-block")
                    .to_owned();
                if target == "bez-block"
                    && !config["outbounds"]
                        .as_array()
                        .ok_or("outbounds")?
                        .iter()
                        .any(|o| o["tag"] == target)
                {
                    config["outbounds"]
                        .as_array_mut()
                        .ok_or("outbounds")?
                        .push(json!({"tag":target,"protocol":"blackhole"}));
                }
                r["outboundTag"] = json!(target);
            } else {
                r["outboundTag"] = json!("direct");
            }
            rules.push(r);
        }
    }
    // Keep source block/private/control rules that preceded the first proxy
    // scope in their original priority. Explicit custom block/direct rules also
    // precede group fallbacks, including when a group is disabled or removed.
    let source_rules = routed["routing"]["rules"]
        .as_array()
        .ok_or("invalid rules")?;
    let protected_end = source_rules
        .iter()
        .position(|rule| rule["balancerTag"].is_string())
        .unwrap_or(0);
    let mut protected = Vec::new();
    for (index, rule) in source_rules.iter().enumerate().take(protected_end) {
        if matches!(
            rule["outboundTag"].as_str(),
            Some("direct" | "block" | "bez-block")
        ) && rule["ruleTag"] != "bez-control-direct"
            && rule.get("inboundTag").is_none()
        {
            protected.push(index);
            rules.push(rule.clone());
        }
    }
    rules.extend(group_overlay);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let heals = optional_json(&root.join("heal-rules.json"), json!({"rules":[]}))?;
    for rule in heals["rules"].as_array().into_iter().flatten() {
        if heals["enabled"] != false
            && rule["route"] == "proxy"
            && rule["expiresAt"].as_u64().unwrap_or(0) > now
        {
            let host = sites::site_host(rule["host"].as_str().ok_or("invalid heal host")?)?;
            rules.push(json!({"ruleTag":format!("bez-heal-{}",host.as_str()),"type":"field","domain":[format!("full:{}",host.as_str())],"balancerTag":main}));
        }
    }
    for (index, r) in source_rules.iter().enumerate() {
        if protected.contains(&index) {
            continue;
        }
        let tag = r["ruleTag"].as_str().unwrap_or("");
        if matches!(tag, "bez-api" | "bez-control-direct" | "bez-dns-no-host")
            || [
                "bez-canary-",
                "bez-site-",
                "bez-user-",
                "bez-group-overlay-",
                "bez-custom-",
                "bez-heal-",
            ]
            .iter()
            .any(|prefix| tag.starts_with(prefix))
        {
            continue;
        }
        rules.push(r.clone());
    }
    if !matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced") {
        for r in &mut rules {
            if r.as_object_mut()
                .ok_or("invalid routing rule")?
                .remove("balancerTag")
                .is_some()
            {
                r["outboundTag"] = json!(endpoint);
            }
        }
    }
    let inbounds = config["inbounds"]
        .as_array_mut()
        .ok_or("invalid inbounds")?;
    inbounds.retain(|i| {
        let tag = i["tag"].as_str().unwrap_or("");
        tag != "bez-api" && !tag.starts_with("bez-canary-") && !tag.starts_with("bez-dns-")
    });
    inbounds.push(json!({"tag":"bez-api","listen":"127.0.0.1","port":28111,"protocol":"dokodemo-door","settings":{"address":"127.0.0.1"}}));
    for (proto, port, dest) in [("http", 28112, 80), ("tls", 28113, 443)] {
        inbounds.push(json!({"tag":format!("bez-dns-{proto}"),"listen":"127.0.0.1","port":port,"protocol":"dokodemo-door",
            "settings":{"address":"192.0.2.1","port":dest,"network":"tcp"},"sniffing":{"enabled":true,"destOverride":[proto]}}));
    }
    let mut checks = Vec::new();
    if matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced") {
        for r in &rules {
            if let Some(tag) = r["balancerTag"].as_str() {
                let row = (format!("bez-canary-{tag}"), "balancerTag", tag.to_string());
                if !checks.contains(&row) {
                    checks.push(row);
                }
            }
        }
    }
    checks.extend(
        all.into_iter()
            .map(|tag| (format!("bez-canary-node-{tag}"), "outboundTag", tag)),
    );
    let mut listeners = Vec::new();
    let mut check_rules = Vec::new();
    for (tag, field, target) in checks {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listeners.push(listener);
        inbounds.push(json!({"tag":tag,"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"auth":"noauth"}}));
        let mut r = json!({"ruleTag":tag,"type":"field","inboundTag":[tag]});
        r[field] = json!(target);
        check_rules.push(r);
    }
    rules.splice(2..2, check_rules);
    if config["outbounds"]
        .as_array()
        .ok_or("outbounds")?
        .iter()
        .any(|o| o["tag"] == "block")
    {
        rules.insert(2,json!({"ruleTag":"bez-dns-no-host","type":"field","inboundTag":["bez-dns-http","bez-dns-tls"],"ip":["192.0.2.1/32"],"outboundTag":"block"}));
    }
    config["routing"]["rules"] = json!(rules);
    let system_groups = effective
        .groups
        .iter()
        .filter(|group| {
            group.enabled
                && group
                    .selection
                    .as_ref()
                    .is_some_and(|selection| selection.allow_system)
                && matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced")
        })
        .map(sites::site_group_tag)
        .collect::<std::collections::BTreeSet<_>>();
    let system_port = if system_groups.is_empty() {
        None
    } else {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        listeners.push(listener);
        Some(port)
    };
    bez_platform::policy::system_route::materialize(&mut config, &system_groups, system_port)?;
    super::egress::materialize_guards(&mut config, &effective)?;
    Ok(config)
}
pub(super) fn validate_config(root: &Path, value: &Value) -> Result<()> {
    platform_required()?;
    let stage = root.join(format!(".native-validate-{}.json", secure_token()?));
    atomic_write(&stage, &serde_json::to_vec(value)?)?;
    let r = checked(
        &engine_binary(root),
        &[
            "run",
            "-test",
            "-config",
            stage.to_str().ok_or("invalid config path")?,
        ],
        None,
        10,
    );
    remove_if_exists(&stage)?;
    r.map(|_| ())
}
pub(super) struct SavedFiles {
    root: PathBuf,
    backup: PathBuf,
    files: BTreeMap<String, Option<Vec<u8>>>,
    was_loaded: bool,
}
impl SavedFiles {
    pub(super) fn is_running(&self) -> bool {
        self.was_loaded
    }
    pub(super) fn take(root: &Path, names: &[&str]) -> Result<Self> {
        Self::capture(root, names, loaded()?)
    }
    fn capture(root: &Path, names: &[&str], was_loaded: bool) -> Result<Self> {
        let backup = root.join(format!(".native-rollback-{}", secure_token()?));
        fs::create_dir(&backup)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&backup, fs::Permissions::from_mode(0o700))?;
        }
        let mut files = BTreeMap::new();
        for name in names {
            let path = root.join(name);
            let data = if path.exists() {
                Some(read_file(&path, saved_file_limit(name), false)?)
            } else {
                None
            };
            if let Some(bytes) = &data {
                let copy = backup.join(name);
                fs::create_dir_all(copy.parent().ok_or("backup parent missing")?)?;
                atomic_write(&copy, bytes)?;
            }
            files.insert(name.to_string(), data);
        }
        Ok(Self {
            root: root.into(),
            backup,
            files,
            was_loaded,
        })
    }
    pub(super) fn finish(self, result: Result<String>) -> Result<String> {
        self.finish_with(result, || Ok(()))
    }
    fn finish_with(
        self,
        result: Result<String>,
        after_restore: impl FnOnce() -> Result<()>,
    ) -> Result<String> {
        match result {
            Ok(v) => {
                fs::remove_dir_all(self.backup)?;
                Ok(v)
            }
            Err(error) => {
                let restore = (|| -> Result<()> {
                    let config_changed = self.files.get("config.json").is_some_and(|before| {
                        let current =
                            read_file(&self.root.join("config.json"), MAX_FILE, false).ok();
                        *before != current
                    });
                    for (name, data) in &self.files {
                        if let Some(bytes) = data {
                            atomic_write(&self.root.join(name), bytes)?;
                        } else {
                            remove_if_exists(&self.root.join(name))?;
                        }
                    }
                    if self.was_loaded && config_changed {
                        restart_daemon(&self.root)?;
                    }
                    after_restore()?;
                    Ok(())
                })();
                if let Err(restore) = restore {
                    return Err(format!(
                        "{error}; rollback failed: {restore}; backup retained at {}",
                        self.backup.display()
                    )
                    .into());
                }
                fs::remove_dir_all(self.backup)?;
                Err(format!("{error}; previous state restored").into())
            }
        }
    }
}

const HEAL_TRANSACTION: &str = "heal-transaction.json";
const HEAL_FILES: [&str; 2] = ["config.json", "heal-rules.json"];

#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct HealFileRecord {
    present: bool,
    versions: usize,
}
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HealJournal {
    schema: String,
    backup: String,
    restored: bool,
    files: BTreeMap<String, HealFileRecord>,
}

/// Durable owner of the narrow config/receipt transaction. Only values recorded
/// before our own write are eligible for restoration after an interrupted host.
pub(super) struct HealTransaction {
    root: PathBuf,
    backup: PathBuf,
    journal: HealJournal,
}
impl HealTransaction {
    pub(super) fn begin(root: &Path) -> Result<Self> {
        Self::publish(SavedFiles::take(root, &HEAL_FILES)?)
    }
    fn publish(saved: SavedFiles) -> Result<Self> {
        if fs::symlink_metadata(saved.root.join(HEAL_TRANSACTION)).is_ok() {
            return Err("an interrupted heal transaction must be recovered first".into());
        }
        let journal = HealJournal {
            schema: "bez.heal.transaction.v1".into(),
            backup: saved
                .backup
                .file_name()
                .and_then(|v| v.to_str())
                .ok_or("invalid heal backup name")?
                .into(),
            restored: false,
            files: saved
                .files
                .iter()
                .map(|(name, data)| {
                    (
                        name.clone(),
                        HealFileRecord {
                            present: data.is_some(),
                            versions: 0,
                        },
                    )
                })
                .collect(),
        };
        let transaction = Self {
            root: saved.root,
            backup: saved.backup,
            journal,
        };
        transaction.save()?;
        Ok(transaction)
    }
    fn save(&self) -> Result<()> {
        atomic_write(
            &self.root.join(HEAL_TRANSACTION),
            &serde_json::to_vec(&self.journal)?,
        )
    }
    fn load(root: &Path) -> Result<Option<Self>> {
        let path = root.join(HEAL_TRANSACTION);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error.into()),
            Ok(_) => {}
        }
        let journal: HealJournal = serde_json::from_slice(&read_file(&path, 65_536, true)?)?;
        let suffix = journal
            .backup
            .strip_prefix(".native-rollback-")
            .ok_or("invalid heal journal backup")?;
        if journal.schema != "bez.heal.transaction.v1"
            || suffix.is_empty()
            || suffix.len() > 128
            || !suffix.bytes().all(|b| b.is_ascii_hexdigit())
            || journal.files.len() != HEAL_FILES.len()
            || HEAL_FILES
                .iter()
                .any(|name| !journal.files.contains_key(*name))
            || journal.files.values().any(|record| record.versions > 4)
        {
            return Err("invalid heal transaction journal".into());
        }
        let backup = root.join(&journal.backup);
        let meta = fs::symlink_metadata(&backup)?;
        if !meta.is_dir() || meta.file_type().is_symlink() {
            return Err("unsafe heal transaction backup".into());
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if meta.uid() != uid() || meta.mode() & 0o077 != 0 {
                return Err("unsafe heal transaction backup permissions".into());
            }
        }
        Ok(Some(Self {
            root: root.into(),
            backup,
            journal,
        }))
    }
    fn before(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let record = self
            .journal
            .files
            .get(name)
            .ok_or("untracked heal transaction file")?;
        if record.present {
            Ok(Some(read_file(&self.backup.join(name), MAX_FILE, true)?))
        } else {
            Ok(None)
        }
    }
    fn current(&self, name: &str) -> Result<Option<Vec<u8>>> {
        let path = self.root.join(name);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
            Ok(_) => read_file(&path, MAX_FILE, false).map(Some),
        }
    }
    fn candidate(&self, name: &str, index: usize) -> PathBuf {
        self.backup.join(format!("{name}.candidate-{index}"))
    }
    fn owns(&self, name: &str, value: &Option<Vec<u8>>) -> Result<bool> {
        if *value == self.before(name)? {
            return Ok(true);
        }
        let Some(bytes) = value else {
            return Ok(false);
        };
        let record = self
            .journal
            .files
            .get(name)
            .ok_or("untracked heal transaction file")?;
        for index in 0..record.versions {
            if *bytes == read_file(&self.candidate(name, index), MAX_FILE, true)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) fn write_file(&mut self, name: &str, bytes: &[u8]) -> Result<()> {
        self.verify_owner()?;
        if bytes.len() as u64 > MAX_FILE || !HEAL_FILES.contains(&name) {
            return Err("invalid heal transaction write".into());
        }
        let current = self.current(name)?;
        if !self.owns(name, &current)? {
            return Err("heal transaction state changed; newer state preserved".into());
        }
        if !self.owns(name, &Some(bytes.to_vec()))? {
            let index = self
                .journal
                .files
                .get(name)
                .ok_or("untracked heal file")?
                .versions;
            if index >= 4 {
                return Err("heal transaction version limit exceeded".into());
            }
            atomic_write(&self.candidate(name, index), bytes)?;
            self.journal
                .files
                .get_mut(name)
                .ok_or("untracked heal file")?
                .versions += 1;
            // Publish expected bytes before the target write. A crash at either
            // side leaves the current value in the known ownership set.
            self.save()?;
        }
        atomic_write(&self.root.join(name), bytes)
    }
    fn restore_files(&mut self) -> Result<()> {
        self.verify_owner()?;
        let mut previous = BTreeMap::new();
        // Compare every file before changing any; divergent newer data survives.
        for name in HEAL_FILES {
            if !self.owns(name, &self.current(name)?)? {
                return Err("heal rollback state changed; newer state preserved".into());
            }
            previous.insert(name, self.before(name)?);
        }
        for (name, data) in previous {
            if self.current(name)? == data {
                continue;
            }
            if let Some(bytes) = data {
                atomic_write(&self.root.join(name), &bytes)?;
            } else {
                remove_if_exists(&self.root.join(name))?;
            }
        }
        for name in HEAL_FILES {
            if self.current(name)? != self.before(name)? {
                return Err("heal rollback readback mismatch".into());
            }
        }
        self.journal.restored = true;
        self.save()
    }
    fn verify_owner(&self) -> Result<()> {
        let observed: HealJournal =
            serde_json::from_slice(&read_file(&self.root.join(HEAL_TRANSACTION), 65_536, true)?)?;
        if observed != self.journal {
            return Err("heal transaction owner changed; newer journal preserved".into());
        }
        Ok(())
    }
    fn commit_with(&mut self, retire: impl FnOnce(&Path) -> Result<bool>) -> Result<()> {
        self.verify_owner()?;
        for name in HEAL_FILES {
            if !self.owns(name, &self.current(name)?)? {
                return Err("heal commit state changed; newer state preserved".into());
            }
        }
        // Unlink is the commit point. Failed retirement retains both the live
        // handle and journal for rollback; cleanup after it cannot undo success.
        let durable = retire(&self.root.join(HEAL_TRANSACTION))?;
        if durable {
            let _ = fs::remove_dir_all(&self.backup);
        }
        Ok(())
    }
    pub(super) fn commit(&mut self) -> Result<()> {
        let root = self.root.clone();
        self.commit_with(|journal| {
            fs::remove_file(journal)?;
            // If directory sync is unavailable, keep the backup: an old journal
            // could reappear after a crash and must still be recoverable.
            Ok(File::open(&root).and_then(|file| file.sync_all()).is_ok())
        })
    }
    fn restore_with(
        mut self,
        stopped: bool,
        reconcile: impl FnOnce(&mut Self) -> Result<()>,
    ) -> Result<()> {
        self.restore_files()?;
        if stopped {
            // Keep the journal for later reconciliation. STOP cleanup restores
            // only owned files and never calls any network-start/restart effect.
            return Ok(());
        }
        reconcile(&mut self)?;
        self.commit()
    }
    pub(super) fn rollback(self) -> Result<()> {
        self.restore_with(check_stop().is_err(), |transaction| {
            let root = transaction.root.clone();
            refresh_routes_inner(&root, Some(transaction)).map(|_| ())
        })
    }
}

pub(super) fn heal_transaction_pending(root: &Path) -> bool {
    fs::symlink_metadata(root.join(HEAL_TRANSACTION)).is_ok()
}
pub(super) fn recover_heal_transaction(root: &Path, allow_network: bool) -> Result<()> {
    let Some(transaction) = HealTransaction::load(root)? else {
        return Ok(());
    };
    let stopped = !allow_network || check_stop().is_err();
    if stopped && transaction.journal.restored {
        return Ok(());
    }
    transaction.restore_with(stopped, |transaction| {
        let root = transaction.root.clone();
        refresh_routes_inner(&root, Some(transaction)).map(|_| ())
    })
}

pub(super) fn write_heal_policy_transaction(
    root: &Path,
    next: &Value,
    transaction: &mut HealTransaction,
) -> Result<String> {
    transaction.write_file("heal-rules.json", &serde_json::to_vec(next)?)?;
    refresh_routes_inner(root, Some(transaction))?;
    if optional_json(&root.join("heal-rules.json"), Value::Null)? != *next {
        return Err("repair policy readback mismatch".into());
    }
    Ok("bez: правила восстановления сохранены\n".into())
}

pub(super) fn write_heal_policy(root: &Path, next: &Value) -> Result<String> {
    let saved = SavedFiles::take(root, &["heal-rules.json", "config.json"])?;
    let action = (|| -> Result<String> {
        atomic_write(&root.join("heal-rules.json"), &serde_json::to_vec(next)?)?;
        refresh_routes(root)?;
        let observed = optional_json(&root.join("heal-rules.json"), Value::Null)?;
        if observed != *next {
            return Err("repair policy readback mismatch".into());
        }
        Ok("bez: правила восстановления сохранены\n".into())
    })();
    saved.finish(action)
}
pub(super) fn change_endpoint(root: &Path, endpoint: &str) -> Result<String> {
    let previous = text(&root.join("endpoint"))?.trim().to_string();
    if endpoint == previous {
        return Ok(format!("bez: endpoint selection is {endpoint}\n"));
    }
    let base = base_config(root)?;
    if !matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced")
        && !candidates(&base).contains(&endpoint.to_string())
    {
        return Err("unknown endpoint; run bez endpoint list".into());
    }
    if matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced")
        && matches!(
            previous.as_str(),
            "auto" | "auto-maxspeed" | "auto-balanced"
        )
    {
        atomic_write(&root.join("endpoint"), format!("{endpoint}\n").as_bytes())?;
        let mut settings = optional_json(&root.join("auto-heal.json"), json!({}))?;
        settings["backgroundEnabled"] = json!(true);
        atomic_write(
            &root.join("auto-heal.json"),
            &serde_json::to_vec(&settings)?,
        )?;
        return Ok(format!("bez: endpoint selection is {endpoint}\n"));
    }
    let profile = DesktopSnapshot::read(root)?.profile;
    let config = materialize(root, &base, &profile, endpoint)?;
    validate_config(root, &config)?;
    let saved = SavedFiles::take(root, &["config.json", "endpoint", "auto-heal.json"])?;
    let running = saved.was_loaded;
    let action = (|| -> Result<String> {
        check_stop()?;
        atomic_write(&root.join("config.json"), &serde_json::to_vec(&config)?)?;
        atomic_write(&root.join("endpoint"), format!("{endpoint}\n").as_bytes())?;
        if running {
            restart_daemon(root)?;
            check_traffic(root)?;
        }
        if matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced") {
            let mut settings = optional_json(&root.join("auto-heal.json"), json!({}))?;
            settings["backgroundEnabled"] = json!(true);
            atomic_write(
                &root.join("auto-heal.json"),
                &serde_json::to_vec(&settings)?,
            )?;
        }
        if text(&root.join("endpoint"))?.trim() != endpoint {
            return Err("endpoint readback failed".into());
        }
        Ok(format!("bez: endpoint selection is {endpoint}\n"))
    })();
    saved.finish(action)
}
pub(super) fn download_profile(root: &Path, profile: &str) -> Result<Value> {
    let conf = client_configuration()?;
    let url = format!(
        "{}/api/user/client-xray-config?mode={profile}",
        conf.base_url.trim_end_matches('/')
    );
    let auth = format!(
        "header = \"Authorization: Bearer {}\"\n",
        conf.config_token.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let response = checked(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--config",
            "-",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--fail",
            "--silent",
            "--show-error",
            "--include",
            "--connect-timeout",
            "8",
            "--max-time",
            "25",
            "--max-filesize",
            "8388608",
            &url,
        ],
        Some(auth.as_bytes()),
        28,
    )?;
    let (value, revision) = super::route_catalog::decode_response(&response)?;
    if !value.is_object() {
        return Err("profile response must be an object".into());
    }
    super::route_catalog::bind_profile(root, profile, &value, revision.as_deref())?;
    Ok(value)
}
fn download_geo_assets(root: &Path) -> Result<BTreeMap<String, Vec<u8>>> {
    let conf = client_configuration()?;
    let auth = format!(
        "header = \"Authorization: Bearer {}\"\n",
        conf.config_token.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let stage = root.join(format!(".native-geo-{}", secure_token()?));
    fs::create_dir(&stage)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700))?;
    }
    let result = (|| -> Result<BTreeMap<String, Vec<u8>>> {
        let mut files = BTreeMap::new();
        let maximum = MAX_GEO_ASSET.to_string();
        for (name, _) in GEO_ASSET_PATHS {
            let path = stage.join(name);
            atomic_write(&path, b"")?;
            let url = format!(
                "{}/api/user/client-geo/{name}",
                conf.base_url.trim_end_matches('/')
            );
            checked(
                Path::new("/usr/bin/curl"),
                &[
                    "-q",
                    "--config",
                    "-",
                    "--proto",
                    "=https",
                    "--fail",
                    "--silent",
                    "--show-error",
                    "--connect-timeout",
                    "8",
                    "--max-time",
                    "30",
                    "--max-filesize",
                    &maximum,
                    "--output",
                    path.to_str().ok_or("invalid asset path")?,
                    &url,
                ],
                Some(auth.as_bytes()),
                33,
            )?;
            files.insert(name.into(), read_geo_asset(&path)?);
        }
        Ok(files)
    })();
    let _ = fs::remove_dir_all(stage);
    result
}
fn cache_path(root: &Path, profile: &str) -> Result<PathBuf> {
    let conf = client_configuration()?;
    let key = bez_platform::runtime_update::hash_bytes(
        format!("{}\n{}\n", conf.base_url, conf.config_token).as_bytes(),
    );
    Ok(root.join(format!("profile-cache-{key}-{profile}.json")))
}
pub(super) fn change_profile(root: &Path, name: &str, offline: bool) -> Result<String> {
    let profile = if name == "full" {
        "all"
    } else if name == "except-ru" {
        "ru"
    } else {
        name
    };
    if !matches!(profile, "smart" | "all" | "ru" | "custom") {
        return Err("unknown routing profile".into());
    }
    let request = if profile == "custom" {
        "smart"
    } else {
        profile
    };
    let account = !super::sources::without_panel(root)?;
    let cache = if account {
        cache_path(root, request)?
    } else {
        root.join(format!("profile-cache-own-{request}.json"))
    };
    let base = if !account {
        bez_import::sources::own_base(request)
    } else if offline {
        let bundled = root.join(format!("config-{request}.json"));
        let path = if bundled.exists() {
            bundled
        } else {
            cache.clone()
        };
        let value = serde_json::from_slice(&read_file(&path, MAX_FILE, false)?)?;
        validate_config(root, &value)?;
        value
    } else {
        match download_profile(root, request) {
            Ok(v) => v,
            Err(e) => {
                if cache.exists() {
                    let cached = serde_json::from_slice(&read_file(&cache, MAX_FILE, false)?)?;
                    if profile != "ru" && validate_config(root, &cached).is_ok() {
                        return Err("confirmation_required:profile-cache".into());
                    }
                }
                return Err(e);
            }
        }
    };
    let assets = if profile == "ru" && !offline && account {
        download_geo_assets(root)?
    } else {
        BTreeMap::new()
    };
    if profile == "ru"
        && (offline || !account)
        && (!root.join("bin/geoip.dat").exists() || !root.join("bin/geosite.dat").exists())
    {
        return Err("Except RU requires installed verified geo assets".into());
    }
    let endpoint = text(&root.join("endpoint"))?.trim().to_string();
    let mixed = super::sources::mixed(root, &base)?;
    let config = materialize(root, &mixed, profile, &endpoint)?;
    let saved = SavedFiles::take(root, &profile_saved_paths(&assets))?;
    let running = saved.was_loaded;
    let action = (|| -> Result<String> {
        check_stop()?;
        for (name, bytes) in &assets {
            atomic_write(&root.join("bin").join(name), bytes)?;
        }
        validate_config(root, &config)?;
        atomic_write(&root.join("config-base.json"), &serde_json::to_vec(&base)?)?;
        atomic_write(&root.join("config.json"), &serde_json::to_vec(&config)?)?;
        atomic_write(&root.join("state"), format!("mode={profile}\n").as_bytes())?;
        if running {
            restart_daemon(root)?;
        }
        if DesktopSnapshot::read(root)?.profile != profile {
            return Err("profile readback failed".into());
        }
        atomic_write(&cache, &serde_json::to_vec(&base)?)?;
        Ok(format!("Профиль маршрутизации: {profile}\n"))
    })();
    saved.finish(action)
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct DnsScope {
    global: bool,
    services: Vec<String>,
}
fn dns_scope(root: &Path) -> Result<Option<DnsScope>> {
    if !Path::new(SUPPORT).join("smart-dns-network.plist").exists() {
        return Ok(None);
    }
    let payload = network_payload(root)?;
    let mut services = payload["services"]
        .as_array()
        .ok_or("invalid services")?
        .iter()
        .filter(|r| r["dns"] == json!(["127.0.0.1"]) && r["dnsPort"] == 28153)
        .map(|r| {
            r["id"]
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| "invalid DNS service id".into())
        })
        .collect::<Result<Vec<_>>>()?;
    for id in &services {
        valid_service_id(id)?;
    }
    services.sort();
    if services.is_empty() {
        return Err("Smart DNS service ownership cannot be verified".into());
    }
    let global = Path::new(SUPPORT).join("smart-dns-global").exists();
    if !global && !root.join("service-smart-dns").exists() {
        return Err("Smart DNS scope cannot be verified".into());
    }
    Ok(Some(DnsScope { global, services }))
}
fn apply_dns_scope(root: &Path, scope: &DnsScope, policy: &Value) -> Result<()> {
    if scope.global {
        privileged("dns-on", Some(&serde_json::to_vec(policy)?), 45)?;
        let observed = dns_scope(root)?.ok_or("Smart DNS missing after apply")?;
        for id in observed.services {
            if !scope.services.contains(&id) {
                privileged(
                    "dns-service-off",
                    Some(&serde_json::to_vec(&json!({"service":id}))?),
                    30,
                )?;
            }
        }
        remove_if_exists(&root.join("service-smart-dns"))?;
    } else {
        for id in &scope.services {
            let mut request = policy.clone();
            request["service"] = json!(id);
            privileged("dns-service-on", Some(&serde_json::to_vec(&request)?), 45)?;
        }
        atomic_write(&root.join("service-smart-dns"), b"")?;
    }
    if dns_scope(root)?.as_ref() != Some(scope) {
        return Err("Smart DNS scope readback mismatch".into());
    }
    Ok(())
}
pub(super) fn refresh_routes(root: &Path) -> Result<String> {
    refresh_routes_inner(root, None)
}
fn refresh_routes_inner(
    root: &Path,
    mut transaction: Option<&mut HealTransaction>,
) -> Result<String> {
    let d = DesktopSnapshot::read(root)?;
    let base = base_config(root)?;
    let config = materialize(root, &base, &d.profile, &d.selected_endpoint)?;
    validate_config(root, &config)?;
    let scope = dns_scope(root)?;
    let old_config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    let secondary = if scope.is_some() && matches!(d.profile.as_str(), "all" | "ru") {
        Some(download_profile(root, "smart")?)
    } else {
        None
    };
    let previous_policy = json!({"service":"","socksPort":d.socks_port,"rules":dns_rules(secondary.as_ref().unwrap_or(&old_config),&old_config)});
    let next_policy = json!({"service":"","socksPort":d.socks_port,"rules":dns_rules(secondary.as_ref().unwrap_or(&config),&config)});
    let saved = SavedFiles::take(root, &["config.json"])?;
    let running = saved.was_loaded;
    let mut dns_changed = false;
    let action = (|| -> Result<String> {
        check_stop()?;
        if dns_scope(root)? != scope {
            return Err("Smart DNS scope changed before commit".into());
        }
        let bytes = serde_json::to_vec(&config)?;
        if let Some(transaction) = transaction.as_deref_mut() {
            transaction.write_file("config.json", &bytes)?;
        } else {
            atomic_write(&root.join("config.json"), &bytes)?;
        }
        if running {
            restart_daemon(root)?;
        }
        if let Some(scope) = scope.as_ref() {
            dns_changed = true;
            privileged("dns-off", None, 35)?;
            apply_dns_scope(root, scope, &next_policy)?;
        }
        Ok("bez: правила маршрутизации обновлены\n".into())
    })();
    saved.finish_with(action, || {
        if dns_changed {
            privileged("dns-off", None, 35)?;
            apply_dns_scope(
                root,
                scope.as_ref().ok_or("previous DNS scope missing")?,
                &previous_policy,
            )?;
        }
        Ok(())
    })
}
pub(super) fn set_country(root: &Path, profile: &str, cc: &str, ai: &str) -> Result<String> {
    if DesktopSnapshot::read(root)?.profile != profile {
        return Err("profile changed; reopen settings".into());
    }
    let mut prefs: country::ExitCountrySettings =
        serde_json::from_value(optional_json(&root.join("exit-country.json"), json!({}))?)?;
    let chosen: country::ExitCountry = serde_json::from_value(json!(cc))?;
    let legacy_ai: Option<country::AiCountryPreferences> = serde_json::from_str(ai)?;
    if let Some(value) = legacy_ai {
        country::validate_ai_country(value)?;
    }
    let input = decode_country(&base_config(root)?)?;
    if chosen != country::ExitCountry::Auto
        && !country::main_country_options(&input).contains_key(&chosen)
    {
        return Err("country is unavailable in this profile".into());
    }
    if !matches!(
        DesktopSnapshot::read(root)?.selected_endpoint.as_str(),
        "auto" | "auto-maxspeed" | "auto-balanced"
    ) {
        return Err("enable automatic endpoints before choosing a country".into());
    }
    if chosen == country::ExitCountry::Auto {
        prefs.profiles.remove(profile);
    } else {
        prefs.profiles.insert(profile.into(), chosen);
    }
    let group_patch = legacy_ai
        .map(|ai| groups::legacy_country_patch(root, ai))
        .transpose()?;
    if legacy_ai.is_some() {
        prefs.ai = country::AiCountryOverrides::default();
    }
    let saved = SavedFiles::take(
        root,
        &["exit-country.json", "site-routing.json", "config.json"],
    )?;
    let action = (|| -> Result<String> {
        atomic_write(
            &root.join("exit-country.json"),
            &serde_json::to_vec(&prefs)?,
        )?;
        if let Some(patch) = &group_patch {
            atomic_write(&root.join("site-routing.json"), &serde_json::to_vec(patch)?)?;
        }
        refresh_routes(root)?;
        Ok("bez: выбор страны сохранён\n".into())
    })();
    saved.finish(action)
}
pub(super) fn dns_rules(base: &Value, runtime: &Value) -> Vec<Value> {
    let local = |v: &Value| {
        v["ruleTag"].as_str().is_some_and(|tag| {
            tag.starts_with("bez-site-")
                || tag.starts_with("bez-user-")
                || tag.starts_with("bez-group-")
        })
    };
    let all = if runtime["api"]["tag"] == "bez-api" {
        // A complete materialized runtime is authoritative, including explicit
        // block/direct precedence ahead of group fallbacks.
        runtime["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
    } else {
        // Older callers supplied only local overlay rows.
        runtime["routing"]["rules"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|v| local(v))
            .chain(
                base["routing"]["rules"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|v| !local(v)),
            )
            .collect::<Vec<_>>()
    };
    let mut result = Vec::new();
    for rule in all {
        if rule.get("inboundTag").is_some() || rule.get("ip").is_some() {
            continue;
        }
        let action = match rule["outboundTag"].as_str() {
            Some("direct") => "direct",
            Some("block" | "bez-block") => "block",
            _ => "proxy",
        };
        let domains = rule["domain"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>();
        let suffix = domains
            .iter()
            .filter_map(|v| v.strip_prefix("domain:"))
            .collect::<Vec<_>>();
        let exact = domains
            .iter()
            .filter_map(|v| v.strip_prefix("full:"))
            .collect::<Vec<_>>();
        if !suffix.is_empty() || !exact.is_empty() {
            result.push(json!([action, suffix, exact]));
        }
    }
    result.push(json!([
        "proxy",
        [],
        bez_platform::policy::hosts::CANONICAL_HOSTS_DOMAINS
    ]));
    result
}
#[cfg(test)]
mod tests {

    #[test]
    fn old_full_policy_editor_preserves_system_candidate_but_explicit_false_clears_it() {
        let current = json!({"groups":[{"id":"claude","selection":{"mode":"sticky","affinity":"egress-ip","allowSystem":true}}]});
        let older = json!({"groups":[{"id":"claude","selection":{"mode":"adaptive","affinity":"egress-ip"}}]});
        assert_eq!(
            preserve_selection_compat(&current, &older)["groups"][0]["selection"]["allowSystem"],
            true
        );
        let explicit = json!({"groups":[{"id":"claude","selection":{"mode":"adaptive","affinity":"egress-ip","allowSystem":false}}]});
        assert_eq!(
            preserve_selection_compat(&current, &explicit)["groups"][0]["selection"]["allowSystem"],
            false
        );
    }

    #[test]
    fn clearing_optional_guard_removes_local_override_and_can_suppress_inherited_guard() {
        let guard = json!({"denyCountries":["RU"],"unknown":"block"});
        let before = json!({"id":"claude","egressGuard":guard});
        let after = json!({"id":"claude"});
        let fields = serde_json::from_value(json!({"egressGuard":guard})).unwrap();
        let cleared = changed_group_fields(fields, Some(&before), &after, &after, false).unwrap();
        assert!(!cleared.contains_key("egressGuard"));
        let inherited = changed_group_fields(
            serde_json::Map::new(),
            Some(&before),
            &after,
            &before,
            false,
        )
        .unwrap();
        assert_eq!(inherited.get("egressGuard"), Some(&Value::Null));
    }
    use super::*;
    #[test]
    fn dns_policy_preserves_order_and_ignores_ip_scopes() {
        let base = json!({"routing":{"rules":[
            {"domain":["domain:example.org"],"outboundTag":"direct"},
            {"domain":["full:chatgpt.com"],"balancerTag":"bez-us"},
            {"ip":["1.1.1.1"],"domain":["full:ignored.test"],"outboundTag":"block"}
        ]}});
        let runtime = json!({"routing":{"rules":[{"ruleTag":"bez-site-proxy","domain":["full:example.org"],"balancerTag":"bez-de"}]}});
        let rules = dns_rules(&base, &runtime);
        assert_eq!(rules[0], json!(["proxy", [], ["example.org"]]));
        assert_eq!(rules[1], json!(["direct", ["example.org"], []]));
        assert!(!serde_json::to_string(&rules)
            .unwrap()
            .contains("ignored.test"));
    }
}

fn preserve_selection_compat(current: &Value, desired: &Value) -> Value {
    let mut result = desired.clone();
    if let Some(groups) = result["groups"].as_array_mut() {
        for group in groups {
            let id = group["id"].as_str().map(str::to_owned);
            let previous = id.as_ref().and_then(|id| {
                current["groups"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|row| row["id"] == *id)
            });
            if let Some(selection) = group["selection"].as_object_mut() {
                if !selection.contains_key("allowSystem") {
                    if let Some(value) =
                        previous.and_then(|row| row["selection"].get("allowSystem"))
                    {
                        selection.insert("allowSystem".into(), value.clone());
                    }
                }
            }
        }
    }
    result
}
fn changed_group_fields(
    mut fields: serde_json::Map<String, Value>,
    before: Option<&Value>,
    value: &Value,
    default: &Value,
    migrate: bool,
) -> Result<serde_json::Map<String, Value>> {
    let after = value.as_object().ok_or("invalid group")?;
    let mut keys = after
        .keys()
        .cloned()
        .collect::<std::collections::BTreeSet<_>>();
    if let Some(before) = before.and_then(Value::as_object) {
        keys.extend(before.keys().cloned());
    }
    for key in keys {
        if key == "id" {
            continue;
        }
        let next = after.get(&key).unwrap_or(&Value::Null);
        let previous = before.and_then(|g| g.get(&key)).unwrap_or(&Value::Null);
        if !migrate && next == previous {
            continue;
        }
        if default.get(&key).unwrap_or(&Value::Null) == next {
            fields.remove(&key);
        } else {
            fields.insert(key, next.clone());
        }
    }
    Ok(fields)
}
pub(super) fn write_site_policy(root: &Path, desired: &Value) -> Result<String> {
    let previous = serde_json::to_value(merged_site_policy(root)?)?;
    let desired = preserve_selection_compat(&previous, desired);
    let mut policy: sites::SitePolicy = serde_json::from_value(desired)?;
    sites::validate_site_policy(&policy)?;
    // Effective policy reads the persisted group map in ID order. Use the same
    // representation for both no-op imports and committed readback comparisons.
    policy.groups.sort_by(|left, right| left.id.cmp(&right.id));
    let next = serde_json::to_value(&policy)?;
    let mut legacy_country = optional_json(&root.join("exit-country.json"), json!({}))?;
    let migrate_legacy = legacy_country["ai"]
        .as_object()
        .is_some_and(|prefs| prefs.values().any(|value| !value.is_null()));
    if next == previous && !migrate_legacy {
        return Ok(format!("{next}\n"));
    }
    let base = serde_json::to_value(groups::recommended(root, None)?)?;
    let old = optional_json(
        &root.join("site-routing.json"),
        json!({"schema":2,"siteOverrides":{},"groupOverrides":{}}),
    )?;
    let mut local = if old["schema"] == 2 {
        old
    } else {
        let groups = old["groups"]
            .as_array()
            .ok_or("invalid legacy policy")?
            .iter()
            .map(|g| {
                Ok((
                    g["id"].as_str().ok_or("group id missing")?.to_owned(),
                    json!({"owned":true,"values":g}),
                ))
            })
            .collect::<Result<serde_json::Map<_, _>>>()?;
        json!({"schema":2,"siteOverrides":old["sites"],"groupOverrides":groups})
    };
    let mut hosts = previous["sites"]
        .as_object()
        .ok_or("sites invalid")?
        .keys()
        .chain(next["sites"].as_object().ok_or("sites invalid")?.keys())
        .cloned()
        .collect::<Vec<_>>();
    hosts.sort();
    hosts.dedup();
    for host in hosts {
        if previous["sites"].get(&host) == next["sites"].get(&host) {
            continue;
        }
        let after = next["sites"].get(&host);
        let inherited = base["sites"].get(&host);
        if after == inherited || inherited.is_none() && after.is_none() {
            local["siteOverrides"]
                .as_object_mut()
                .ok_or("invalid overrides")?
                .remove(&host);
        } else {
            local["siteOverrides"][&host] = after.cloned().unwrap_or(Value::Null);
        }
    }
    let map = |v: &Value| -> Result<BTreeMap<String, Value>> {
        v.as_array()
            .ok_or_else(|| "invalid group list".into())
            .and_then(|a| {
                a.iter()
                    .map(|g| {
                        Ok((
                            g["id"].as_str().ok_or("missing group id")?.into(),
                            g.clone(),
                        ))
                    })
                    .collect()
            })
    };
    let before = map(&previous["groups"])?;
    let after = map(&next["groups"])?;
    let inherited = map(&base["groups"])?;
    let mut ids = before
        .keys()
        .chain(after.keys())
        .cloned()
        .collect::<Vec<_>>();
    ids.sort();
    ids.dedup();
    for id in ids {
        if before.get(&id) == after.get(&id) && !migrate_legacy {
            continue;
        }
        let Some(value) = after.get(&id) else {
            // Keep the removed scope as a tombstone so refresh cannot revive
            // it and its former domains continue through the main proxy.
            if let Some(removed) = before.get(&id) {
                local["groupOverrides"][&id] =
                    json!({"owned":true,"deleted":true,"values":removed});
            }
            continue;
        };
        let prior = local["groupOverrides"]
            .get(&id)
            .cloned()
            .unwrap_or(Value::Null);
        let Some(default) = inherited.get(&id) else {
            local["groupOverrides"][&id] = json!({"owned":true,"values":value});
            continue;
        };
        if prior["owned"] == true {
            local["groupOverrides"][&id] = json!({"owned":true,"values":value});
            continue;
        }
        let fields = changed_group_fields(
            prior["values"].as_object().cloned().unwrap_or_default(),
            before.get(&id),
            value,
            default,
            migrate_legacy,
        )?;
        if fields.is_empty() {
            local["groupOverrides"]
                .as_object_mut()
                .ok_or("invalid group overrides")?
                .remove(&id);
        } else {
            local["groupOverrides"][&id] = json!({"owned":false,"values":fields});
        }
    }
    let saved = SavedFiles::take(
        root,
        &["site-routing.json", "exit-country.json", "config.json"],
    )?;
    let action = (|| -> Result<String> {
        if migrate_legacy {
            legacy_country
                .as_object_mut()
                .ok_or("invalid country preferences")?
                .remove("ai");
            atomic_write(
                &root.join("exit-country.json"),
                &serde_json::to_vec(&legacy_country)?,
            )?;
        }
        atomic_write(
            &root.join("site-routing.json"),
            &serde_json::to_vec(&local)?,
        )?;
        refresh_routes(root)?;
        let observed = serde_json::to_value(merged_site_policy(root)?)?;
        if observed != next {
            return Err("site policy readback mismatch".into());
        }
        Ok(format!("{observed}\n"))
    })();
    saved.finish(action)
}
pub(super) fn write_custom_policy(root: &Path, desired: &Value, apply: bool) -> Result<String> {
    let object = desired
        .as_object()
        .ok_or("custom policy must be an object")?;
    if object
        .keys()
        .any(|k| !["direct", "proxy", "block"].contains(&k.as_str()))
    {
        return Err("unknown custom policy field".into());
    }
    let mut normalized = json!({});
    for key in ["direct", "proxy", "block"] {
        if !desired[key].is_array() {
            return Err("custom policy requires direct/proxy/block arrays".into());
        }
        normalized[key] = json!(custom_domains(desired, key)?
            .iter()
            .map(|d| {
                d.strip_prefix("full:")
                    .map(|v| format!("={v}"))
                    .unwrap_or_else(|| d.trim_start_matches("domain:").into())
            })
            .collect::<Vec<String>>());
    }
    if !apply {
        atomic_write(
            &root.join("custom-policy.json"),
            &serde_json::to_vec(&normalized)?,
        )?;
        if optional_json(&root.join("custom-policy.json"), Value::Null)? != normalized {
            return Err("custom policy readback mismatch".into());
        }
        return Ok(format!("{normalized}\n"));
    }
    let saved = SavedFiles::take(root, &["custom-policy.json", "config.json"])?;
    let action = (|| -> Result<String> {
        atomic_write(
            &root.join("custom-policy.json"),
            &serde_json::to_vec(&normalized)?,
        )?;
        if DesktopSnapshot::read(root)?.profile == "custom" {
            refresh_routes(root)?;
        }
        Ok(format!("{normalized}\n"))
    })();
    saved.finish(action)
}

pub(super) fn policy_sync(root: &Path) -> Result<String> {
    if root.join("bundle-offline").exists() {
        return Ok("bez: offline recommendations preserved\n".into());
    }
    if super::sources::without_panel(root)? {
        return Ok("bez: рекомендации приходят с панелью, аккаунта на ней нет\n".into());
    }
    let conf = client_configuration()?;
    let auth = format!(
        "header = \"Authorization: Bearer {}\"\n",
        conf.config_token.replace('\\', "\\\\").replace('"', "\\\"")
    );
    let url = format!(
        "{}/api/user/client-policy?schema=2",
        conf.base_url.trim_end_matches('/')
    );
    let response = checked(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--config",
            "-",
            "--proto",
            "=https",
            "--fail",
            "--silent",
            "--show-error",
            "--include",
            "--connect-timeout",
            "8",
            "--max-time",
            "15",
            "--max-filesize",
            "1048576",
            &url,
        ],
        Some(auth.as_bytes()),
        18,
    )?;
    let (value, revision) = super::route_catalog::decode_response(&response)?;
    super::route_catalog::sync_from_policy(root, &value, revision.as_deref())?;
    super::route_catalog::sync_endpoint_labels(root, &value);
    super::tailscale::sync_gateway_policy(root, &value)?;
    let Some(next) = value.get("bezRecommendations").filter(|v| !v.is_null()) else {
        return Ok("bez: рекомендации актуальны\n".into());
    };
    if next["schema"] != 1 && next["schema"] != 2 {
        return Err("invalid recommended policy schema".into());
    }
    let sites: sites::SitePolicy =
        serde_json::from_value(json!({"sites":next["sites"],"groups":next["groups"]}))?;
    sites::validate_site_policy(&sites)?;
    if next["schema"] == 1 && next["ai"].is_object() {
        country::validate_ai_country(serde_json::from_value(next["ai"].clone())?)?;
    }
    let version = |v: &Value| -> Result<Vec<u64>> {
        v["revision"]
            .as_str()
            .ok_or("missing recommendation revision")?
            .split(|c: char| !c.is_ascii_digit())
            .filter(|s| !s.is_empty())
            .map(|s| s.parse::<u64>().map_err(Into::into))
            .collect()
    };
    let old = optional_json(
        &root.join("recommended-policy.json"),
        json!({"schema":1,"revision":"2026-11-25.2","sites":{},"groups":[],"ai":{"country":"us","maxLatencyMs":850,"minSpeedMbps":5}}),
    )?;
    let new_version = version(next)?;
    let old_version = version(&old)?;
    if new_version < old_version {
        return Ok("bez: сохранены более новые рекомендации\n".into());
    }
    if new_version == old_version {
        if *next == old {
            return Ok("bez: рекомендации актуальны\n".into());
        }
        if !(old["schema"] == 1 && next["schema"] == 2) {
            return Err("recommendation content changed without a revision".into());
        }
        // The legacy API projection and canonical publication intentionally
        // share a revision; upgrading that wire schema is not a content rollback.
    }
    let previous = merged_site_policy(root)?;
    let saved = SavedFiles::take(root, &["recommended-policy.json", "config.json"])?;
    let action = (|| -> Result<String> {
        atomic_write(
            &root.join("recommended-policy.json"),
            &serde_json::to_vec(next)?,
        )?;
        let current = merged_site_policy(root)?;
        if previous != current {
            refresh_routes(root)?;
        }
        Ok("bez: рекомендации обновлены; личные настройки сохранены\n".into())
    })();
    saved.finish(action)
}
pub(super) fn route_check(root: &Path, address: &str) -> Result<Value> {
    let host = sites::site_host(address)?;
    let config: Value =
        serde_json::from_slice(&read_file(&root.join("config.json"), MAX_FILE, false)?)?;
    let policy = merged_site_policy(root)?;
    let mut rules = Vec::new();
    for row in config["routing"]["rules"]
        .as_array()
        .ok_or("routing rules missing")?
    {
        let mut domains = Vec::new();
        let selectors = row["domain"].as_array();
        for item in selectors.into_iter().flatten() {
            let value = item.as_str().ok_or("invalid domain selector")?;
            let literal = value
                .strip_prefix("full:")
                .map(|name| (name, false))
                .or_else(|| value.strip_prefix("domain:").map(|name| (name, true)));
            if let Some((name, suffix)) = literal {
                // Compiled Xray selectors also contain LAN names and single-label
                // suffixes. They are not public user SitePolicy entries. Project
                // their literal match onto the already validated queried host.
                let normalized = sites::site_host(name)
                    .map(|name| name.as_str().to_owned())
                    .unwrap_or_else(|_| name.trim_end_matches('.').to_ascii_lowercase());
                if host.as_str() == normalized.as_str()
                    || (suffix
                        && host
                            .as_str()
                            .strip_suffix(normalized.as_str())
                            .is_some_and(|prefix| prefix.ends_with('.')))
                {
                    domains.push(sites::ProfileDomainSelector::Full(host.clone()));
                }
            } else {
                domains.push(sites::ProfileDomainSelector::Other(value.into()));
            }
        }
        // Removing nonmatching literals must never turn a domain-scoped rule
        // (including the LAN/direct bootstrap rule) into an unconditional rule.
        if selectors.is_some_and(|items| !items.is_empty()) && domains.is_empty() {
            continue;
        }
        let target = row["outboundTag"]
            .as_str()
            .or_else(|| row["balancerTag"].as_str());
        let mode = match target {
            Some("direct") => sites::SiteMode::Direct,
            Some("block" | "bez-block") => sites::SiteMode::Block,
            Some(_) => sites::SiteMode::Proxy,
            None => sites::SiteMode::Conditional,
        };
        let known = [
            "ruleTag",
            "type",
            "domain",
            "ip",
            "inboundTag",
            "outboundTag",
            "balancerTag",
            "network",
        ];
        rules.push(sites::ProfileRuleInput {
            // This is the already compiled configuration: keep local overrides
            // in the actual Xray order instead of re-applying suffix-only policy.
            rule_tag: String::new(),
            has_inbound_selector: row.get("inboundTag").is_some(),
            has_ip_selector: row.get("ip").is_some(),
            domains,
            target: target.map(str::to_owned),
            mode,
            group: target
                .and_then(|tag| sites::site_group_preferences(&policy, tag))
                .map(|group| group.name.clone()),
            has_unsupported_conditions: row
                .as_object()
                .ok_or("invalid routing rule")?
                .keys()
                .any(|k| !known.contains(&k.as_str())),
            supports_tcp: row.get("network").is_none()
                || row["network"]
                    .as_str()
                    .is_some_and(|s| s.split(',').any(|v| v.trim() == "tcp")),
        });
    }
    let profile = sites::ProfileRoutingInput {
        domain_strategy: match config["routing"]["domainStrategy"].as_str() {
            Some("IPIfNonMatch") => sites::DomainStrategy::IpIfNonMatch,
            Some("IPOnDemand") => sites::DomainStrategy::IpOnDemand,
            _ => sites::DomainStrategy::AsIs,
        },
        rules,
    };
    let mut decision = serde_json::to_value(sites::site_decision(
        &host,
        &sites::SitePolicy::default(),
        &profile,
    ))?;
    if decision["group"].is_string() {
        decision["source"] = json!("group");
    }
    decision["route"] = decision["mode"].clone();
    decision["override"] = decision["overrideRoute"].clone();
    decision["activeRoute"] = Value::Null;
    Ok(decision)
}

#[cfg(test)]
mod materialization_tests {
    use super::*;
    fn fixture() -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "bez-native-config-{}-{}",
            std::process::id(),
            secure_token().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        fs::write(root.join("state"), "mode=smart\n").unwrap();
        fs::write(root.join("endpoint"), "auto-maxspeed\n").unwrap();
        fs::write(root.join("proxy-mode"), "mode=http\n").unwrap();
        fs::write(root.join("ports"), "socks=28108\nhttp=28109\n").unwrap();
        root
    }

    struct TransactionFixture(PathBuf);
    impl Drop for TransactionFixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn transaction_fixture() -> TransactionFixture {
        let root = fixture();
        fs::create_dir(root.join("bin")).unwrap();
        fs::write(root.join("config-base.json"), b"old base").unwrap();
        fs::write(root.join("config.json"), b"old config").unwrap();
        TransactionFixture(root)
    }
    fn sized_binary(path: &Path, bytes: u64, marker: u8) {
        use std::io::{Seek, SeekFrom};
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(path).unwrap();
        file.set_len(bytes).unwrap();
        if bytes != 0 {
            file.write_all(&[marker]).unwrap();
            file.seek(SeekFrom::Start(bytes - 1)).unwrap();
            file.write_all(&[marker]).unwrap();
        }
        file.sync_all().unwrap();
    }
    fn assert_binary(path: &Path, bytes: u64, marker: u8) {
        let data = fs::read(path).unwrap();
        assert_eq!(data.len() as u64, bytes);
        assert_eq!(data[0], marker);
        assert_eq!(data[data.len() - 1], marker);
        assert!(data[1..data.len() - 1].iter().all(|byte| *byte == 0));
    }
    // Actual bundled P asset sizes: both exceed the JSON/state limit.
    const GEOIP_BYTES: u64 = 19_174_472;
    const GEOSITE_BYTES: u64 = 10_561_207;

    #[test]
    fn profile_transaction_does_not_copy_or_modify_unchanged_large_geo_assets() {
        let state = transaction_fixture();
        let root = &state.0;
        let geoip = root.join("bin/geoip.dat");
        let geosite = root.join("bin/geosite.dat");
        sized_binary(&geoip, GEOIP_BYTES, 17);
        sized_binary(&geosite, GEOSITE_BYTES, 29);
        let before = [
            fs::metadata(&geoip).unwrap().modified().unwrap(),
            fs::metadata(&geosite).unwrap().modified().unwrap(),
        ];
        let saved =
            SavedFiles::capture(root, &profile_saved_paths(&BTreeMap::new()), false).unwrap();
        assert!(
            !saved.backup.join("bin").exists(),
            "unchanged engine assets were copied"
        );
        atomic_write(&root.join("config.json"), b"new config").unwrap();
        saved.finish(Ok("profile committed".to_owned())).unwrap();
        assert_eq!(fs::read(root.join("config.json")).unwrap(), b"new config");
        assert_binary(&geoip, GEOIP_BYTES, 17);
        assert_binary(&geosite, GEOSITE_BYTES, 29);
        assert_eq!(fs::metadata(&geoip).unwrap().modified().unwrap(), before[0]);
        assert_eq!(
            fs::metadata(&geosite).unwrap().modified().unwrap(),
            before[1]
        );
    }

    #[test]
    fn profile_transaction_restores_replaced_large_geo_assets_on_failure() {
        let state = transaction_fixture();
        let root = &state.0;
        let geoip = root.join("bin/geoip.dat");
        let geosite = root.join("bin/geosite.dat");
        sized_binary(&geoip, GEOIP_BYTES, 31);
        sized_binary(&geosite, GEOSITE_BYTES, 43);
        let assets = BTreeMap::from([
            ("geoip.dat".to_owned(), b"new geoip".to_vec()),
            ("geosite.dat".to_owned(), b"new geosite".to_vec()),
        ]);
        let saved = SavedFiles::capture(root, &profile_saved_paths(&assets), false).unwrap();
        let backup = saved.backup.clone();
        atomic_write(&root.join("config.json"), b"candidate config").unwrap();
        for (name, bytes) in &assets {
            atomic_write(&root.join("bin").join(name), bytes).unwrap();
        }
        let error = saved.finish(Err("candidate rejected".into())).unwrap_err();
        assert!(error.to_string().contains("previous state restored"));
        assert_eq!(fs::read(root.join("config.json")).unwrap(), b"old config");
        assert_eq!(
            fs::read(root.join("config-base.json")).unwrap(),
            b"old base"
        );
        assert_eq!(fs::read(root.join("state")).unwrap(), b"mode=smart\n");
        assert_binary(&geoip, GEOIP_BYTES, 31);
        assert_binary(&geosite, GEOSITE_BYTES, 43);
        assert!(
            !backup.exists(),
            "successful rollback left a backup directory"
        );
    }

    #[test]
    fn profile_snapshot_binary_limit_does_not_expand_json_or_other_paths() {
        let state = transaction_fixture();
        let root = &state.0;
        fs::remove_file(root.join("config.json")).unwrap();
        sized_binary(&root.join("config.json"), MAX_FILE + 1, 1);
        assert!(SavedFiles::capture(root, &["config.json"], false).is_err());
        sized_binary(&root.join("bin/geoip.dat"), MAX_GEO_ASSET + 1, 2);
        assert!(SavedFiles::capture(root, &["bin/geoip.dat"], false).is_err());
        sized_binary(&root.join("bin/other.dat"), MAX_FILE + 1, 3);
        assert!(SavedFiles::capture(root, &["bin/other.dat"], false).is_err());
        assert_eq!(
            fs::metadata(root.join("config.json")).unwrap().len(),
            MAX_FILE + 1
        );
        assert_eq!(
            fs::metadata(root.join("bin/geoip.dat")).unwrap().len(),
            MAX_GEO_ASSET + 1
        );
    }

    #[test]
    fn geo_download_reader_accepts_large_binary_and_rejects_empty_or_oversized() {
        let state = transaction_fixture();
        let root = &state.0;
        let asset = root.join("geo-download");
        sized_binary(&asset, GEOIP_BYTES, 47);
        let bytes = read_geo_asset(&asset).unwrap();
        assert_eq!(bytes.len() as u64, GEOIP_BYTES);
        assert_eq!(bytes[0], 47);
        assert_eq!(bytes[bytes.len() - 1], 47);
        fs::remove_file(&asset).unwrap();
        sized_binary(&asset, 0, 0);
        assert!(read_geo_asset(&asset)
            .unwrap_err()
            .to_string()
            .contains("empty geo asset"));
        fs::remove_file(&asset).unwrap();
        sized_binary(&asset, MAX_GEO_ASSET + 1, 0);
        assert!(read_geo_asset(&asset).is_err());
    }

    fn base() -> Value {
        json!({
            "inbounds":[{"tag":"socks","listen":"127.0.0.1","port":28108,"protocol":"socks"},{"tag":"http","listen":"127.0.0.1","port":28109,"protocol":"http"}],
            "outbounds":[{"tag":"de-route","protocol":"vless"},{"tag":"us-route","protocol":"vless"},{"tag":"direct","protocol":"freedom"},{"tag":"block","protocol":"blackhole"}],
            "routing":{"domainStrategy":"AsIs","balancers":[
                {"tag":"bez-de","selector":["de-route"],"fallbackTag":"de-route","strategy":{"type":"leastPing"}},
                {"tag":"bez-ai-us","selector":["us-route"],"fallbackTag":"us-route","strategy":{"type":"leastPing"}}
            ],"rules":[
                {"type":"field","domain":["domain:example.org"],"balancerTag":"bez-ai-us"},
                {"type":"field","network":"tcp,udp","balancerTag":"bez-de"}
            ]}
        })
    }
    #[test]
    fn materializer_keeps_independent_scope_and_candidate_canaries() {
        let root = fixture();
        let before = base();
        let next = materialize(&root, &before, "smart", "auto-maxspeed").unwrap();
        assert_eq!(before, base(), "pure input was changed");
        assert!(next["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(
                |r| r["domain"] == json!(["domain:example.org"]) && r["balancerTag"] == "bez-ai-us"
            ));
        fs::write(root.join("config.json"), serde_json::to_vec(&next).unwrap()).unwrap();
        let map = bez_probes::xray_config::read_probe_map(&root.join("config.json")).unwrap();
        assert_eq!(map.len(), 2);
        assert_ne!(map["de-route"], map["us-route"]);
        assert_eq!(next["routing"]["rules"][0]["outboundTag"], "bez-api");
        let expected = bez_platform::adapters::infrastructure::load_infrastructure()
            .unwrap()
            .routing
            .control_direct_cidrs;
        let control = next["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|rule| rule["ruleTag"] == "bez-control-direct");
        if expected.is_empty() {
            assert!(control.is_none());
        } else {
            assert_eq!(control.unwrap()["ip"], json!(expected));
        }
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn manual_pin_preserves_each_probe_target_and_custom_override() {
        let root = fixture();
        fs::write(
            root.join("custom-policy.json"),
            r#"{"block":["=blocked.example.org"],"direct":["direct.example.org"],"proxy":[]}"#,
        )
        .unwrap();
        let next = materialize(&root, &base(), "custom", "us-route").unwrap();
        let rules = next["routing"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .any(|r| r["ruleTag"] == "bez-canary-node-de-route" && r["outboundTag"] == "de-route"));
        assert!(rules
            .iter()
            .any(|r| r["ruleTag"] == "bez-custom-block" && r["outboundTag"] == "block"));
        assert!(rules
            .iter()
            .any(|r| r["ruleTag"] == "bez-custom-direct" && r["outboundTag"] == "direct"));
        assert!(rules
            .iter()
            .filter(|r| r["inboundTag"].is_null())
            .all(|r| r["balancerTag"].is_null()));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn disabled_heal_overlay_is_not_reactivated_during_refresh() {
        let root = fixture();
        fs::write(root.join("heal-rules.json"), br#"{"enabled":false,"rules":[{"host":"repair.example.org","route":"proxy","expiresAt":4102444800}]}"#).unwrap();
        let next = materialize(&root, &base(), "smart", "auto").unwrap();
        assert!(!next["routing"]["rules"]
            .as_array()
            .unwrap()
            .iter()
            .any(|rule| rule["domain"] == json!(["full:repair.example.org"])));
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn save_only_custom_policy_does_not_activate_current_custom_profile() {
        let root = fixture();
        fs::write(root.join("state"), "mode=custom\n").unwrap();
        let desired = json!({"block":[],"direct":["example.org"],"proxy":[]});
        write_custom_policy(&root, &desired, false).unwrap();
        assert_eq!(
            optional_json(&root.join("custom-policy.json"), Value::Null).unwrap(),
            desired
        );
        assert!(!root.join("config.json").exists());
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn route_check_handles_compiled_lan_rules_without_relaxing_public_input() {
        let root = fixture();
        let mut config = base();
        config["routing"]["rules"] = json!([
            {"ruleTag":"lan-domains","type":"field","domain":["domain:local","domain:lan","domain:localhost","full:router.lan"],"outboundTag":"direct"},
            {"ruleTag":"lan-ip","type":"field","ip":["geoip:private"],"outboundTag":"direct"},
            {"type":"field","domain":["full:chatgpt.com","domain:openai.com"],"balancerTag":"bez-ai-us"},
            {"type":"field","network":"tcp,udp","balancerTag":"bez-de"}
        ]);
        let original = serde_json::to_vec(&config).unwrap();
        fs::write(root.join("config.json"), &original).unwrap();
        let decision = route_check(&root, "chatgpt.com").unwrap();
        assert_eq!(decision["host"], "chatgpt.com");
        assert_eq!(decision["route"], "proxy");
        assert_eq!(decision["target"], "bez-ai-us");
        assert_eq!(
            route_check(&root, "api.openai.com").unwrap()["target"],
            "bez-ai-us"
        );
        assert_eq!(
            route_check(&root, "example.net").unwrap()["target"],
            "bez-de",
            "a nonmatching LAN-only rule must never become an unconditional direct rule"
        );
        for input in [
            "local",
            "router.lan",
            "printer.local",
            "localhost",
            "127.0.0.1",
        ] {
            assert!(
                route_check(&root, input).is_err(),
                "private user input must remain rejected: {input}"
            );
        }
        assert_eq!(
            fs::read(root.join("config.json")).unwrap(),
            original,
            "inspection must preserve compiled LAN/direct rules byte-for-byte"
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn route_check_preserves_mixed_internal_public_and_suffix_selectors() {
        let root = fixture();
        let mut config = base();
        config["routing"]["rules"] = json!([
            {"type":"field","domain":["domain:local","full:chatgpt.com"],"outboundTag":"direct"},
            {"type":"field","domain":["domain:org"],"outboundTag":"block"},
            {"type":"field","network":"tcp,udp","balancerTag":"bez-de"}
        ]);
        fs::write(
            root.join("config.json"),
            serde_json::to_vec(&config).unwrap(),
        )
        .unwrap();
        assert_eq!(
            route_check(&root, "chatgpt.com").unwrap()["route"],
            "direct"
        );
        assert_eq!(
            route_check(&root, "chatgpt.com.example.net").unwrap()["route"],
            "proxy"
        );
        assert_eq!(route_check(&root, "example.org").unwrap()["route"], "block");
        assert_eq!(route_check(&root, "example.net").unwrap()["route"], "proxy");
        fs::remove_dir_all(root).unwrap();
    }
    fn import_order_policy() -> Value {
        json!({
            "sites":{"exact.example.org":"direct"},
            "groups":[
                {"id":"alpha","enabled":true,"name":"Parent","domains":["example.org"],"country":"auto","strategy":"maxspeed",
                 "selection":{"mode":"sticky","affinity":"egress-ip","allowSystem":true},
                 "egressGuard":{"denyCountries":["RU"],"unknown":"block"},"maxLatencyMs":2000,"minSpeedMbps":5},
                {"id":"zulu","enabled":true,"name":"Child","domains":["api.example.org"],"country":"auto","strategy":"leastping"}
            ]
        })
    }

    #[test]
    fn site_policy_import_accepts_reordered_equivalent_groups_without_runtime_writes() {
        let root = fixture();
        let mut config = base();
        config["routing"]["rules"] =
            json!([{"type":"field","network":"tcp,udp","balancerTag":"bez-de"}]);
        let config_bytes = serde_json::to_vec(&config).unwrap();
        fs::write(root.join("config.json"), &config_bytes).unwrap();
        fs::write(root.join("config-base.json"), &config_bytes).unwrap();
        fs::write(
            root.join("recommended-policy.json"),
            serde_json::to_vec(&import_order_policy()).unwrap(),
        )
        .unwrap();
        let local_bytes = br#"{ "schema":2, "siteOverrides":{}, "groupOverrides":{} }"#;
        fs::write(root.join("site-routing.json"), local_bytes).unwrap();
        let current = serde_json::to_value(merged_site_policy(&root).unwrap()).unwrap();
        assert_eq!(
            current["groups"]
                .as_array()
                .unwrap()
                .iter()
                .map(|group| group["id"].as_str().unwrap())
                .collect::<Vec<_>>(),
            ["alpha", "zulu"]
        );
        let mut reordered = current.clone();
        reordered["groups"].as_array_mut().unwrap().reverse();
        let result = write_site_policy(&root, &reordered);
        assert!(
            result.is_ok(),
            "an equivalent import must not refresh the runtime: {result:?}"
        );
        let returned: Value = serde_json::from_str(&result.unwrap()).unwrap();
        assert_eq!(
            returned, current,
            "readback must use the persisted group order"
        );
        assert_eq!(
            serde_json::to_value(merged_site_policy(&root).unwrap()).unwrap(),
            current
        );
        assert_eq!(fs::read(root.join("config.json")).unwrap(), config_bytes);
        assert_eq!(
            fs::read(root.join("site-routing.json")).unwrap(),
            local_bytes
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn site_policy_import_group_order_preserves_specific_domain_priority() {
        let root = fixture();
        let config = site_config(&root, &base()).unwrap();
        let policy: sites::SitePolicy = serde_json::from_value(import_order_policy()).unwrap();
        sites::validate_site_policy(&policy).unwrap();
        let before = sites::site_materialize(&config, &policy, "bez-de", None).unwrap();
        let mut reordered = policy.clone();
        reordered.groups.reverse();
        let after = sites::site_materialize(&config, &reordered, "bez-de", None).unwrap();
        assert_eq!(
            serde_json::to_value(&before.overlay).unwrap(),
            serde_json::to_value(&after.overlay).unwrap(),
            "group display order must not alter domain matching priority"
        );
        assert_eq!(before.overlay[0].domain, ["full:exact.example.org"]);
        assert_eq!(before.overlay[0].outbound_tag.as_deref(), Some("direct"));
        assert_eq!(before.overlay[1].domain, ["domain:api.example.org"]);
        assert_eq!(
            before.overlay[1].balancer_tag.as_deref(),
            Some("bez-user-zulu")
        );
        assert_eq!(before.overlay[2].domain, ["domain:example.org"]);
        assert_eq!(
            before.overlay[2].balancer_tag.as_deref(),
            Some("bez-user-alpha")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn current_site_overrides_do_not_drop_inherited_policy() {
        let root = fixture();
        fs::write(root.join("recommended-policy.json"),r#"{"sites":{"inherited.example.org":"proxy","changed.example.org":"direct"},"groups":[]}"#).unwrap();
        fs::write(root.join("site-routing.json"),r#"{"schema":2,"siteOverrides":{"changed.example.org":"proxy","local.example.org":"direct"},"groupOverrides":{}}"#).unwrap();
        let p = serde_json::to_value(merged_site_policy(&root).unwrap()).unwrap();
        assert_eq!(p["sites"]["inherited.example.org"], "proxy");
        assert_eq!(p["sites"]["changed.example.org"], "proxy");
        assert_eq!(p["sites"]["local.example.org"], "direct");
        fs::remove_dir_all(root).unwrap();
    }
}

#[cfg(test)]
mod browser_recovery_transaction_tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn fixture() -> Fixture {
        let root = std::env::temp_dir().join(format!(
            "bez-heal-transaction-{}-{}",
            std::process::id(),
            secure_token().unwrap()
        ));
        fs::create_dir(&root).unwrap();
        atomic_write(&root.join("config.json"), b"original config").unwrap();
        atomic_write(
            &root.join("heal-rules.json"),
            br#"{"enabled":true,"rules":[]}"#,
        )
        .unwrap();
        Fixture(root)
    }
    fn begin(root: &Path) -> HealTransaction {
        HealTransaction::publish(SavedFiles::capture(root, &HEAL_FILES, false).unwrap()).unwrap()
    }
    #[test]
    fn browser_recovery_real_snapshot_stop_rollback_never_restarts_networking() {
        let state = fixture();
        let mut transaction = begin(&state.0);
        transaction
            .write_file("config.json", b"tentative config")
            .unwrap();
        transaction
            .write_file(
                "heal-rules.json",
                br#"{"enabled":true,"rules":[{"proxySuccesses":0}]}"#,
            )
            .unwrap();
        transaction
            .restore_with(true, |_| panic!("STOP must never reconcile/restart"))
            .unwrap();
        assert_eq!(
            fs::read(state.0.join("config.json")).unwrap(),
            b"original config"
        );
        assert_eq!(
            fs::read(state.0.join("heal-rules.json")).unwrap(),
            br#"{"enabled":true,"rules":[]}"#
        );
        assert!(heal_transaction_pending(&state.0));
        let recovered = HealTransaction::load(&state.0).unwrap().unwrap();
        let mut calls = 0;
        recovered
            .restore_with(false, |_| {
                calls += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(calls, 1);
        assert!(!heal_transaction_pending(&state.0));
    }
    #[test]
    fn browser_recovery_interrupted_transaction_recovers_only_recorded_bytes() {
        let state = fixture();
        let mut transaction = begin(&state.0);
        transaction
            .write_file("config.json", b"tentative config")
            .unwrap();
        transaction
            .write_file("heal-rules.json", b"tentative receipt")
            .unwrap();
        transaction
            .write_file("heal-rules.json", b"verified receipt before commit")
            .unwrap();
        drop(transaction); // Simulate termination before the journal commit.
        let recovered = HealTransaction::load(&state.0).unwrap().unwrap();
        recovered.restore_with(false, |_| Ok(())).unwrap();
        assert_eq!(
            fs::read(state.0.join("config.json")).unwrap(),
            b"original config"
        );
        assert!(!heal_transaction_pending(&state.0));
    }
    #[test]
    fn browser_recovery_journal_preserves_newer_divergent_state_atomically() {
        let state = fixture();
        let mut transaction = begin(&state.0);
        transaction
            .write_file("config.json", b"tentative config")
            .unwrap();
        transaction
            .write_file("heal-rules.json", b"tentative receipt")
            .unwrap();
        atomic_write(&state.0.join("config.json"), b"newer user config").unwrap();
        let error = transaction
            .restore_with(false, |_| panic!("divergence must not reconcile"))
            .unwrap_err();
        assert!(error.to_string().contains("newer state preserved"));
        assert_eq!(
            fs::read(state.0.join("config.json")).unwrap(),
            b"newer user config"
        );
        assert_eq!(
            fs::read(state.0.join("heal-rules.json")).unwrap(),
            b"tentative receipt"
        );
        assert!(heal_transaction_pending(&state.0));
    }
    #[test]
    fn browser_recovery_journal_rejects_restore_paths_outside_fixed_root() {
        let state = fixture();
        let transaction = begin(&state.0);
        let mut value = serde_json::to_value(&transaction.journal).unwrap();
        value["backup"] = json!("../elsewhere");
        atomic_write(
            &state.0.join(HEAL_TRANSACTION),
            &serde_json::to_vec(&value).unwrap(),
        )
        .unwrap();
        assert!(HealTransaction::load(&state.0).is_err());
    }
    #[test]
    fn browser_recovery_cleanup_adapter_restores_without_platform_network_calls() {
        let state = fixture();
        let mut transaction = begin(&state.0);
        transaction
            .write_file("config.json", b"tentative config")
            .unwrap();
        drop(transaction);
        recover_heal_transaction(&state.0, false).unwrap();
        assert_eq!(
            fs::read(state.0.join("config.json")).unwrap(),
            b"original config"
        );
        assert!(heal_transaction_pending(&state.0));
    }
    #[test]
    fn browser_recovery_failed_journal_retirement_keeps_snapshot_for_rollback() {
        let state = fixture();
        let mut transaction = begin(&state.0);
        transaction
            .write_file("config.json", b"tentative config")
            .unwrap();
        let error = transaction
            .commit_with(|_| Err("retirement failed".into()))
            .unwrap_err();
        assert!(error.to_string().contains("retirement failed"));
        assert!(heal_transaction_pending(&state.0));
        transaction.restore_with(false, |_| Ok(())).unwrap();
        assert_eq!(
            fs::read(state.0.join("config.json")).unwrap(),
            b"original config"
        );
        assert!(!heal_transaction_pending(&state.0));
    }
}
