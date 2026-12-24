//! Reads and changes the running engine: its settings, groups and selectors.

use super::*;

pub(super) struct Context {
    pub(super) identity: Identity,
    pub(super) network: Value,
    pub(super) config: Value,
    pub(super) catalog: Option<crate::native_cli::route_catalog::BoundCatalog>,
    pub(super) policy: Value,
    pub(super) settings: Settings,
    pub(super) groups: BTreeMap<String, Vec<String>>,
    pub(super) nodes: BTreeMap<String, SocketAddr>,
    pub(super) group_sockets: BTreeMap<String, SocketAddr>,
}

pub(super) fn engine_pid() -> Result<u32> {
    #[cfg(windows)]
    return bez_platform::adapters::windows_native::job_running(&state_dir()?, "xray-supervisor")?
        .ok_or_else(|| "Xray supervisor is not observed".into());
    #[cfg(not(windows))]
    {
        let output = checked(
            Path::new("/bin/launchctl"),
            &["print", &format!("gui/{}/{LABEL}", uid())],
            None,
            3,
        )?;
        output
            .lines()
            .find_map(|line| {
                line.trim()
                    .strip_prefix("pid = ")
                    .and_then(|value| value.parse::<u32>().ok())
            })
            .filter(|value| *value > 1)
            .ok_or_else(|| "Xray launchd process is not observed".into())
    }
}

pub(super) fn context(root: &Path, manual: bool) -> Result<Context> {
    read_context(root, manual, false)
}

pub(super) fn read_context(root: &Path, manual: bool, permit_pin: bool) -> Result<Context> {
    check_stop()?;
    let settings = Settings::read(root)?;
    if !settings.enabled && !manual {
        return Err("background checks are disabled".into());
    }
    let desktop = DesktopSnapshot::read(root)?;
    if !desktop.socks_listening {
        return Err("Xray is stopped".into());
    }
    if !permit_pin
        && !matches!(
            desktop.selected_endpoint.as_str(),
            "auto" | "auto-maxspeed" | "auto-balanced"
        )
    {
        return Err("pinned endpoint is preserved".into());
    }
    let bytes = read_file(&root.join("config.json"), MAX_FILE, false)?;
    let mut config: Value = serde_json::from_slice(&bytes)?;
    let catalog = crate::native_cli::route_catalog::load_bound(root, &config)?;
    let network = crate::web::current_network_context();
    let key = network["key"]
        .as_str()
        .filter(|v| !v.is_empty() && *v != "unknown")
        .ok_or("physical network identity is unknown")?;
    let path = network["path"]
        .as_str()
        .filter(|v| !v.is_empty())
        .ok_or("physical network path is unknown")?;
    let sites = configuration::merged_site_policy(root)?;
    let system_allowed = crate::native_cli::egress::system_route_allowed(root)
        && matches!(
            desktop.selected_endpoint.as_str(),
            "auto" | "auto-maxspeed" | "auto-balanced"
        );
    let system_groups = sites
        .groups
        .iter()
        .filter(|group| {
            system_allowed
                && group.enabled
                && group
                    .selection
                    .is_some_and(|selection| selection.allow_system)
        })
        .map(bez_platform::policy::site_rules::site_group_tag)
        .collect::<BTreeSet<_>>();
    config = bez_platform::policy::system_route::planning_config(&config, &system_groups)?;
    let policy = json!({"sites":sites,"settings":settings,"systemRouteAllowed":system_allowed});
    let identity = Identity {
        config_revision: hash_bytes(&bytes),
        policy_revision: hash_bytes(&serde_json::to_vec(&policy)?),
        network_key: key.into(),
        network_path: path.into(),
        profile: desktop.profile,
        endpoint: desktop.selected_endpoint,
        process_id: engine_pid()?,
    };
    let mut groups = configured_groups(&config);
    groups.retain(|tag, _| {
        !sites.groups.iter().any(|group| {
            !group.enabled && bez_platform::policy::site_rules::site_group_tag(group) == *tag
        })
    });
    let mut nodes = bez_probes::xray_config::probe_map(&config)?;
    if !system_allowed {
        nodes.remove(bez_platform::policy::system_route::TAG);
    }
    let group_sockets = group_sockets(&config, &groups)?;
    Ok(Context {
        identity,
        network,
        config,
        catalog,
        policy,
        settings,
        groups,
        nodes,
        group_sockets,
    })
}

pub(super) fn group_sockets(
    config: &Value,
    groups: &BTreeMap<String, Vec<String>>,
) -> Result<BTreeMap<String, SocketAddr>> {
    let inbounds = config["inbounds"]
        .as_array()
        .ok_or("inbounds are missing")?;
    let rules = config["routing"]["rules"]
        .as_array()
        .ok_or("routing rules are missing")?;
    let mut result = BTreeMap::new();
    for group in groups.keys() {
        if !valid_label(group) {
            return Err("invalid selector group".into());
        }
        let tag = format!("bez-canary-{group}");
        let matches: Vec<_> = inbounds
            .iter()
            .filter(|value| value["tag"] == tag)
            .collect();
        if matches.len() != 1 {
            continue;
        }
        let inbound = matches[0];
        let Some(port) = inbound["port"]
            .as_u64()
            .and_then(|n| u16::try_from(n).ok())
            .filter(|n| *n != 0)
        else {
            continue;
        };
        let selected: Vec<_> = rules
            .iter()
            .filter(|r| {
                r["inboundTag"]
                    .as_array()
                    .is_some_and(|tags| tags.iter().any(|v| v == &tag))
            })
            .collect();
        if inbound["listen"] != "127.0.0.1"
            || inbound["protocol"] != "socks"
            || inbound["settings"]["auth"] != "noauth"
            || inbounds
                .iter()
                .filter(|v| v["port"].as_u64() == Some(u64::from(port)))
                .count()
                != 1
            || selected.len() != 1
        {
            continue;
        }
        let rule = selected[0];
        if rule["type"] != "field"
            || rule["balancerTag"] != *group
            || rule["inboundTag"].as_array().map(Vec::len) != Some(1)
            || rule.as_object().is_none_or(|o| {
                o.keys().any(|key| {
                    !matches!(
                        key.as_str(),
                        "type" | "ruleTag" | "inboundTag" | "balancerTag"
                    )
                })
            })
        {
            continue;
        }
        result.insert(group.clone(), SocketAddr::from(([127, 0, 0, 1], port)));
    }
    Ok(result)
}

pub(super) fn observe(root: &Path, group: &str) -> Result<SelectorObservation> {
    if !valid_label(group) {
        return Err("invalid selector group".into());
    }
    let output = checked(
        &engine_binary(root),
        &[
            "api",
            "bi",
            "--server=127.0.0.1:28111",
            "--timeout=2",
            group,
        ],
        None,
        3,
    )?;
    parse_observation(&output)
}

pub(super) fn apply(root: &Path, ctx: &Context, group: &str, target: Option<&str>) -> Result<()> {
    if !valid_label(group)
        || !ctx.groups.contains_key(group)
        || target.is_some_and(|value| {
            !valid_label(value) || !ctx.groups[group].contains(&value.to_owned())
        })
    {
        return Err("selector mutation is outside its configured scope".into());
    }
    check_stop()?;
    checked(
        &engine_binary(root),
        &[
            "api",
            "bo",
            "--server=127.0.0.1:28111",
            "--timeout=2",
            "-b",
            group,
            target.unwrap_or("-r"),
        ],
        None,
        3,
    )?;
    Ok(())
}
