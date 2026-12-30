//! Keeps the servers that a person picked by hand for groups of sites. The
//! engine takes a pick over its own interface at once, without a restart, and
//! gets it again after every start, because it remembers choices only in memory.
use super::*;
use bez_core::policy::group_exit::{self as policy, GroupExits, MAIN};
use bez_core::policy::site_rules::{self as sites, SitePolicy};
use std::sync::Mutex;

const FILE: &str = "group-exits.json";
const PICKED: &str = "Сервер выбран вручную";
const FORBIDDEN: &str =
    "Через этот сервер сайты группы видят запрещённую для неё страну. Остался прежний выбор.";

pub(super) fn automatic(endpoint: &str) -> bool {
    matches!(endpoint, "auto" | "auto-maxspeed" | "auto-balanced")
}
/// A damaged file is an error, never "everything is automatic".
pub(super) fn read(root: &Path) -> Result<GroupExits> {
    let stored = optional_json(&root.join(FILE), Value::Null)?;
    match stored {
        Value::Null => Ok(GroupExits::default()),
        value => Ok(serde_json::from_value(value)?),
    }
}
fn write(root: &Path, exits: &GroupExits) -> Result<()> {
    if *exits == GroupExits::default() {
        return remove_if_exists(&root.join(FILE));
    }
    atomic_write(&root.join(FILE), &serde_json::to_vec(exits)?)
}
/// The picked server of every selector in this configuration.
pub(super) fn in_force(
    root: &Path,
    config: &Value,
    groups: &SitePolicy,
) -> Result<BTreeMap<String, String>> {
    let servers = candidates(config);
    let tags = config["routing"]["balancers"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|row| row["tag"].as_str())
        .filter(|tag| !tag.starts_with(egress::GUARD_PREFIX))
        .collect::<Vec<_>>();
    Ok(read(root)?.in_force(groups, tags, |server| servers.iter().any(|s| s == server)))
}
/// The server of the main group, if a person picked it.
pub(super) fn main_pick(root: &Path) -> Option<String> {
    read(root).ok()?.of(MAIN).map(str::to_owned)
}
/// A start without choices sends a group to its fallback for a moment: let it
/// be the picked server too.
pub(super) fn into_fallbacks(root: &Path, config: &mut Value, groups: &SitePolicy) -> Result<()> {
    let picked = in_force(root, config, groups)?;
    for row in config["routing"]["balancers"]
        .as_array_mut()
        .into_iter()
        .flatten()
    {
        if let Some(server) = row["tag"].as_str().and_then(|tag| picked.get(tag)) {
            row["fallbackTag"] = json!(server);
        }
    }
    Ok(())
}
fn installed(root: &Path) -> Result<Value> {
    Ok(serde_json::from_slice(&read_file(
        &root.join("config.json"),
        MAX_FILE,
        false,
    )?)?)
}
/// Tells the running engine every pick that it does not follow yet.
fn tell(root: &Path) -> Result<()> {
    let config = installed(root)?;
    let groups = configuration::merged_site_policy(root)?;
    for (tag, server) in in_force(root, &config, &groups)? {
        if autoheal::selected_route(root, &tag)?.as_deref() != Some(server.as_str()) {
            autoheal::select(root, &tag, &server)?;
        }
    }
    Ok(())
}
/// What the last call saw: an engine that has not changed keeps its choices.
static SEEN: Mutex<Option<(String, GroupExits)>> = Mutex::new(None);

/// Called every few seconds: an engine that started anew gets the picks again.
pub(crate) fn keep(root: &Path) -> Result<()> {
    let exits = read(root)?;
    if exits == GroupExits::default() {
        return Ok(());
    }
    let Some(engine) = engine_generation(root) else {
        return Ok(());
    };
    let now = (engine, exits);
    let seen = || SEEN.lock().unwrap_or_else(|broken| broken.into_inner());
    if seen().as_ref() == Some(&now) {
        return Ok(());
    }
    check_stop()?;
    let Some(_lock) = RuntimeLock::try_acquire(root)? else {
        return Ok(());
    };
    tell(root)?;
    *seen() = Some(now);
    Ok(())
}
/// The same for a restart that this very command makes under its lock.
pub(super) fn after_start(root: &Path) -> Result<()> {
    if read(root)? == GroupExits::default() {
        return Ok(());
    }
    tell(root)
}
fn ids(groups: &SitePolicy) -> impl Iterator<Item = &str> {
    std::iter::once(MAIN).chain(
        groups
            .groups
            .iter()
            .filter(|group| group.enabled)
            .map(|group| group.id.as_str()),
    )
}
fn forbidden(root: &Path, config: &Value, group: &sites::SiteGroup, server: &str) -> bool {
    let catalog = route_catalog::load_bound(root, config).ok().flatten();
    !policy::country_allowed(
        group.egress_guard.as_ref(),
        catalog
            .as_ref()
            .and_then(|known| known.declared_country(server)),
    )
}

pub(super) fn change(root: &Path, id: &str, choice: &str) -> Result<String> {
    let groups = configuration::merged_site_policy(root)?;
    if !ids(&groups).any(|known| known == id) {
        return Err("unknown group; see endpoint.groups in bezvpn status --json".into());
    }
    let server = (choice != "auto").then_some(choice);
    let base = base_config(root)?;
    if server.is_some_and(|server| !candidates(&base).iter().any(|known| known == server)) {
        return Err("unknown endpoint; run bez endpoint list".into());
    }
    let group = groups.groups.iter().find(|group| group.id == id);
    if let Some((group, server)) = group.zip(server) {
        if forbidden(root, &base, group, server) {
            return Err(FORBIDDEN.into());
        }
    }
    let before = read(root)?;
    let endpoint = text(&root.join("endpoint"))?.trim().to_owned();
    let former = if automatic(&endpoint) {
        before.clone()
    } else {
        GroupExits::everywhere(&endpoint, ids(&groups))
    };
    let after = former.with(id, server);
    write(root, &after)?;
    // The former pick for everything is a part of the configuration. Once the
    // groups are separate, there is no way back to it and no need for one.
    if !automatic(&endpoint) {
        if let Err(error) = configuration::separate_groups(root) {
            write(root, &before)?;
            return Err(error);
        }
    }
    if let Err(error) = put_in_force(root, group, server) {
        write(root, &former)?;
        let _ = put_in_force(root, group, former.of(id));
        return Err(error);
    }
    Ok(format!("BezVPN: endpoint of group {id} is {choice}\n"))
}
fn put_in_force(root: &Path, group: Option<&sites::SiteGroup>, server: Option<&str>) -> Result<()> {
    if !DesktopSnapshot::read(root)?.socks_listening {
        return Ok(());
    }
    tell(root)?;
    let Some(group) = group.filter(|group| group.egress_guard.is_some()) else {
        return Ok(());
    };
    // Sites of a guarded group follow the permit of the guard, not the selector.
    // A check that could not run is repeated by the scheduler every few seconds.
    let seen = egress::reconcile_now(root).unwrap_or_default();
    let refused =
        server.is_some()
            && seen["groups"].as_array().into_iter().flatten().any(|row| {
                row["id"] == group.id.as_str() && row["reason"] == "observed-egress-denied"
            });
    if refused {
        return Err(FORBIDDEN.into());
    }
    Ok(())
}
/// What the menu and the page show about every group, the main one first.
pub(super) fn view(root: &Path, config: &Value, endpoint: &str, routes: &[Value]) -> Value {
    let (Ok(groups), Ok(exits)) = (configuration::merged_site_policy(root), read(root)) else {
        return json!([]);
    };
    let exits = if automatic(endpoint) {
        exits
    } else {
        GroupExits::everywhere(endpoint, ids(&groups))
    };
    let servers = candidates(config);
    let catalog = route_catalog::load_bound(root, config).ok().flatten();
    let decisions = optional_json(&root.join("auto-heal-state.json"), json!({}))
        .map(|state| state["decisions"].clone())
        .unwrap_or_default();
    let row = |id: &str, name: &str, group: Option<&sites::SiteGroup>| {
        let picked = exits
            .of(id)
            .filter(|server| servers.iter().any(|known| known == server));
        let route = routes.iter().find(|row| match group {
            Some(group) => row["group"] == sites::site_group_tag(group),
            None => row["role"] == "Main",
        });
        let allowed = servers
            .iter()
            .filter(|server| {
                policy::country_allowed(
                    group.and_then(|group| group.egress_guard.as_ref()),
                    catalog
                        .as_ref()
                        .and_then(|known| known.declared_country(server)),
                )
            })
            .collect::<Vec<_>>();
        let why = match picked {
            Some(_) => manual_why(),
            None => route
                .and_then(|route| route["group"].as_str())
                .map(|tag| decisions[tag]["why"].clone())
                .unwrap_or_default(),
        };
        json!({"id":id,"name":name,"selected":picked.unwrap_or("auto"),
            "active":route.map(|route| &route["tag"]),
            "verified":route.is_some_and(|route| route["verified"] == true),
            "allowed":allowed,"why":why})
    };
    std::iter::once(row(MAIN, "Основная", None))
        .chain(
            groups
                .groups
                .iter()
                .filter(|group| group.enabled)
                .map(|group| row(&group.id, &group.name, Some(group))),
        )
        .collect()
}
fn manual_why() -> Value {
    json!({"code":"manual","text":PICKED})
}
/// The place of a picked group among the decisions of a round.
pub(super) fn decision(server: &str) -> Value {
    json!({"status":"manual","active":server,"candidate":server,"reason":PICKED,"why":manual_why()})
}

#[cfg(test)]
mod tests;
