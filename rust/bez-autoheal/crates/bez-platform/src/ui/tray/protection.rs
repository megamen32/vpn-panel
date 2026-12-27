//! Display the existing guard receipt. Never infer admission from the selected server.
use super::{compact::node, DesktopMenuNode, DesktopTraySnapshot};
use serde_json::Value;

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Group {
    name: String,
    blocked: bool,
    measured: Option<(u64, String)>,
}

fn measurement(state: &Value, row: &Value, applied: &Value) -> Option<(u64, String)> {
    let seen = &row["observation"];
    let route = row["route"].as_str()?;
    // A no-change receipt omits targets. A new override must match the verdict.
    let target = format!("bez-egress-guard-{}", row["id"].as_str()?);
    if route.is_empty() || (!applied["targets"].is_null() && applied["targets"][target] != route) {
        return None;
    }
    let network = &state["network"];
    let revision = state["configRevision"].as_str()?;
    let key = network["key"].as_str()?;
    let path = network["path"].as_str()?;
    if row["state"] != "allowed"
        || applied["enabled"] != true
        || applied["revoked"] != false
        || applied["enginePid"].as_u64()? <= 1
        || applied["enginePid"] != seen["enginePid"]
        || revision.is_empty()
        || applied["configRevision"] != revision
        || seen["configRevision"] != revision
        || matches!(key, "" | "unknown")
        || seen["networkKey"] != key
        || path.is_empty()
        || seen["networkPath"] != path
        || state["running"] == false
        || seen["fresh"] == false
    {
        return None;
    }
    let code = seen["country"].as_str()?;
    if code.len() != 2 || !code.bytes().all(|b| b.is_ascii_alphabetic()) {
        return None;
    }
    let country = crate::policy::server_name::country_name(code)
        .map_or_else(|| code.to_ascii_uppercase(), str::to_owned);
    Some((seen["checkedAtUnixMs"].as_u64()?, country))
}

pub(super) fn groups(state: &Value) -> Vec<Group> {
    let guard = &state["autoHeal"]["state"]["egressGuard"];
    if guard["enabled"] != true {
        return vec![];
    }
    guard["groups"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|row| {
            let tag = row["id"].as_str().map(|id| format!("bez-user-{id}"));
            let name = state["trayStatus"]["groups"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|r| tag.is_some() && r["group"].as_str() == tag.as_deref())
                .and_then(|r| r["role"].as_str())
                .filter(|s| !s.trim().is_empty() && *s != "Main")
                .or_else(|| row["site"].as_str())
                .unwrap_or("Группа сайтов");
            Group {
                name: name.chars().filter(|c| !c.is_control()).take(60).collect(),
                blocked: row["state"] == "blocked",
                measured: measurement(state, row, &guard["applied"]),
            }
        })
        .collect()
}

impl DesktopTraySnapshot {
    pub(super) fn protection_menu(&self, now: u64, connected: bool) -> Option<DesktopMenuNode> {
        if self.protection.is_empty() {
            return None;
        }
        let mut menu = node("protected-groups", "submenu", "Защита групп");
        menu.children = self
            .protection
            .iter()
            .enumerate()
            .map(|(i, g)| {
                let status = if !connected
                    || self.transition_active()
                    || matches!(self.connection.as_str(), "off" | "unknown")
                {
                    "Нет данных".into()
                } else if g.blocked {
                    "Заблокировано".into()
                } else if let Some((at, country)) = &g.measured {
                    // Match the guard's maximum lease even while a menu stays open.
                    if now.checked_sub(*at).is_some_and(|age| age < 120_000) {
                        format!("Разрешено · {country}")
                    } else {
                        "Нет свежей проверки".into()
                    }
                } else {
                    "Выход не подтверждён".into()
                };
                node(
                    &format!("protected-group-{i}"),
                    "status",
                    format!("{} · {status}", g.name),
                )
            })
            .collect();
        Some(menu)
    }

    pub fn menu_at(&self, now: u64, connected: bool) -> Vec<DesktopMenuNode> {
        self.protection_menu(now, connected)
            .into_iter()
            .chain(self.menu.iter().cloned())
            .collect()
    }
}
