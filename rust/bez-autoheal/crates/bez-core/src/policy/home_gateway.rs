//! Leaving the VPN to the router above, when the router carries it itself.
//!
//! At home another computer may already send the sites of the owner through the
//! VPN for everybody. Then this computer hands a group of sites to the entrance
//! of the router and keeps no VPN connection for it. Sites with a guard always
//! stay here: nobody else can promise what their guard promises.
//!
//! Pure: the caller asks the router, tries the way and changes the engine.
use super::site_rules::{site_group_tag, SitePolicy};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

pub const TAG: &str = "bez-home-gateway";
/// How long one signed answer of the router speaks for it.
pub const MARKER_VALID_MS: u64 = 90_000;
const SUCCESSES_TO_LEAVE: u8 = 3;
const FAILURES_TO_RETURN: u8 = 2;
/// After a broken way the router is not tried again at once.
const REST_MS: u64 = 600_000;

/// The entrance of the router and the card that leads to it.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Entrance {
    pub address: Ipv4Addr,
    pub interface: String,
}

/// The connection keeps its name and port and only lands at the router. The
/// card is named, because this computer's own tunnel may use the same address.
fn outbound(entrance: &Entrance) -> Value {
    json!({"tag":TAG,"protocol":"freedom",
        "settings":{"redirect":format!("{}:0", entrance.address)},
        "streamSettings":{"sockopt":{"interface":entrance.interface}}})
}

/// Puts the entrance among the exits. No rule and no balancer names it: only a
/// confirmed decision points a group there, and a restart forgets it.
pub fn place(config: &mut Value, entrance: Option<&Entrance>) -> Result<(), String> {
    let rows = config["outbounds"]
        .as_array_mut()
        .ok_or("missing home gateway outbounds")?;
    rows.retain(|row| row["tag"] != TAG);
    rows.extend(entrance.map(outbound));
    Ok(())
}
pub fn placed(config: &Value, entrance: &Entrance) -> bool {
    config["outbounds"]
        .as_array()
        .is_some_and(|rows| rows.contains(&outbound(entrance)))
}

/// Why a group can never be left to the router, whatever the router says.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kept {
    /// The person forbade countries for these sites: the kill switch.
    Guard,
    /// The person asked for a country, and the router chooses its own.
    Country,
    /// The person picked a server by hand, and the router would replace it.
    Picked,
    /// Something here is not a plain site name, and the router knows only names.
    Unnamed,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Group {
    pub hosts: BTreeSet<String>,
    pub kept: Option<Kept>,
}

/// Which sites go through which group. The first rule about a site wins.
pub fn groups(
    config: &Value,
    policy: &SitePolicy,
    main_country: bool,
    picked: &BTreeMap<String, String>,
) -> BTreeMap<String, Group> {
    let mut seen = BTreeSet::new();
    let mut found = BTreeMap::<String, Group>::new();
    for rule in config["routing"]["rules"].as_array().into_iter().flatten() {
        let check = rule["inboundTag"].as_array().is_some_and(|tags| {
            tags.iter().all(|tag| {
                tag.as_str()
                    .is_some_and(|tag| tag.starts_with("bez-canary-"))
            })
        });
        if check {
            continue;
        }
        let names = rule["domain"].as_array().map(|rows| {
            rows.iter()
                .map(|row| row.as_str().unwrap_or_default())
                .collect::<Vec<_>>()
        });
        let plain = |name: &str| {
            name.strip_prefix("domain:")
                .or_else(|| name.strip_prefix("full:"))
                .map(str::to_owned)
        };
        let fresh = names
            .iter()
            .flatten()
            .filter(|name| seen.insert(name.to_string()))
            .filter_map(|name| plain(name))
            .collect::<Vec<_>>();
        let Some(tag) = rule["balancerTag"].as_str() else {
            continue;
        };
        let unnamed = rule.get("inboundTag").is_some()
            || rule.get("ip").is_some()
            || names.is_none_or(|names| names.iter().any(|name| plain(name).is_none()));
        let group = found.entry(tag.to_owned()).or_insert(Group {
            hosts: BTreeSet::new(),
            kept: None,
        });
        group.hosts.extend(fresh);
        if unnamed {
            group.kept = Some(Kept::Unnamed);
        }
    }
    for (tag, group) in &mut found {
        match policy.groups.iter().find(|row| site_group_tag(row) == *tag) {
            Some(row) if row.egress_guard.is_some() => group.kept = Some(Kept::Guard),
            Some(row) if row.country.as_str() != "auto" => group.kept = Some(Kept::Country),
            None if main_country => group.kept = Some(Kept::Country),
            _ if picked.contains_key(tag) => group.kept = Some(Kept::Picked),
            _ => {}
        }
    }
    found.retain(|_, group| !group.hosts.is_empty() || group.kept.is_some());
    found
}

/// Addresses that a router gives instead of the real one of a site.
fn stands_in(address: Ipv4Addr) -> bool {
    let [a, b, ..] = address.octets();
    address.is_documentation() || address.is_private() || (a == 198 && (b == 18 || b == 19))
}
/// The entrance, when the router gives the same one for every site that it
/// carries. `None` for a router that carries nothing or answers in two ways.
pub fn entrance(answers: &BTreeMap<String, Vec<Ipv4Addr>>) -> Option<Ipv4Addr> {
    let found = answers
        .values()
        .filter(|row| row.len() == 1 && stands_in(row[0]))
        .map(|row| row[0])
        .collect::<BTreeSet<_>>();
    (found.len() == 1).then(|| found.into_iter().next())?
}
/// Sites of a group that the router would send past the VPN.
pub fn missing(
    group: &Group,
    answers: &BTreeMap<String, Vec<Ipv4Addr>>,
    entrance: Ipv4Addr,
) -> Vec<String> {
    group
        .hosts
        .iter()
        .filter(|host| {
            answers
                .get(*host)
                .is_none_or(|row| row.as_slice() != [entrance])
        })
        .cloned()
        .collect()
}

/// What is known about the router and one group at this moment.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Seen {
    /// No answer, or one of another network or too old.
    NoRouter,
    /// Somebody answered, but not with a key that the owner trusts.
    Unsigned,
    /// These sites the router does not send through the VPN.
    Missing(Vec<String>),
    /// A site of the group did not open through the router.
    Failed(String),
    Opened,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Carrier {
    #[default]
    Own,
    Router,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Standing {
    pub carrier: Carrier,
    good: u8,
    bad: u8,
    rest_until_ms: u64,
}
impl Standing {
    /// The engine already points at the router: the program was restarted.
    pub fn found_at_router() -> Self {
        Self {
            carrier: Carrier::Router,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Why {
    pub code: &'static str,
    pub text: String,
}
fn why(code: &'static str, text: impl Into<String>) -> Why {
    Why {
        code,
        text: text.into(),
    }
}

fn first_names(hosts: &[String]) -> String {
    let shown = hosts.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    match hosts.len().saturating_sub(3) {
        0 => shown,
        more => format!("{shown} и ещё {more}"),
    }
}

/// Who carries the group from now on. Leaving takes several good tries in a
/// row; coming back takes two bad ones, or one silence of the router.
pub fn decide(before: Standing, group: &Group, seen: &Seen, now: u64) -> (Standing, Why) {
    let own = |rest_until_ms| Standing {
        rest_until_ms,
        ..Standing::default()
    };
    let rest = before.rest_until_ms;
    if let Some(kept) = group.kept {
        let why = match kept {
            Kept::Guard => why("guard", "Для этих сайтов включена защита, поэтому VPN держит сам компьютер"),
            Kept::Country => why("country", "Для этих сайтов выбрана страна, а роутер выбирает её сам. VPN держит компьютер"),
            Kept::Picked => why("picked", "Для этих сайтов сервер выбран вручную, поэтому VPN держит компьютер"),
            Kept::Unnamed => why("addresses", "Часть этой группы задана адресами, а роутер различает только имена сайтов. VPN держит компьютер"),
        };
        return (own(rest), why);
    }
    match seen {
        Seen::NoRouter => (
            own(rest),
            why(
                "no-router",
                "Роутер с VPN не отвечает, VPN держит компьютер",
            ),
        ),
        Seen::Unsigned => (
            own(rest),
            why(
                "unsigned",
                "Роутер сообщил о VPN, но подпись не подтверждена. VPN держит компьютер",
            ),
        ),
        Seen::Missing(hosts) => (
            own(rest),
            why(
                "missing",
                format!(
                    "Роутер не ведёт через VPN: {}. VPN для группы держит компьютер",
                    first_names(hosts)
                ),
            ),
        ),
        Seen::Failed(host) => {
            let bad = before.bad.saturating_add(1);
            let next = match before.carrier {
                Carrier::Router if bad < FAILURES_TO_RETURN => Standing {
                    good: 0,
                    bad,
                    ..before
                },
                Carrier::Router => own(now.saturating_add(REST_MS)),
                Carrier::Own => own(rest),
            };
            let text = match next.carrier {
                Carrier::Router => format!("{host} не открылся через роутер, проверяем ещё раз"),
                Carrier::Own => format!("{host} не открывается через роутер, VPN держит компьютер"),
            };
            (next, why("failed", text))
        }
        Seen::Opened => {
            let good = before.good.saturating_add(1);
            let leaves = before.carrier == Carrier::Router
                || (good >= SUCCESSES_TO_LEAVE && now >= before.rest_until_ms);
            let next = Standing {
                carrier: if leaves {
                    Carrier::Router
                } else {
                    Carrier::Own
                },
                good: good.min(SUCCESSES_TO_LEAVE),
                bad: 0,
                rest_until_ms: rest,
            };
            let why = if leaves {
                why(
                    "router",
                    "VPN для этих сайтов держит роутер, компьютер передаёт их ему",
                )
            } else {
                why(
                    "trying",
                    "Роутер ведёт VPN и отвечает, проверяем его перед передачей сайтов",
                )
            };
            (next, why)
        }
    }
}

#[cfg(test)]
mod tests;
