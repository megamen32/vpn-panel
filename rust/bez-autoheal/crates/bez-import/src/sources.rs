//! Several subscriptions side by side: the person's own one from the panel and
//! those of other VPNs. Pure: a change turns one state into the next, and
//! `mix` turns the panel's configuration and the state into the one to run.
use crate::{answer::Plan, render, Imported, Skipped};
use bez_domain::except_country::ExceptCountry;
use bez_domain::is_server_protocol;
use bez_domain::reserve::{self, is_reserve, Reserve};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const SCHEMA: u32 = 1;
const MAX_SOURCES: usize = 20;
/// Every server gets its own check, so a list of thousands would cost more
/// traffic than the person uses. The page says how many are in use.
const MAX_SERVERS_IN_USE: usize = 60;

/// Which servers the automatic choice may take.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(from = "String", into = "String")]
pub enum Choice {
    #[default]
    All,
    /// Only the servers of the panel, as before the import.
    Own,
    One(String),
}
impl From<String> for Choice {
    fn from(value: String) -> Self {
        match value.as_str() {
            "all" => Self::All,
            "own" => Self::Own,
            _ => Self::One(value),
        }
    }
}
impl From<Choice> for String {
    fn from(value: Choice) -> Self {
        match value {
            Choice::All => "all".into(),
            Choice::Own => "own".into(),
            Choice::One(id) => id,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Kept {
    pub tag: String,
    pub name: String,
    pub protocol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub outbound: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Source {
    pub id: String,
    pub name: String,
    /// Absent for servers pasted as text: there is nothing to refresh.
    #[serde(default)]
    pub url: Option<String>,
    pub updated_at_ms: u64,
    pub checked_at_ms: u64,
    /// Why the last refresh failed. The servers of the last good one stay.
    #[serde(default)]
    pub failure: Option<String>,
    /// What is left of the plan, when the provider tells.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan: Option<Plan>,
    pub servers: Vec<Kept>,
    pub skipped: Vec<Skipped>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Sources {
    pub schema: u32,
    #[serde(default)]
    pub choice: Choice,
    pub sources: Vec<Source>,
}
impl Default for Sources {
    fn default() -> Self {
        Self {
            schema: SCHEMA,
            choice: Choice::All,
            sources: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    Add {
        name: String,
        url: Option<String>,
        at_ms: u64,
        plan: Option<Plan>,
        imported: Imported,
    },
    /// Another program on this computer for the time when no server works.
    AddReserve {
        name: String,
        at_ms: u64,
        reserve: Reserve,
    },
    Refresh {
        id: String,
        at_ms: u64,
        plan: Option<Plan>,
        imported: Imported,
    },
    RefreshFailed {
        id: String,
        at_ms: u64,
        reason: String,
    },
    /// Servers the engine refused, each with its reason.
    Refuse(Vec<(String, String)>),
    Rename {
        id: String,
        name: String,
    },
    Remove {
        id: String,
    },
    Choose(Choice),
}

/// The same address gives the same source, so adding it twice is noticed.
fn source_id(url: Option<&str>, imported: &Imported) -> String {
    let text = url.map(str::to_owned).unwrap_or_else(|| {
        imported
            .servers
            .iter()
            .map(render::identity)
            .collect::<String>()
    });
    format!("source-{}", render::fingerprint(&text))
}

fn kept(imported: Imported) -> (Vec<Kept>, Vec<Skipped>) {
    let servers = imported
        .servers
        .into_iter()
        .map(|server| Kept {
            tag: render::tag(&server),
            protocol: server.login.protocol().into(),
            note: server.note.map(str::to_owned),
            outbound: render::outbound(&server),
            name: server.name,
        })
        .collect();
    (servers, imported.skipped)
}

/// What 1.5 has saved, without the servers that only sing-box could reach.
// REMOVE_AFTER(2027-06-30): until then clients of 1.5 update.
pub fn without_sing_box(mut state: Sources) -> Sources {
    for source in &mut state.sources {
        let (gone, stay): (Vec<_>, Vec<_>) = std::mem::take(&mut source.servers)
            .into_iter()
            .map(|server| Kept {
                outbound: reserve::without_sing_box(server.outbound),
                ..server
            })
            .partition(|server| server.outbound["protocol"] == "blackhole");
        source.servers = stay;
        source
            .skipped
            .extend(gone.into_iter().map(|server| Skipped {
                reason: format!("протокол {} не поддерживается", server.protocol),
                name: server.name,
            }));
    }
    state
}

fn source_name(name: &str) -> Result<String, String> {
    crate::clean_name(name).ok_or_else(|| "Дайте подписке название".into())
}

/// A program for the time when no server works, and not a list of servers.
pub fn is_program(source: &Source) -> bool {
    source.servers.iter().any(|server| is_reserve(&server.tag))
}

fn add(state: &mut Sources, source: Source) -> Result<(), String> {
    if let Some(same) = state.sources.iter().find(|old| old.id == source.id) {
        return Err(format!("Эта подписка уже добавлена: «{}»", same.name));
    }
    if state.sources.len() >= MAX_SOURCES {
        return Err(format!("Можно добавить не больше {MAX_SOURCES} подписок"));
    }
    state.sources.push(source);
    Ok(())
}

/// The next state, or a sentence for the person that says why there is none.
pub fn change(state: &Sources, change: Change) -> Result<Sources, String> {
    let mut next = state.clone();
    let place = |id: &str| {
        state
            .sources
            .iter()
            .position(|source| source.id == id)
            .ok_or_else(|| "Такой подписки уже нет".to_string())
    };
    match change {
        Change::Add {
            name,
            url,
            at_ms,
            plan,
            imported,
        } => {
            let id = source_id(url.as_deref(), &imported);
            let (servers, skipped) = kept(imported);
            if servers.is_empty() {
                return Err(match skipped.first() {
                    Some(first) => format!(
                        "Ни один сервер не подошёл. {}: {}",
                        first.name, first.reason
                    ),
                    None => "В подписке нет серверов".into(),
                });
            }
            let source = Source {
                id,
                name: source_name(&name)?,
                url,
                updated_at_ms: at_ms,
                checked_at_ms: at_ms,
                failure: None,
                plan,
                servers,
                skipped,
            };
            add(&mut next, source)?;
        }
        Change::AddReserve {
            name,
            at_ms,
            reserve,
        } => {
            let source = Source {
                id: format!("source-{}", reserve.tag()),
                name: source_name(&name)?,
                url: None,
                updated_at_ms: at_ms,
                checked_at_ms: at_ms,
                failure: None,
                plan: None,
                servers: vec![Kept {
                    tag: reserve.tag(),
                    name: format!("порт {}", reserve.port),
                    protocol: reserve.protocol().into(),
                    note: None,
                    outbound: reserve.outbound(),
                }],
                skipped: Vec::new(),
            };
            add(&mut next, source)?;
        }
        Change::Refresh {
            id,
            at_ms,
            plan,
            imported,
        } => {
            let source = &mut next.sources[place(&id)?];
            let (servers, skipped) = kept(imported);
            source.checked_at_ms = at_ms;
            // An ended plan is the usual reason for an empty list, so it is
            // kept even when the servers are not.
            source.plan = plan;
            if servers.is_empty() {
                // An empty answer is more often an expired plan or a broken
                // panel than a wish to leave the person without servers.
                source.failure = Some("в новой версии подписки нет подходящих серверов".into());
            } else {
                source.updated_at_ms = at_ms;
                source.failure = None;
                source.servers = servers;
                source.skipped = skipped;
            }
        }
        Change::RefreshFailed { id, at_ms, reason } => {
            let source = &mut next.sources[place(&id)?];
            source.checked_at_ms = at_ms;
            source.failure = Some(reason);
        }
        Change::Refuse(refused) => {
            for source in &mut next.sources {
                let (bad, good) = std::mem::take(&mut source.servers)
                    .into_iter()
                    .partition::<Vec<_>, _>(|server| {
                        refused.iter().any(|(tag, _)| *tag == server.tag)
                    });
                source.servers = good;
                source.skipped.extend(bad.into_iter().map(|server| {
                    Skipped {
                        reason: refused
                            .iter()
                            .find(|(tag, _)| *tag == server.tag)
                            .map(|(_, reason)| reason.clone())
                            .unwrap_or_default(),
                        name: server.name,
                    }
                }));
            }
        }
        Change::Rename { id, name } => {
            next.sources[place(&id)?].name = source_name(&name)?;
        }
        Change::Remove { id } => {
            next.sources.remove(place(&id)?);
            if next.choice == Choice::One(id) {
                next.choice = Choice::All;
            }
        }
        Change::Choose(choice) => {
            if let Choice::One(id) = &choice {
                place(id)?;
            }
            next.choice = choice;
        }
    }
    Ok(next)
}

/// After the engine had its say: a refresh that left nothing usable changes
/// nothing but the note, and a new subscription without usable servers is not
/// added at all.
pub fn keep_working(before: &Sources, mut after: Sources) -> Result<Sources, String> {
    const REFUSED: &str = "движок не принял ни одного сервера из новой версии подписки";
    for source in &mut after.sources {
        if !source.servers.is_empty() {
            continue;
        }
        let old = before
            .sources
            .iter()
            .find(|old| old.id == source.id && !old.servers.is_empty())
            .ok_or_else(|| {
                format!(
                    "Движок не принял ни одного сервера из подписки «{}»",
                    source.name
                )
            })?;
        *source = Source {
            checked_at_ms: source.checked_at_ms,
            plan: source.plan.clone(),
            failure: Some(REFUSED.into()),
            ..old.clone()
        };
    }
    Ok(after)
}

/// Servers of other subscriptions that take part, without repeats, a fair
/// share of each source first, and programs of this computer after them all.
pub fn in_use(state: &Sources) -> Vec<&Kept> {
    let active = state
        .sources
        .iter()
        .filter(|source| match &state.choice {
            Choice::All => true,
            Choice::Own => false,
            Choice::One(id) => source.id == *id,
        })
        .collect::<Vec<_>>();
    let longest = active
        .iter()
        .map(|source| source.servers.len())
        .max()
        .unwrap_or(0);
    let programs = active
        .iter()
        .filter(|source| is_program(source))
        .flat_map(|source| source.servers.iter())
        .collect::<Vec<_>>();
    let mut seen = BTreeSet::new();
    (0..longest)
        .flat_map(|row| active.iter().filter_map(move |s| s.servers.get(row)))
        .filter(|server| !is_reserve(&server.tag) && seen.insert(server.tag.as_str()))
        .take(MAX_SERVERS_IN_USE)
        .chain(programs)
        .collect()
}

/// The person's name for a server of another subscription.
pub fn label(state: &Sources, tag: &str) -> Option<String> {
    state.sources.iter().find_map(|source| {
        source
            .servers
            .iter()
            .find(|server| server.tag == tag)
            .map(|server| format!("{} · {}", server.name, source.name))
    })
}

fn is_main(balancer: &Value) -> bool {
    matches!(balancer["tag"].as_str(), Some("bez-de" | "bez-all"))
}

/// The panel's configuration with the servers of other subscriptions.
///
/// With all sources the main choice gets them in addition, and a group that
/// asks for a country keeps its own servers. With one source nothing of the
/// panel's servers is left, so no traffic can go through them by accident.
pub fn mix(base: &Value, state: &Sources) -> Value {
    let servers = in_use(state);
    let only = matches!(state.choice, Choice::One(_));
    if servers.is_empty() && !only {
        return base.clone();
    }
    // Nothing left in the only source means no way out, never the panel's
    // servers that the person has just excluded.
    let tags = if servers.is_empty() {
        vec![json!("block")]
    } else {
        servers.iter().map(|server| json!(server.tag)).collect()
    };
    let mut config = base.clone();
    if let Some(outbounds) = config["outbounds"].as_array_mut() {
        outbounds.retain(|outbound| !only || !is_server_protocol(outbound["protocol"].as_str()));
        // The first outbound takes traffic that no rule names, so the new
        // ones go to the end.
        outbounds.extend(servers.iter().map(|server| server.outbound.clone()));
    }
    for balancer in config["routing"]["balancers"]
        .as_array_mut()
        .into_iter()
        .flatten()
    {
        if only {
            balancer["selector"] = json!(tags);
            balancer["fallbackTag"] = tags[0].clone();
        } else if is_main(balancer) {
            if let Some(selector) = balancer["selector"].as_array_mut() {
                // Before the first panel server exists, "block" stands here.
                selector.retain(|tag| tag != "block");
                selector.extend(tags.iter().cloned());
                let first = selector[0].clone();
                if balancer["fallbackTag"].is_null() || balancer["fallbackTag"] == "block" {
                    balancer["fallbackTag"] = first;
                }
            }
        }
    }
    config
}

/// Separate rules: a destination can match by domain OR by address.
/// Keep the legacy RU file names; the panel can serve RU-only databases.
fn country_direct_rules(country: ExceptCountry) -> [Value; 2] {
    use bez_domain::except_country::{GEOIP_ASSET, GEOSITE_ASSET};
    let (domain, ip) = match country {
        ExceptCountry::Russia => ("geosite:category-ru".into(), "geoip:ru".into()),
        ExceptCountry::China => (
            format!("ext:{GEOSITE_ASSET}:cn"),
            format!("ext:{GEOIP_ASSET}:cn"),
        ),
        ExceptCountry::Iran => (
            format!("ext:{GEOSITE_ASSET}:category-ir"),
            format!("ext:{GEOIP_ASSET}:ir"),
        ),
    };
    [
        json!({"type": "field", "domain": [domain], "outboundTag": "direct"}),
        json!({"type": "field", "ip": [ip], "outboundTag": "direct"}),
    ]
}

/// Add the country exception to the panel's full profile without changing
/// its outbounds, route catalogue binding, or catch-all proxy rule.
pub fn with_country_exception(mut base: Value, country: ExceptCountry) -> Value {
    if let Some(rules) = base["routing"]["rules"].as_array_mut() {
        let start = rules
            .iter()
            .position(|rule| rule["balancerTag"].is_string())
            .unwrap_or(rules.len());
        rules.splice(start..start, country_direct_rules(country));
    }
    base
}

/// The configuration of a client without a panel account: no servers of its
/// own, the same ports and the same meaning of the profiles.
pub fn own_base(profile: &str) -> Value {
    let main = if profile == "smart" {
        "bez-de"
    } else {
        "bez-all"
    };
    let sniffing =
        json!({"enabled": true, "destOverride": ["http", "tls", "quic"], "routeOnly": true});
    let rules = [
        json!({"type": "field", "ip": [
            "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
            "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
            "::1/128", "fc00::/7", "fe80::/10"
        ], "outboundTag": "direct"}),
        json!({"type": "field", "domain": ["domain:local", "domain:lan", "full:localhost"], "outboundTag": "direct"}),
    ]
    .into_iter()
    .chain(
        ExceptCountry::from_profile(profile)
            .into_iter()
            .flat_map(country_direct_rules),
    )
    .chain([json!({"type": "field", "network": "tcp,udp", "balancerTag": main})])
    .collect::<Vec<_>>();
    json!({
        "log": {"loglevel": "warning"},
        "inbounds": [
            {"tag": "socks-in", "port": 10808, "listen": "127.0.0.1", "protocol": "socks",
             "settings": {"auth": "noauth", "udp": true}, "sniffing": sniffing},
            {"tag": "http-in", "port": 10809, "listen": "127.0.0.1", "protocol": "http", "sniffing": sniffing}
        ],
        "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
        "observatory": {"subjectSelector": [], "probeUrl": "https://www.gstatic.com/generate_204",
            "probeInterval": "10s", "enableConcurrency": true},
        "routing": {
            "domainStrategy": "AsIs",
            "rules": rules,
            "balancers": [{"tag": main, "selector": ["block"], "fallbackTag": "block", "strategy": {"type": "leastPing"}}]
        }
    })
}

/// Which of the servers the engine refuses. `accepts` answers for a whole
/// list, so a good list costs one question and one bad server about log2(n).
pub fn refused<T: Clone, E>(
    servers: &[T],
    accepts: &mut impl FnMut(&[T]) -> Result<bool, E>,
) -> Result<Vec<T>, E> {
    if servers.is_empty() || accepts(servers)? {
        return Ok(Vec::new());
    }
    if servers.len() == 1 {
        return Ok(servers.to_vec());
    }
    let (left, right) = servers.split_at(servers.len() / 2);
    let mut bad = refused(left, accepts)?;
    bad.extend(refused(right, accepts)?);
    Ok(bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TROJAN: &str = "trojan://one@a.example.org:443?sni=a.example.org#A";
    const MIXED: &str = "trojan://two@b.example.org:443?sni=b.example.org#B\n\
        ss://YWVzLTI1Ni1nY206c2VjcmV0@c.example.org:8388#C\n\
        ssr://d.example.org:443#D";

    fn add(state: &Sources, name: &str, url: &str, text: &str) -> Sources {
        change(
            state,
            Change::Add {
                name: name.into(),
                url: Some(url.into()),
                at_ms: 10,
                plan: None,
                imported: crate::read(text).unwrap(),
            },
        )
        .unwrap()
    }
    fn two() -> Sources {
        let one = add(
            &Sources::default(),
            "Первая",
            "https://one.example/s",
            TROJAN,
        );
        add(&one, "Вторая", "https://two.example/s", MIXED)
    }
    fn panel() -> Value {
        json!({
            "outbounds": [{"tag": "de-own", "protocol": "vless"}, {"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}],
            "routing": {"rules": [], "balancers": [
                {"tag": "bez-de", "selector": ["de-own"], "fallbackTag": "de-own"},
                {"tag": "bez-ai-us", "selector": ["us-own"], "fallbackTag": "us-own"}
            ]}
        })
    }
    fn with_program(state: &Sources) -> Sources {
        change(
            state,
            Change::AddReserve {
                name: "WhiteTransport".into(),
                at_ms: 10,
                reserve: Reserve::read("socks5://127.0.0.1:1080").unwrap(),
            },
        )
        .unwrap()
    }

    // Protects: the program stands last in the main choice only, and never
    // becomes the fallback while there is a server.
    #[test]
    fn a_program_comes_after_every_server() {
        let state = add(
            &with_program(&Sources::default()),
            "Первая",
            "https://one.example/s",
            TROJAN,
        );
        assert_eq!(in_use(&state).last().unwrap().tag, "reserve-socks-1080");
        let config = mix(&own_base("smart"), &state);
        let main = &config["routing"]["balancers"][0];
        assert!(main["fallbackTag"].as_str().unwrap().starts_with("import-"));
        let config = mix(&panel(), &state);
        let choices = &config["routing"]["balancers"];
        assert_eq!(choices[0]["selector"][2], "reserve-socks-1080");
        assert_eq!(choices[1]["selector"], json!(["us-own"]));
        assert!(change(
            &state,
            Change::AddReserve {
                name: "Ещё раз".into(),
                at_ms: 11,
                reserve: Reserve::read("socks5://127.0.0.1:1080").unwrap(),
            }
        )
        .unwrap_err()
        .contains("уже добавлена"));
    }
    // Protects: after an update from 1.5 the program is still the last way, and
    // a server of TUIC is named among those that are not taken.
    #[test]
    fn what_1_5_has_saved_is_read_without_sing_box() {
        let now = with_program(&Sources::default());
        let mut old = now.clone();
        let door = |tag: &str, beyond: Value| json!({"tag": tag, "protocol": "vless", "bezBeyond": beyond});
        let servers = &mut old.sources[0].servers;
        servers[0].outbound = door(
            "reserve-socks-1080",
            json!({"type": "socks", "server": "127.0.0.1", "server_port": 1080}),
        );
        servers.push(Kept {
            tag: "import-a".into(),
            name: "Токио".into(),
            protocol: "TUIC".into(),
            note: None,
            outbound: door("import-a", json!({"type": "tuic", "server": "tu.example"})),
        });
        let read = without_sing_box(old);
        assert_eq!(read.sources[0].servers, now.sources[0].servers);
        assert_eq!(read.sources[0].skipped[0].name, "Токио");
        assert_eq!(without_sing_box(now.clone()), now);
    }
    fn tags(config: &Value) -> Vec<&str> {
        config["outbounds"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["tag"].as_str().unwrap())
            .collect()
    }

    /// Protects the promise that an unsupported server is named, not lost.
    #[test]
    fn a_server_the_engine_cannot_run_is_skipped_with_a_reason() {
        let state = two();
        assert_eq!(state.sources[1].servers.len(), 2);
        assert_eq!(state.sources[1].skipped[0].name, "D");
        assert!(state.sources[1].skipped[0].reason.contains("ssr"));
        let lone = change(
            &Sources::default(),
            Change::Add {
                name: "x".into(),
                url: None,
                at_ms: 1,
                plan: None,
                imported: crate::read("ssr://d.example.org:443#D").unwrap(),
            },
        );
        assert!(lone.unwrap_err().contains("ssr"));
    }

    /// Protects the person's own subscription: it works beside the others, is
    /// not touched by "own", and is fully out of the way with one source.
    #[test]
    fn the_choice_decides_whose_servers_carry_traffic() {
        let state = two();
        let all = mix(&panel(), &state);
        assert_eq!(tags(&all)[..3], ["de-own", "direct", "block"]);
        assert_eq!(tags(&all).len(), 6);
        assert_eq!(
            all["routing"]["balancers"][0]["selector"]
                .as_array()
                .unwrap()
                .len(),
            4
        );
        assert_eq!(all["routing"]["balancers"][0]["fallbackTag"], "de-own");
        assert_eq!(
            all["routing"]["balancers"][1],
            panel()["routing"]["balancers"][1]
        );

        let own = change(&state, Change::Choose(Choice::Own)).unwrap();
        assert_eq!(mix(&panel(), &own), panel());

        let id = state.sources[0].id.clone();
        let one = change(&state, Change::Choose(Choice::One(id.clone()))).unwrap();
        let config = mix(&panel(), &one);
        assert_eq!(
            tags(&config),
            ["direct", "block", state.sources[0].servers[0].tag.as_str()]
        );
        for balancer in config["routing"]["balancers"].as_array().unwrap() {
            assert_eq!(
                balancer["selector"],
                json!([state.sources[0].servers[0].tag])
            );
        }
        let gone = change(&one, Change::Remove { id }).unwrap();
        assert_eq!(gone.choice, Choice::All);
        assert_eq!(gone.sources.len(), 1);
    }

    /// Protects a working connection from a provider's bad day.
    #[test]
    fn a_failed_or_empty_refresh_keeps_the_last_servers() {
        let state = two();
        let id = state.sources[0].id.clone();
        let failed = change(
            &state,
            Change::RefreshFailed {
                id: id.clone(),
                at_ms: 20,
                reason: "нет связи".into(),
            },
        )
        .unwrap();
        assert_eq!(failed.sources[0].servers, state.sources[0].servers);
        assert_eq!(failed.sources[0].updated_at_ms, 10);
        let empty = change(
            &failed,
            Change::Refresh {
                id: id.clone(),
                at_ms: 30,
                plan: None,
                imported: Imported::default(),
            },
        )
        .unwrap();
        assert_eq!(empty.sources[0].servers, state.sources[0].servers);
        assert!(empty.sources[0].failure.is_some());
        let good = change(
            &empty,
            Change::Refresh {
                id,
                at_ms: 40,
                plan: None,
                imported: crate::read(MIXED).unwrap(),
            },
        )
        .unwrap();
        assert_eq!(
            (good.sources[0].servers.len(), good.sources[0].updated_at_ms),
            (2, 40)
        );
        assert_eq!(good.sources[0].failure, None);
    }

    /// Protects the choice of one subscription: when it has nothing left, the
    /// traffic stops instead of going through the servers that were excluded.
    #[test]
    fn a_refresh_the_engine_refuses_never_opens_the_way_through_other_servers() {
        let state = two();
        let id = state.sources[0].id.clone();
        let one = change(&state, Change::Choose(Choice::One(id))).unwrap();
        let tag = one.sources[0].servers[0].tag.clone();
        let empty = change(&one, Change::Refuse(vec![(tag, "плохие".into())])).unwrap();
        let config = mix(&panel(), &empty);
        assert_eq!(tags(&config), ["direct", "block"]);
        for balancer in config["routing"]["balancers"].as_array().unwrap() {
            assert_eq!(balancer["selector"], json!(["block"]));
        }
        let kept = keep_working(&one, empty.clone()).unwrap();
        assert_eq!(kept.sources[0].servers, one.sources[0].servers);
        assert!(kept.sources[0].failure.is_some());
        assert!(keep_working(&Sources::default(), empty).is_err());
    }

    #[test]
    fn the_same_address_is_not_added_twice() {
        let again = change(
            &two(),
            Change::Add {
                name: "Ещё раз".into(),
                url: Some("https://one.example/s".into()),
                at_ms: 1,
                plan: None,
                imported: crate::read(MIXED).unwrap(),
            },
        );
        assert_eq!(again.unwrap_err(), "Эта подписка уже добавлена: «Первая»");
    }

    /// Protects a client without a panel account: it still has servers.
    #[test]
    fn a_client_without_an_account_runs_on_other_subscriptions_alone() {
        for (profile, main) in [("smart", "bez-de"), ("all", "bez-all"), ("ru", "bez-all")] {
            let config = mix(&own_base(profile), &two());
            let balancer = &config["routing"]["balancers"][0];
            assert_eq!(balancer["tag"], main);
            assert_eq!(balancer["selector"].as_array().unwrap().len(), 3);
            assert_ne!(balancer["fallbackTag"], "block");
            assert_eq!(
                config["routing"]["rules"]
                    .as_array()
                    .unwrap()
                    .last()
                    .unwrap()["balancerTag"],
                main
            );
        }
    }

    #[test]
    fn a_long_list_shares_the_limit_between_sources() {
        let many = |host: &str| {
            (0..80)
                .map(|i| format!("trojan://p{i}@{host}{i}.example.org:443#n{i}\n"))
                .collect::<Vec<_>>()
                .concat()
        };
        let state = add(
            &add(&Sources::default(), "а", "https://a.example", &many("a")),
            "б",
            "https://b.example",
            &many("b"),
        );
        let used = in_use(&state);
        assert_eq!(used.len(), MAX_SERVERS_IN_USE);
        assert_eq!(
            used.iter()
                .filter(|s| state.sources[0].servers.contains(s))
                .count(),
            30
        );
    }

    #[test]
    fn one_bad_server_is_found_without_asking_about_each() {
        let servers = (0..60).collect::<Vec<_>>();
        let mut asked = 0;
        let bad = refused(&servers, &mut |part: &[i32]| {
            asked += 1;
            Ok::<_, ()>(!part.contains(&41))
        });
        assert_eq!(bad, Ok(vec![41]));
        assert!(asked < 15, "asked {asked} times");
    }

    /// Protects the reason why a list became empty: the plan has ended.
    #[test]
    fn a_refresh_brings_the_plan_even_without_servers() {
        let state = two();
        let plan = Some(Plan {
            used_bytes: 5,
            total_bytes: Some(5),
            ends_at_ms: Some(7),
        });
        let refresh = |plan: Option<Plan>, imported| {
            let id = state.sources[0].id.clone();
            let next = Change::Refresh {
                id,
                at_ms: 20,
                plan,
                imported,
            };
            change(&state, next).unwrap().sources.remove(0)
        };
        let ended = refresh(plan.clone(), Imported::default());
        assert_eq!(ended.plan, plan);
        assert_eq!(ended.servers, state.sources[0].servers);
        assert!(ended.failure.is_some());
        // The file of a version that knew no plans is still read.
        let text = serde_json::to_string(&state).unwrap();
        assert!(!text.contains("plan"));
        assert_eq!(serde_json::from_str::<Sources>(&text).unwrap(), state);
    }

    #[test]
    fn the_state_survives_a_round_trip_through_the_file() {
        let state = change(&two(), Change::Choose(Choice::Own)).unwrap();
        let text = serde_json::to_string(&state).unwrap();
        assert!(text.contains("\"choice\":\"own\""));
        assert_eq!(serde_json::from_str::<Sources>(&text).unwrap(), state);
    }
}
