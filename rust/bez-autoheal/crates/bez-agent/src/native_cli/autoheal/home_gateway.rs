//! Hands groups of sites to the router above and takes them back.
//!
//! The decisions are in `bez_core::policy::home_gateway`. This file asks the
//! router about the names, opens a site through it and points the running
//! engine. Nothing here outlives a restart of the engine: it starts with its own
//! servers, and the router has to earn the sites again.
use super::engine::{observe, read_context};
use super::*;
use bez_core::policy::home_gateway::{self as gateway, Carrier, Entrance, Seen, Standing, Why};
use std::net::Ipv4Addr;
use std::sync::{Mutex, OnceLock};

/// The router that answered, as this computer reaches it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct RouterDoor {
    pub(crate) interface: String,
    pub(crate) router: String,
    pub(crate) source: String,
}

/// Kept next to the settings, so that every new configuration has the exit.
const SAVED: &str = "home-gateway.json";
/// What the last look said, for a program that is not the scheduler.
const SEEN: &str = "home-gateway-seen.json";
const SEEN_AGAIN_MS: u64 = 300_000;
const ANSWERS_VALID: Duration = Duration::from_secs(600);
/// A new exit needs a restart of the engine, so it is not added often.
const PLACING_PAUSE: Duration = Duration::from_secs(3_600);
const NAMES_AT_ONCE: usize = 40;
const SITES_TO_TRY: usize = 3;

type Answers = BTreeMap<String, Vec<Ipv4Addr>>;

#[derive(Default)]
struct Memory {
    standings: BTreeMap<String, Standing>,
    /// What the engine used before a group went to the router.
    previous: BTreeMap<String, String>,
    /// The site that opened last time is asked first.
    opened: BTreeMap<String, String>,
    answers: Option<(String, Instant, Answers)>,
    placed_at: Option<Instant>,
}
fn memory() -> &'static Mutex<Memory> {
    static MEMORY: OnceLock<Mutex<Memory>> = OnceLock::new();
    MEMORY.get_or_init(Mutex::default)
}

pub(in crate::native_cli) fn saved(root: &Path) -> Result<Option<Entrance>> {
    Ok(serde_json::from_value(optional_json(
        &root.join(SAVED),
        Value::Null,
    )?)?)
}

/// `name TTL IN A address` lines of dig. An alias has no address of its own.
fn addresses(output: &str) -> Answers {
    let mut found = Answers::new();
    for line in output.lines() {
        let fields = line.split_whitespace().collect::<Vec<_>>();
        if let [name, _, "IN", "A", address] = fields.as_slice() {
            if let Ok(address) = address.parse() {
                found
                    .entry(name.trim_end_matches('.').to_ascii_lowercase())
                    .or_default()
                    .push(address);
            }
        }
    }
    found
}
fn dns_question(host: &str) -> String {
    // OpenWrt does not forward dotless queries. Test a name *inside* the
    // protected single-label suffix, not the public suffix apex.
    if host == "ua" {
        "dns-policy-check.ua".into()
    } else {
        host.into()
    }
}

fn ask_router(door: &RouterDoor, hosts: &BTreeSet<String>) -> Answers {
    let server = format!("@{}", door.router);
    let hosts = hosts.iter().collect::<Vec<_>>();
    let mut found = Answers::new();
    for part in hosts.chunks(NAMES_AT_ONCE) {
        let mut args = vec![
            "HOME=/var/empty",
            "/usr/bin/dig",
            "-b",
            &door.source,
            &server,
            "+noall",
            "+answer",
            "+tries=1",
            "+time=1",
            "+noedns",
        ];
        let questions = part
            .iter()
            .map(|host| dns_question(host))
            .collect::<Vec<_>>();
        args.extend(questions.iter().flat_map(|host| [host.as_str(), "A"]));
        if let Ok(result) = run(Path::new("/usr/bin/env"), &args, None, 20) {
            let answers = addresses(&result.stdout);
            found.extend(part.iter().zip(&questions).filter_map(|(host, question)| {
                answers
                    .get(question)
                    .map(|ips| ((*host).clone(), ips.clone()))
            }));
        }
    }
    found
}

/// The certificate of the site is checked, so an answer comes from the site.
fn opens(door: &RouterDoor, address: Ipv4Addr, url: &str, codes: Option<&BTreeSet<u16>>) -> bool {
    let Some(host) = url.split('/').nth(2) else {
        return false;
    };
    let resolve = format!("{host}:443:{address}");
    run(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--silent",
            "--noproxy",
            "*",
            "--proto",
            "=https",
            "--interface",
            &door.interface,
            "--resolve",
            &resolve,
            "--connect-timeout",
            "4",
            "--max-time",
            "8",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            url,
        ],
        None,
        10,
    )
    .ok()
    .filter(|result| result.status == 0)
    .and_then(|result| result.stdout.trim().parse::<u16>().ok())
    .is_some_and(|code| match codes {
        Some(codes) => codes.contains(&code),
        None => (200..500).contains(&code) && code != 451,
    })
}

/// Addresses to open: the check of the group when its site is in the group,
/// otherwise some of its sites, with the one that opened before in front.
fn trials(
    group: &gateway::Group,
    policy: &GroupPolicy,
    last: Option<&String>,
    turn: usize,
) -> Vec<(String, Option<BTreeSet<u16>>)> {
    let inside = |url: &str| {
        url.split('/').nth(2).is_some_and(|host| {
            group
                .hosts
                .iter()
                .any(|name| host == name || host.ends_with(&format!(".{name}")))
        })
    };
    if let Some(check) = policy
        .service
        .iter()
        .chain([&policy.witness])
        .find(|check| inside(&check.url))
    {
        return vec![(check.url.clone(), Some(check.accepted_statuses.clone()))];
    }
    let names = group
        .hosts
        .iter()
        .filter(|host| host.contains('.'))
        .collect::<Vec<_>>();
    let start = turn * SITES_TO_TRY % names.len().max(1);
    last.into_iter()
        .chain(
            names
                .iter()
                .copied()
                .cycle()
                .skip(start)
                .take(names.len().min(SITES_TO_TRY)),
        )
        .map(|host| (format!("https://{host}/"), None))
        .collect()
}

/// Points the engine and believes only what it answers afterwards.
fn point(root: &Path, group: &str, target: &str) -> Result<()> {
    let Some(_lock) = RuntimeLock::try_acquire(root)? else {
        return Err("another change of the client is running".into());
    };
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
            target,
        ],
        None,
        3,
    )?;
    let now = observe(root, group)?.override_tag;
    let expected = (target != "-r").then_some(target);
    (now.as_deref() == expected)
        .then_some(())
        .ok_or_else(|| "the engine did not confirm the change".into())
}

/// Saves the exit for `install`, which reads it from there. A failure leaves
/// what was saved before, so an exit that never ran is not brought back later.
fn save_for(root: &Path, entrance: &Entrance, install: impl FnOnce() -> Result<()>) -> Result<()> {
    let path = root.join(SAVED);
    let before = saved(root)?;
    atomic_write(&path, &serde_json::to_vec(entrance)?)?;
    install().inspect_err(|_| {
        let restored = match before {
            Some(before) => serde_json::to_vec(&before)
                .map_err(Into::into)
                .and_then(|bytes| atomic_write(&path, &bytes)),
            None => fs::remove_file(&path).map_err(Into::into),
        };
        if let Err(error) = restored {
            eprintln!("home gateway: the earlier exit was not restored: {error}");
        }
    })
}

fn place(root: &Path, entrance: &Entrance) -> Result<()> {
    save_for(root, entrance, || {
        let result = run(&native_runner()?, &["routes-refresh"], None, 90)?;
        (result.status == 0)
            .then_some(())
            .ok_or_else(|| "the exit to the router was not added".into())
    })
}

/// Every look is half a minute after the former one: the disk hears of it only
/// when something changed or the saved words grow old.
fn worth_saving(saved: &Value, now: &Value) -> bool {
    let at = |value: &Value| value["atUnixMs"].as_u64().unwrap_or(0);
    saved["groups"] != now["groups"] || at(now).saturating_sub(at(saved)) >= SEEN_AGAIN_MS
}
pub(in crate::native_cli) fn last_seen(root: &Path) -> Value {
    optional_json(&root.join(SEEN), Value::Null).unwrap_or_default()
}

/// `why` speaks of what was decided. It is left out when that did not happen.
fn row(carrier: Carrier, why: Option<&Why>) -> Value {
    json!({"carrier":match carrier {Carrier::Own=>"own",Carrier::Router=>"router"},"why":why})
}

/// One look at the router. `door` is empty without an answer of the router,
/// and `verified` tells whether a key of the owner signed it.
pub(in crate::native_cli) fn tick(door: Option<&RouterDoor>, verified: bool) -> Result<Value> {
    let root = state_dir()?;
    let mut memory = memory().lock().map_err(|_| "home gateway memory")?;
    // Without a trusted router and without groups at it there is nothing to do.
    let trusted = door.filter(|_| verified);
    if trusted.is_none() && memory.standings.is_empty() && saved(&root)?.is_none() {
        return Ok(Value::Null);
    }
    let ctx = read_context(&root, true, false)?;
    let sites = configuration::merged_site_policy(&root)?;
    let countries: country::ExitCountrySettings =
        serde_json::from_value(optional_json(&root.join("exit-country.json"), json!({}))?)?;
    let main_country = country::stored_main_country(&countries, &ctx.identity.profile);
    let groups = gateway::groups(
        &ctx.config,
        &sites,
        main_country != country::ExitCountry::Auto,
        &ctx.picked,
    )
    .into_iter()
    .filter(|(tag, _)| ctx.groups.contains_key(tag))
    .collect::<BTreeMap<_, _>>();
    let hosts = groups
        .values()
        .filter(|group| group.kept.is_none())
        .flat_map(|group| group.hosts.iter().cloned())
        .collect::<BTreeSet<_>>();
    if let Some(door) = trusted {
        let scope = format!(
            "{}\n{}\n{}",
            ctx.identity.network_key, ctx.identity.network_path, ctx.identity.config_revision
        );
        if !memory
            .answers
            .as_ref()
            .is_some_and(|(known, at, _)| *known == scope && at.elapsed() < ANSWERS_VALID)
        {
            memory.answers = Some((scope, Instant::now(), ask_router(door, &hosts)));
        }
    }
    let empty = Answers::new();
    let answers = memory
        .answers
        .as_ref()
        .map_or(&empty, |(_, _, answers)| answers)
        .clone();
    let entrance = trusted.and_then(|door| {
        Some(Entrance {
            address: gateway::entrance(&answers)?,
            interface: door.interface.clone(),
        })
    });
    let ready = entrance
        .as_ref()
        .is_some_and(|entrance| gateway::placed(&ctx.config, entrance));
    let turn = (now_ms() / 30_000) as usize;
    let mut rows = serde_json::Map::new();
    let mut wanted = false;
    for (tag, group) in &groups {
        let observed = observe(&root, tag)?;
        let at_router = observed.override_tag.as_deref() == Some(gateway::TAG);
        let before = match memory.standings.get(tag) {
            Some(standing) if standing.carrier == Carrier::Own || at_router || !ready => *standing,
            // The engine was restarted, or this program was.
            _ if at_router => Standing::found_at_router(),
            _ => Standing::default(),
        };
        let seen = match (trusted, door, &entrance) {
            (Some(_), _, _) if group.kept.is_some() => Seen::NoRouter,
            (Some(door), _, Some(entrance)) => {
                let missing = gateway::missing(group, &answers, entrance.address);
                if missing.is_empty() {
                    let policy = group_policy(&ctx.policy, tag, &ctx.identity.endpoint)?;
                    let trials = trials(group, &policy, memory.opened.get(tag), turn);
                    match trials
                        .iter()
                        .find(|(url, codes)| opens(door, entrance.address, url, codes.as_ref()))
                    {
                        Some((url, _)) => {
                            if let Some(host) = url.split('/').nth(2) {
                                memory.opened.insert(tag.clone(), host.to_owned());
                            }
                            Seen::Opened
                        }
                        None => Seen::Failed(
                            trials
                                .first()
                                .and_then(|(url, _)| url.split('/').nth(2))
                                .unwrap_or("сайт")
                                .to_owned(),
                        ),
                    }
                } else {
                    Seen::Missing(missing)
                }
            }
            (Some(_), _, None) => Seen::Missing(group.hosts.iter().cloned().collect()),
            (None, Some(_), _) => Seen::Unsigned,
            (None, None, _) => Seen::NoRouter,
        };
        let (mut next, why) = gateway::decide(before, group, &seen, now_ms());
        let decided = next.carrier;
        let mut shown = decided;
        match (next.carrier, at_router) {
            (Carrier::Router, false) if ready => {
                if let Some(active) = observed.effective_tag(None) {
                    memory.previous.insert(tag.clone(), active);
                }
                if point(&root, tag, gateway::TAG).is_err() {
                    next = before;
                    shown = Carrier::Own;
                }
            }
            (Carrier::Router, false) => {
                wanted = true;
                shown = Carrier::Own;
            }
            (Carrier::Own, true) => {
                let former = memory.previous.remove(tag);
                let back = ctx
                    .picked
                    .get(tag)
                    .cloned()
                    .or(former)
                    .filter(|server| ctx.groups[tag].contains(server));
                // A failure leaves the group at the router until the next look.
                if point(&root, tag, back.as_deref().unwrap_or("-r")).is_err() {
                    next = before;
                    shown = Carrier::Router;
                }
            }
            _ => {}
        }
        memory.standings.insert(tag.clone(), next);
        rows.insert(tag.clone(), row(shown, (shown == decided).then_some(&why)));
    }
    if let Some(entrance) = entrance.filter(|_| wanted) {
        if memory
            .placed_at
            .is_none_or(|at| at.elapsed() >= PLACING_PAUSE)
        {
            memory.placed_at = Some(Instant::now());
            place(&root, &entrance)?;
        }
    }
    let seen = json!({"atUnixMs":now_ms(),"groups":rows});
    if worth_saving(&last_seen(&root), &seen) {
        // The words are only for the diagnosis, the sites go their way without.
        let _ = atomic_write(&root.join(SEEN), &serde_json::to_vec(&seen)?);
    }
    Ok(seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_change_that_did_not_happen_is_not_explained() {
        let why = Why {
            code: "router",
            text: "держит роутер".into(),
        };
        assert_eq!(row(Carrier::Own, None)["why"], Value::Null);
        assert_eq!(row(Carrier::Router, Some(&why))["why"]["code"], "router");
    }

    #[test]
    fn a_look_is_saved_when_it_changed_or_the_saved_one_is_old() {
        let look =
            |at: u64, carrier: &str| json!({"atUnixMs":at,"groups":{"a":{"carrier":carrier}}});
        let saved = look(1_000, "own");
        assert!(worth_saving(&Value::Null, &saved));
        assert!(!worth_saving(&saved, &look(31_000, "own")));
        assert!(worth_saving(&saved, &look(31_000, "router")));
        assert!(worth_saving(&saved, &look(1_000 + SEEN_AGAIN_MS, "own")));
    }

    #[test]
    fn protected_public_suffix_is_checked_below_the_dotless_apex() {
        assert_eq!(dns_question("ua"), "dns-policy-check.ua");
        assert_eq!(dns_question("example.ua"), "example.ua");
        assert_eq!(dns_question("printer"), "printer");
    }

    // Protects: an alias to a real address is not taken for a carried site.
    #[test]
    fn only_the_own_address_of_a_name_counts() {
        let found = addresses(
            "a.example.\t0\tIN\tA\t203.0.113.7\n\
             b.example.\t60\tIN\tCNAME\tc.example.\nc.example.\t60\tIN\tA\t93.184.216.34\n",
        );
        assert_eq!(found["a.example"], [Ipv4Addr::new(203, 0, 113, 7)]);
        assert!(!found.contains_key("b.example"));
    }

    // Protects: an exit the engine refused does not return with the next settings.
    #[test]
    fn a_failed_installation_leaves_the_earlier_exit() {
        let root = std::env::temp_dir().join(format!("bez-home-exit-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let exit = |last| Entrance {
            address: Ipv4Addr::new(203, 0, 113, last),
            interface: "en0".into(),
        };
        let fail = || Err("refused".into());
        assert!(save_for(&root, &exit(7), fail).is_err());
        assert_eq!(saved(&root).unwrap(), None);
        save_for(&root, &exit(7), || Ok(())).unwrap();
        assert!(save_for(&root, &exit(8), fail).is_err());
        assert_eq!(saved(&root).unwrap(), Some(exit(7)));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn the_check_of_a_group_is_used_only_for_its_own_sites() {
        let policy = group_policy(&json!({"sites":{"groups":[]}}), "main", "auto").unwrap();
        let group = |hosts: &[&str]| gateway::Group {
            hosts: hosts.iter().map(|host| host.to_string()).collect(),
            kept: None,
        };
        let own = policy.witness.url.split('/').nth(2).unwrap().to_owned();
        let inside = trials(&group(&[&own]), &policy, None, 0);
        assert_eq!(inside[0].0, policy.witness.url);
        assert!(inside[0].1.is_some());
        let last = "b.example".to_owned();
        let other = trials(
            &group(&["a.example", "b.example", "ua"]),
            &policy,
            Some(&last),
            0,
        );
        assert_eq!(other[0].0, "https://b.example/");
        assert!(other.iter().all(|(url, _)| url != "https://ua/"));
    }
}
