//! Right after a start the engine knows nothing about its servers, and a full
//! round of checks takes about a minute. Prefer the server that worked here
//! last time, or a DE/FI exit on a cold Smart DNS start, within the startup
//! budget. The ordinary rounds handle groups not owned by fast failover.
use super::engine::{apply, context, observe, Context};
use super::failover::owns;
use super::live::last_good;
use super::probing::{refresh_service_admission, witness};
use super::*;
use bez_core::failover::preferred_initial_route;
use bez_probes::SocksProbeExecutor;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};

/// How long the servers with a good past are asked alone.
const HEAD_START: Duration = Duration::from_millis(700);
const PATIENCE: Duration = Duration::from_secs(8);
/// After it the remaining groups wait for the ordinary round.
const ALTOGETHER: Duration = Duration::from_secs(16);
/// Telling the engine about the choice takes up to this long.
const TELLING: Duration = Duration::from_secs(3);
/// How long a slow engine may delay its own restart with its answers.
const ASKING: Duration = Duration::from_secs(3);
const SYSTEM: &str = "bez-system";

/// Who is asked and after what pause. A group tied to a country or a guarded
/// address may only return to what a full round has admitted before.
fn order(members: &[String], known: &[String], open: bool) -> Vec<(String, Duration)> {
    members
        .iter()
        .filter(|member| *member != SYSTEM)
        .filter_map(|member| match known.contains(member) {
            true => Some((member.clone(), Duration::ZERO)),
            false => open.then(|| (member.clone(), HEAD_START)),
        })
        .collect()
}
/// The first one that answers, unless a preferred route is still being asked.
fn first(
    order: Vec<(String, Duration)>,
    patience: Duration,
    prefer_region: bool,
    answers: impl Fn(&str) -> bool + Send + Sync + 'static,
) -> Option<String> {
    let started = Instant::now();
    let (sender, receiver) = mpsc::channel();
    let answers = Arc::new(answers);
    let found = Arc::new(AtomicBool::new(false));
    let mut preferred_left = 0;
    for (server, pause) in order {
        let preferred = if prefer_region {
            preferred_initial_route(&server)
        } else {
            pause.is_zero()
        };
        preferred_left += usize::from(preferred);
        let (sender, answers, found) = (sender.clone(), answers.clone(), found.clone());
        std::thread::spawn(move || {
            std::thread::sleep(pause);
            if !found.load(Ordering::Relaxed) {
                let ready = answers(&server);
                let _ = sender.send((preferred, ready.then_some(server)));
            }
        });
    }
    drop(sender);

    let mut fallback = None;
    while let Ok((preferred, answer)) =
        receiver.recv_timeout(patience.saturating_sub(started.elapsed()))
    {
        if preferred {
            preferred_left -= 1;
            if answer.is_some() {
                found.store(true, Ordering::Relaxed);
                return answer;
            }
        } else if fallback.is_none() {
            fallback = answer;
        }
        if preferred_left == 0 && fallback.is_some() {
            break;
        }
    }
    found.store(true, Ordering::Relaxed);
    fallback
}
/// How long the servers of the next group may be waited for, if at all.
fn patience(spent: Duration) -> Option<Duration> {
    ALTOGETHER
        .checked_sub(spent + TELLING)
        .filter(|left| *left > HEAD_START)
        .map(|left| left.min(PATIENCE))
}
/// The server of every group, as the running engine has it.
pub(in crate::native_cli) type Choices = BTreeMap<String, String>;

/// Asked before a restart, because the engine keeps its choices in memory only.
pub(in crate::native_cli) fn choices(root: &Path) -> Result<Choices> {
    let started = Instant::now();
    let ctx = context(root, true)?;
    Ok(ctx
        .groups
        .keys()
        .take_while(|_| started.elapsed() < ASKING)
        .filter_map(|group| {
            Some((
                group.clone(),
                observe(root, group).ok()?.effective_tag(None)?,
            ))
        })
        .collect())
}
/// Run independent remembered-route checks together: one slow group must not
/// hold the readiness of any other group, especially a guarded service.
fn ready<T: Send + 'static>(
    candidates: Vec<T>,
    check: impl Fn(&T) -> bool + Send + Sync + 'static,
) -> mpsc::Receiver<T> {
    let (sender, receiver) = mpsc::channel();
    let check = Arc::new(check);
    for candidate in candidates {
        let (sender, check) = (sender.clone(), check.clone());
        std::thread::spawn(move || {
            if check(&candidate) {
                let _ = sender.send(candidate);
            }
        });
    }
    receiver
}

/// A spontaneous restart restores only independently rechecked receipts.
/// The normal rounds discover new candidates, including guarded services.
pub(in crate::native_cli) fn restore(root: &Path) -> Result<()> {
    const RESTORE_BUDGET: Duration = Duration::from_secs(45);
    let started = Instant::now();
    let ctx = Arc::new(context(root, false)?);
    let executor = Arc::new(SocksProbeExecutor::new(ctx.nodes.clone())?);
    let candidates: Vec<_> = ctx
        .groups
        .keys()
        .filter(|group| !ctx.picked.contains_key(*group))
        .filter_map(|group| {
            Some((
                group.clone(),
                last_good(root, &ctx, group)?,
                group_policy(&ctx.policy, group, &ctx.identity.endpoint).ok()?,
            ))
        })
        .collect();
    let (asked, home) = (ctx.clone(), root.to_owned());
    let ready = ready(candidates, move |(_, server, policy)| {
        check_candidate(&home, &asked, &executor, policy, server)
    });
    while let Some(left) = RESTORE_BUDGET.checked_sub(started.elapsed()) {
        if left < TELLING {
            break;
        }
        let Ok((group, server, _)) = ready.recv_timeout(left - TELLING) else {
            break;
        };
        apply_if_current(root, &ctx, false, &group, &server)?;
    }
    Ok(())
}

fn check_candidate(
    root: &Path,
    ctx: &Context,
    executor: &SocksProbeExecutor,
    policy: &GroupPolicy,
    server: &str,
) -> bool {
    refresh_service_admission(root, ctx, policy, server).unwrap_or(false)
        && witness(executor, server, policy)
}

fn apply_if_current(
    root: &Path,
    ctx: &Context,
    manual: bool,
    group: &str,
    server: &str,
) -> Result<bool> {
    // A changed engine, network, policy or pin cannot inherit a previous probe.
    if context(root, manual)?.identity != ctx.identity
        || !observe(root, group).is_ok_and(|value| value.override_tag.is_none())
    {
        return Ok(false);
    }
    apply(root, ctx, group, Some(server))?;
    Ok(true)
}

pub(in crate::native_cli) fn pick(root: &Path, before: &Choices) -> Result<()> {
    let started = Instant::now();
    let ctx = Arc::new(context(root, true)?);
    let executor = Arc::new(SocksProbeExecutor::new(ctx.nodes.clone())?);
    let mut winners = Vec::new();
    let mut groups: Vec<_> = ctx
        .groups
        .iter()
        .filter_map(|(group, members)| {
            group_policy(&ctx.policy, group, &ctx.identity.endpoint)
                .ok()
                .map(|policy| (group, members, policy))
        })
        .collect();
    // Guarded services must not wait behind slow unguarded candidates.
    groups.sort_by_key(|(_, _, policy)| policy.egress_guard.is_none());
    for (group, members, policy) in groups {
        if patience(started.elapsed()).is_none() {
            break;
        }
        if ctx.picked.contains_key(group)
            || !observe(root, group).is_ok_and(|value| value.override_tag.is_none())
        {
            continue;
        }
        let Some(patience) = patience(started.elapsed()) else {
            break;
        };
        let open = policy.country.is_none() && policy.egress_guard.is_none();
        let previous = last_good(root, &ctx, group)
            .into_iter()
            .chain(before.get(group).filter(|_| open).cloned())
            .collect::<Vec<_>>();
        let prefer_region =
            owns(&ctx, group, &policy) && !previous.iter().any(|tag| members.contains(tag));
        let known = if previous.iter().any(|tag| members.contains(tag)) {
            previous
        } else {
            previous
                .into_iter()
                .chain(open.then(|| winners.clone()).into_iter().flatten())
                .collect::<Vec<_>>()
        };
        let (executor, asked, home) = (executor.clone(), ctx.clone(), root.to_owned());
        // The exit may have changed since the last full round, and a guarded
        // service must not hear from an address that is not admitted.
        let ask = move |server: &str| check_candidate(&home, &asked, &executor, &policy, server);
        if let Some(server) = first(order(members, &known, open), patience, prefer_region, ask) {
            if apply_if_current(root, &ctx, true, group, &server)? {
                winners.push(server);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_known_server_is_asked_first_and_a_guarded_group_has_no_strangers() {
        let members = ["a", "b", SYSTEM].map(str::to_owned);
        let known = ["b".to_owned()];
        assert_eq!(
            order(&members, &known, true),
            [
                ("a".to_owned(), HEAD_START),
                ("b".to_owned(), Duration::ZERO)
            ]
        );
        assert_eq!(
            order(&members, &known, false),
            [("b".to_owned(), Duration::ZERO)]
        );
    }
    #[test]
    fn a_silent_server_does_not_hold_the_others() {
        let ask = |names: &[&str]| {
            names
                .iter()
                .map(|name| ((*name).to_owned(), Duration::ZERO))
                .collect()
        };
        let answers = |server: &str| server == "alive";
        assert_eq!(
            first(ask(&["dead", "alive"]), PATIENCE, false, answers).as_deref(),
            Some("alive")
        );
        assert_eq!(first(ask(&["dead"]), PATIENCE, false, answers), None);
    }
    #[test]
    fn a_cold_smart_dns_start_prefers_an_answering_regional_exit() {
        let routes = vec![
            ("us-fast".to_owned(), Duration::ZERO),
            ("fi-near".to_owned(), Duration::from_millis(50)),
        ];
        assert_eq!(
            first(routes.clone(), PATIENCE, true, |_| true).as_deref(),
            Some("fi-near")
        );
        assert_eq!(
            first(routes, PATIENCE, true, |tag| tag == "us-fast").as_deref(),
            Some("us-fast")
        );
    }

    #[test]
    fn a_slow_server_is_not_waited_for_longer_than_allowed() {
        let started = Instant::now();
        let slow = |_: &str| {
            std::thread::sleep(Duration::from_secs(5));
            true
        };
        let order = vec![("slow".to_owned(), Duration::ZERO)];
        assert_eq!(first(order, Duration::from_millis(50), false, slow), None);
        assert!(started.elapsed() < Duration::from_secs(4));
    }
    #[test]
    fn all_groups_together_fit_into_the_limit() {
        assert_eq!(patience(Duration::ZERO), Some(PATIENCE));
        let late = Duration::from_secs(10);
        assert_eq!(patience(late), Some(ALTOGETHER - TELLING - late));
        assert_eq!(patience(ALTOGETHER - TELLING), None);
        assert_eq!(patience(ALTOGETHER * 2), None);
    }
    #[test]
    fn restart_prefers_a_working_remembered_route_to_an_earlier_new_answer() {
        let members = ["old", "new", SYSTEM].map(str::to_owned);
        let known = ["old".to_owned()];
        let answer = |server: &str| {
            if server == "old" {
                std::thread::sleep(HEAD_START + Duration::from_millis(100));
            }
            true
        };
        assert_eq!(
            first(order(&members, &known, true), PATIENCE, false, answer).as_deref(),
            Some("old")
        );
        assert_eq!(
            first(order(&members, &known, true), PATIENCE, false, |s| s
                == "new")
            .as_deref(),
            Some("new")
        );
    }

    #[test]
    fn restart_of_a_guarded_group_only_restores_a_freshly_verified_known_route() {
        let members = ["known", "unknown", SYSTEM].map(str::to_owned);
        let remembered = ["known".to_owned()];
        for (valid_receipt, verified_exit, expected) in [
            (true, true, Some("known")),
            (true, false, None),
            (false, true, None),
            (false, false, None),
        ] {
            let known = if valid_receipt {
                &remembered[..]
            } else {
                &[][..]
            };
            let candidates = order(&members, known, false);
            // Fake independent admission/witness result: no user traffic.
            assert_eq!(
                first(candidates, PATIENCE, false, move |_| verified_exit).as_deref(),
                expected
            );
        }
    }
    #[test]
    fn one_unready_group_does_not_delay_ready_guarded_or_ordinary_groups() {
        let (release, wait) = mpsc::channel();
        let wait = std::sync::Mutex::new(wait);
        let ready = ready(
            vec!["silent", "guarded", "ordinary", "unknown-exit"],
            move |group| {
                if *group == "silent" {
                    let _ = wait.lock().unwrap().recv();
                    false
                } else {
                    *group != "unknown-exit"
                }
            },
        );
        let mut first = vec![
            ready.recv_timeout(Duration::from_secs(1)).unwrap(),
            ready.recv_timeout(Duration::from_secs(1)).unwrap(),
        ];
        first.sort_unstable();
        assert_eq!(first, ["guarded", "ordinary"]);
        release.send(()).unwrap();
        assert!(ready.recv_timeout(Duration::from_secs(1)).is_err());
    }
}
