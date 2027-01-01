//! Right after a start the engine knows nothing about its servers, and a full
//! round of checks takes about a minute. This picks any server that answers
//! now, the one that was good here last time first. The rounds choose the best
//! one later, as usual.
use super::engine::{apply, context, observe};
use super::live::last_good;
use super::probing::{refresh_service_admission, witness};
use super::*;
use bez_probes::SocksProbeExecutor;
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
/// The first one that answers; the others end by themselves.
fn first(
    order: Vec<(String, Duration)>,
    patience: Duration,
    answers: impl Fn(&str) -> bool + Send + Sync + 'static,
) -> Option<String> {
    let (sender, receiver) = mpsc::channel();
    let answers = Arc::new(answers);
    let found = Arc::new(std::sync::atomic::AtomicBool::new(false));
    for (server, pause) in order {
        let (sender, answers, found) = (sender.clone(), answers.clone(), found.clone());
        std::thread::spawn(move || {
            std::thread::sleep(pause);
            if !found.load(std::sync::atomic::Ordering::Relaxed) && answers(&server) {
                found.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = sender.send(server);
            }
        });
    }
    drop(sender);
    receiver.recv_timeout(patience).ok()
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
pub(in crate::native_cli) fn pick(root: &Path, before: &Choices) -> Result<()> {
    let started = Instant::now();
    let ctx = Arc::new(context(root, true)?);
    let executor = Arc::new(SocksProbeExecutor::new(ctx.nodes.clone())?);
    let mut winners = Vec::new();
    for (group, members) in &ctx.groups {
        if patience(started.elapsed()).is_none() {
            break;
        }
        if ctx.picked.contains_key(group) || observe(root, group)?.override_tag.is_some() {
            continue;
        }
        let Some(patience) = patience(started.elapsed()) else {
            break;
        };
        let policy = group_policy(&ctx.policy, group, &ctx.identity.endpoint)?;
        let open = !policy.has_country_preference() && policy.egress_guard.is_none();
        let known = last_good(root, &ctx, group)
            .into_iter()
            .chain(before.get(group).filter(|_| open).cloned())
            .chain(open.then(|| winners.clone()).into_iter().flatten())
            .collect::<Vec<_>>();
        let (executor, asked, home) = (executor.clone(), ctx.clone(), root.to_owned());
        // The exit may have changed since the last full round, and a guarded
        // service must not hear from an address that is not admitted.
        let ask = move |server: &str| {
            refresh_service_admission(&home, &asked, &policy, server).unwrap_or(false)
                && witness(&executor, server, &policy)
        };
        if let Some(server) = first(order(members, &known, open), patience, ask) {
            apply(root, &ctx, group, Some(&server))?;
            winners.push(server);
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
            first(ask(&["dead", "alive"]), PATIENCE, answers).as_deref(),
            Some("alive")
        );
        assert_eq!(first(ask(&["dead"]), PATIENCE, answers), None);
    }
    #[test]
    fn a_slow_server_is_not_waited_for_longer_than_allowed() {
        let started = Instant::now();
        let slow = |_: &str| {
            std::thread::sleep(Duration::from_secs(5));
            true
        };
        let order = vec![("slow".to_owned(), Duration::ZERO)];
        assert_eq!(first(order, Duration::from_millis(50), slow), None);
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
}
