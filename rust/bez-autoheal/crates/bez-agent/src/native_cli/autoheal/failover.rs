//! Lightweight main-group health checks, independent of the quality rounds.
use super::engine::{context, observe, Context};
use super::live::{block_on, Effects};
use super::*;
use bez_core::failover::{next, Next};
use bez_core::probe_plan::ProbeWitness;
use bez_probes::SocksProbeExecutor;
use std::sync::Arc;

const MAIN: &str = "bez-de";
const PROBE_MS: u64 = 3_000;

#[derive(Default)]
pub(crate) struct State {
    watched: Option<(Identity, SelectorObservation)>,
    bad_rounds: u8,
}

pub(super) fn owns(ctx: &Context, group: &str, policy: &GroupPolicy) -> bool {
    group == MAIN
        && ctx.identity.endpoint == "auto"
        && ctx.group_sockets.contains_key(group)
        && !ctx.picked.contains_key(group)
        // Do not probe a service that requires separate exit admission.
        && policy.country.is_none()
        && policy.egress_guard.is_none()
        && policy.service.is_none()
        && policy.site.is_none()
}

async fn latency(
    executor: &SocksProbeExecutor,
    route: &str,
    witness: &ProbeWitness,
) -> Option<u32> {
    let (code, ms) = executor
        .probe_http(route, &witness.url, PROBE_MS)
        .await
        .ok()?;
    witness.accepted_statuses.contains(&code).then_some(ms)
}

fn measure(
    executor: &SocksProbeExecutor,
    witness: &ProbeWitness,
    active: Option<&str>,
    owned: bool,
    members: Vec<String>,
    streak: u8,
) -> Result<(u8, Option<String>)> {
    block_on(async {
        let active_ms = match active.filter(|_| owned) {
            Some(route) => latency(executor, route, witness).await,
            None => None,
        };
        let (count, action) = next(streak, owned, active_ms, &[]);
        if action == Next::Hold {
            return (count, None);
        }

        // Only the active route is asked in steady state. Probe candidates
        // concurrently on failure so a silent route cannot hide a live one.
        let gate = Arc::new(tokio::sync::Semaphore::new(8));
        let mut probes = tokio::task::JoinSet::new();
        for route in members
            .into_iter()
            .filter(|route| !owned || Some(route.as_str()) != active)
        {
            let (gate, executor, witness) = (gate.clone(), executor.clone(), witness.clone());
            probes.spawn(async move {
                let _permit = gate.acquire_owned().await.ok()?;
                latency(&executor, &route, &witness)
                    .await
                    .map(|ms| (route, ms))
            });
        }
        let mut live = Vec::new();
        while let Some(answer) = probes.join_next().await {
            if let Ok(Some(row)) = answer {
                live.push(row);
            }
        }
        let rivals = live
            .iter()
            .map(|(route, ms)| (route.as_str(), *ms))
            .collect::<Vec<_>>();
        let target = match next(streak, owned, active_ms, &rivals).1 {
            Next::Switch(route) => Some(route.to_owned()),
            _ => None,
        };
        (count, target)
    })
}

/// The same effect adapter is called by the local agent on every platform.
pub(crate) fn tick(state: State) -> State {
    state_dir()
        .and_then(|root| check(&root, state))
        .unwrap_or_default()
}

fn check(root: &Path, state: State) -> Result<State> {
    // Run independently of quality rounds, but honor the same background
    // setting, STOP latch and explicit route choices.
    let ctx = context(root, false)?;
    let policy = group_policy(&ctx.policy, MAIN, &ctx.identity.endpoint)?;
    if !owns(&ctx, MAIN, &policy) {
        return Ok(State::default());
    }
    // Recheck background admission during recovery and after probes, before
    // a selection measured under old settings can change the route.
    let mut effects = Effects {
        root,
        ctx: &ctx,
        manual: false,
        guard: &|| true,
    };
    let journal = root.join(JOURNAL);
    if journal.symlink_metadata().is_ok() {
        let Some(_lock) = RuntimeLock::try_acquire(root)? else {
            return Ok(state);
        };
        if !journal.is_file() {
            return Ok(State::default());
        }
        if !effects.context_valid(&ctx.identity)? {
            return Ok(State::default());
        }
        let pending: Pending = serde_json::from_slice(&read_file(&journal, 64 * 1024, true)?)?;
        if pending.schema != "bez.native.autoheal.pending.v1"
            || !valid_label(&pending.group)
            || !valid_label(&pending.target)
        {
            return Err("invalid pending autoheal receipt".into());
        }
        if pending.group != MAIN {
            return Ok(state);
        }
        if pending.context == ctx.identity {
            restore_pending(&mut effects, &pending)?;
            // Let the next round reread the selector.
            return Ok(State::default());
        }
        effects.archive_pending(&pending)?;
    }
    let previous = observe(root, MAIN)?;
    let active = previous.effective_tag(None);
    let members = ctx.groups.get(MAIN).ok_or("main group unavailable")?;
    let eligible = |name: &str| {
        name != bez_platform::policy::system_route::TAG
            && name != bez_core::policy::home_gateway::TAG
            && ctx.nodes.contains_key(name)
    };
    if active
        .as_ref()
        .is_some_and(|route| !members.contains(route) || !eligible(route))
    {
        // A home gateway or another owner's override is not ours to replace.
        return Ok(State::default());
    }
    let executor = SocksProbeExecutor::new(ctx.nodes.clone())?;
    let streak = state
        .watched
        .filter(|(identity, selection)| identity == &ctx.identity && selection == &previous)
        .map_or(0, |_| state.bad_rounds);
    let (bad_rounds, target) = measure(
        &executor,
        &policy.witness,
        active.as_deref(),
        previous.override_tag.is_some(),
        members
            .iter()
            .filter(|name| eligible(name))
            .cloned()
            .collect(),
        streak,
    )?;
    let state = State {
        watched: Some((ctx.identity.clone(), previous.clone())),
        bad_rounds,
    };
    if let Some(target) = target {
        let Some(_lock) = RuntimeLock::try_acquire(root)? else {
            return Ok(state);
        };
        if root.join(JOURNAL).symlink_metadata().is_ok() {
            return Ok(state);
        }
        commit_selection(
            &mut effects,
            &decode_selector(&ctx.config),
            &ctx.identity,
            MAIN,
            &target,
            &previous,
            true,
        )?;
    }
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_background_failover_stops_before_reading_the_engine() {
        let root = std::env::temp_dir().join(format!(
            "bez-disabled-failover-{}-{}",
            std::process::id(),
            now_ms()
        ));
        fs::create_dir(&root).unwrap();
        fs::write(
            root.join("auto-heal.json"),
            br#"{"backgroundEnabled":false}"#,
        )
        .unwrap();

        // No running engine or selector is needed to reject a disabled tick.
        let result = check(&root, State::default());
        fs::remove_dir_all(&root).unwrap();
        let Err(error) = result else {
            panic!("failover should be disabled");
        };
        assert_eq!(error.to_string(), "background checks are disabled");
    }
}
