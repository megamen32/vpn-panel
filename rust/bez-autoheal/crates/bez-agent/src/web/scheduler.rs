//! The desktop's bounded diagnostic scheduler. Selection is owned by a scoped adapter.
use super::{operations, ContentType, StatusCode, WebResponse};
use bez_domain::State;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::RwLock;

fn runtime() -> &'static Mutex<Value> {
    static STATE: OnceLock<Mutex<Value>> = OnceLock::new();
    STATE.get_or_init(||Mutex::new(json!({"status":"idle","running":false,"schedulerRunning":false,"lastCheck":null,"error":null})))
}
fn update(mutator: impl FnOnce(&mut Value)) {
    if let Ok(mut state) = runtime().lock() {
        mutator(&mut state);
    }
}
fn settings() -> Value {
    let mut defaults = json!({"enabled":true,"intervalSeconds":300,"speedLimitMiBPerHour":0});
    if let Ok(root) = crate::native_cli::state_dir() {
        if let Ok(saved) = operations::read_json(&root.join("auto-heal.json")) {
            if let Some(enabled) = saved["backgroundEnabled"].as_bool() {
                defaults["enabled"] = json!(enabled);
            }
            if let Some(interval) = saved["intervalSeconds"]
                .as_u64()
                .filter(|v| (10..=3600).contains(v))
            {
                defaults["intervalSeconds"] = json!(interval);
            }
            if let Some(limit) = saved["speedLimitMiBPerHour"]
                .as_u64()
                .filter(|v| *v <= 9_007_199_254_740_991)
            {
                defaults["speedLimitMiBPerHour"] = json!(limit);
            }
        }
    }
    defaults
}
fn next_check_at(now_ms: u64, elapsed: Duration, interval: Duration) -> u64 {
    let remaining = interval.saturating_sub(elapsed);
    now_ms.saturating_add(remaining.as_millis() as u64)
}

fn wall_clock_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn schedule_with_deferrals(state: &Value) -> Value {
    let mut schedule = state["checkSchedule"].clone();
    if schedule["status"] == "waiting" {
        if let Some(count) = state["deferredGroups"].as_u64().filter(|count| *count > 0) {
            schedule["deferredGroups"] = json!(count);
        }
    }
    schedule
}

pub(super) fn check_schedule() -> Value {
    runtime()
        .lock()
        .map(|state| schedule_with_deferrals(&state))
        .unwrap_or(Value::Null)
}

pub(super) fn payload() -> Value {
    let settings = settings();
    let mut state = runtime()
        .lock()
        .map(|state| state.clone())
        .unwrap_or_else(|_| json!({"status":"unknown"}));
    state["checkSchedule"] = schedule_with_deferrals(&state);
    let saved_budget = crate::native_cli::state_dir()
        .ok()
        .and_then(|root| operations::read_json(&root.join("auto-speed-budget.json")).ok())
        .unwrap_or_else(|| json!([]));
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64();
    let used = saved_budget
        .as_array()
        .into_iter()
        .flatten()
        .filter(|value| {
            value
                .as_f64()
                .is_some_and(|at| at <= now && now - at < 3600.0)
        })
        .count();
    let next = state["speedBudget"]["nextSlotAtUnixMs"]
        .as_f64()
        .filter(|value| value.is_finite() && *value > 0.0)
        .map(|value| operations::format_utc((value / 1000.0) as u64));
    let budget = json!({"accountedMiB":used,"nextSlotAt":next});
    json!({"settings":settings,"state":state,"enabled":settings["enabled"],
        "running":state["running"],"schedulerRunning":state["schedulerRunning"],
        "intervalSeconds":settings["intervalSeconds"],"speedLimitMiBPerHour":settings["speedLimitMiBPerHour"],
        "lastCheck":state["lastCheck"],"error":state["error"],"mode":"native-autoheal","speedBudget":budget})
}
pub(super) fn record(mut receipt: Value) {
    if !receipt.is_object() {
        return;
    }
    if let Some(checks) = receipt["checks"]
        .as_array()
        .filter(|checks| !checks.is_empty())
    {
        let millis = receipt["finishedAtUnixMs"].as_u64().unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as u64
        });
        let stamp = operations::format_utc(millis / 1000);
        let checks = checks
            .iter()
            .map(|value| {
                let mut row = value.clone();
                row["checkedAt"] = json!(operations::format_utc(
                    row["checkedAtUnixMs"].as_u64().unwrap_or(millis) / 1000
                ));
                if row["speedMbps"].is_number() {
                    row["speedCheckedAt"] = row["checkedAt"].clone();
                }
                row
            })
            .collect::<Vec<_>>();
        let source = if checks
            .iter()
            .any(|row| row["strategy"] == "maxspeed" || row["strategy"] == "balanced")
        {
            "maxspeed"
        } else {
            "leastping"
        };
        let run = json!({"id":format!("rust-auto-{millis}"),"source":source,"startedAt":stamp,"finishedAt":stamp,"finishedAtUnixMs":millis,
            "network":receipt["network"],"configRevision":receipt["configRevision"],"results":checks,"autoResult":receipt,
            "error":if matches!(receipt["status"].as_str(),Some("superseded"|"error")){receipt["detail"].clone()}else{Value::Null}});
        if let Err(error) = operations::append_history_run(run) {
            receipt["historyError"] = json!(error);
        }
    }
    super::support::report_measurements(&receipt);
    super::support::exchange_network_hints();
    receipt["running"] = json!(false);
    receipt["healing"] = json!(false);
    receipt["lastCheck"] = json!(operations::utc_stamp());
    update(|value| {
        if receipt["egressGuard"].is_null() {
            receipt["egressGuard"] = value["egressGuard"].clone();
        }
        receipt["lanDiscovery"] = value["lanDiscovery"].clone();
        receipt["homeGateway"] = value["homeGateway"].clone();
        receipt["schedulerRunning"] = value["schedulerRunning"].clone();
        receipt["checkSchedule"] = value["checkSchedule"].clone();
        *value = receipt.clone();
    });
    if let Ok(root) = crate::native_cli::state_dir() {
        let _ = operations::write_json(&root.join("auto-heal-state.json"), &receipt);
    }
}

pub(super) fn configure(payload: &Value) -> WebResponse {
    let object = match payload.as_object() {
        Some(value) if !value.is_empty() => value,
        _ => return super::action_error_response("invalid_value"),
    };
    if object.keys().any(|key| {
        !matches!(
            key.as_str(),
            "enabled" | "intervalSeconds" | "speedLimitMiBPerHour"
        )
    }) {
        return super::action_error_response("invalid_value");
    }
    let mut next = settings();
    for (key, value) in object {
        match key.as_str() {
            "enabled" if value.is_boolean() => {}
            "intervalSeconds" if value.as_u64().is_some_and(|v| (10..=3600).contains(&v)) => {}
            "speedLimitMiBPerHour"
                if value.as_u64().is_some_and(|v| v <= 9_007_199_254_740_991) => {}
            _ => return super::action_error_response("invalid_value"),
        }
        next[key] = value.clone();
    }
    let root = match crate::native_cli::state_dir() {
        Ok(root) => root,
        Err(error) => return super::native_failure("settings_unavailable", &error.to_string()),
    };
    let saved = json!({"backgroundEnabled":next["enabled"],"intervalSeconds":next["intervalSeconds"],
        "speedLimitMiBPerHour":next["speedLimitMiBPerHour"]});
    match operations::write_json(&root.join("auto-heal.json"),&saved){
        Ok(())=>WebResponse::new(StatusCode::Ok,ContentType::Json,json!({"ok":true,"autoHeal":self::payload(),"message":"Настройки фоновых проверок сохранены"}).to_string()),
        Err(error)=>super::native_failure("settings_write_failed",&error),
    }
}
fn stop_latched() -> bool {
    crate::native_cli::check_stop().is_err()
}
/// An engine restart drops every balancer override, leaving groups on their
/// fallback exit. Once the new engine has run for this long, a round starts
/// without waiting a whole interval.
const ENGINE_SETTLE: Duration = Duration::from_secs(15);
/// While a restart is not yet recovered, early rounds repeat no more often
/// than this, so a failing check cannot run back to back.
const RESTART_RETRY: Duration = Duration::from_secs(60);
/// An urgent round still leaves the engine and the network a pause.
fn fresh_voice(answer: u64, last: Option<u64>, now: u64) -> bool {
    answer > last.unwrap_or_default() && now.checked_sub(answer).is_some_and(|age| age < 60_000)
}

fn urgent_wait(ordinary: Duration, since_last: Option<Duration>, urgent: bool) -> Duration {
    if !urgent {
        return ordinary;
    }
    ordinary.min(RESTART_RETRY.saturating_sub(since_last.unwrap_or(RESTART_RETRY)))
}
/// A round that ran to its end. A busy, superseded, failed or unknown round
/// checked nothing that a restart could be recovered by.
fn round_completed(receipt: &Value) -> bool {
    matches!(
        receipt["status"].as_str(),
        Some("healthy" | "repaired" | "degraded" | "limited" | "unavailable")
    )
}
/// Groups a completed round finished: decided, neither deferred nor left
/// unknown because observing them failed, so a failed group is retried.
fn finished_groups(receipt: &Value) -> BTreeSet<String> {
    receipt["decisions"]
        .as_object()
        .map(|groups| {
            groups
                .iter()
                .filter(|(_, group)| {
                    !matches!(group["status"].as_str(), Some("deferred" | "unknown"))
                })
                .map(|(name, _)| name.clone())
                .collect()
        })
        .unwrap_or_default()
}
/// How many groups the round knew of: those it decided and those it left to
/// later rounds, since one round visits only a bounded share of the groups.
fn round_groups(receipt: &Value) -> usize {
    receipt["decisions"]
        .as_object()
        .map_or(0, |groups| groups.len())
        + receipt["deferredGroups"].as_u64().unwrap_or(0) as usize
}
/// Recovery from a restart, carried across bounded rounds: the groups finished
/// so far, and whether they now cover every group the latest round knew of.
fn restart_progress(covered: &BTreeSet<String>, receipt: &Value) -> (BTreeSet<String>, bool) {
    if !round_completed(receipt) {
        return (covered.clone(), false);
    }
    let covered = covered
        .union(&finished_groups(receipt))
        .cloned()
        .collect::<BTreeSet<_>>();
    let deferred = receipt["decisions"]
        .as_object()
        .is_some_and(|groups| groups.values().any(|group| group["status"] == "deferred"));
    let recovered = !deferred && covered.len() >= round_groups(receipt);
    (covered, recovered)
}
/// The engine generation to remember and whether it is a restart. A tick with
/// no state record (the old engine gone, the new one not yet written) keeps
/// the last generation, so the engine that follows still counts as a restart;
/// the first generation also needs coverage of groups beyond the first batch.
fn observe_generation(seen: Option<&str>, observed: Option<String>) -> (Option<String>, bool) {
    match observed {
        Some(engine) if seen != Some(engine.as_str()) => (Some(engine), true),
        Some(engine) => (Some(engine), false),
        None => (seen.map(str::to_owned), false),
    }
}
/// Auto-heal may change the exit only in an automatic mode; with a manual
/// (pinned) exit a restart leaves it nothing to recover, so no early round.
fn restart_recoverable(selected_endpoint: &str) -> bool {
    matches!(
        selected_endpoint,
        "auto" | "auto-maxspeed" | "auto-balanced"
    )
}
/// `since_restart` is how long ago an unrecovered engine change was first seen.
fn round_wait(
    since_last: Option<Duration>,
    interval: Duration,
    since_restart: Option<Duration>,
) -> Duration {
    since_last.map_or(Duration::ZERO, |elapsed| {
        let normal = interval.saturating_sub(elapsed);
        since_restart.map_or(normal, |restart| {
            let settle = ENGINE_SETTLE.saturating_sub(restart);
            let retry = if elapsed > restart {
                Duration::ZERO
            } else {
                RESTART_RETRY.saturating_sub(elapsed)
            };
            normal.min(settle.max(retry))
        })
    })
}
#[cfg(test)]
fn round_due(
    since_last: Option<Duration>,
    interval: Duration,
    since_restart: Option<Duration>,
) -> bool {
    round_wait(since_last, interval, since_restart).is_zero()
}
fn publish_wait(remaining: Duration) {
    let at = next_check_at(wall_clock_ms(), Duration::ZERO, remaining);
    update(|value| {
        value["checkSchedule"] = json!({
            "status":"waiting","nextCheckAt":operations::format_utc(at.div_ceil(1000)),
        })
    });
}
fn consumes_turn(status: StatusCode, result: &Value) -> bool {
    !(status == StatusCode::Conflict && result["code"] == "diagnostics_busy")
}

// Publish activity only once this round owns the diagnostic lock.
pub(super) fn begin_round() {
    update(|value| {
        value["running"] = json!(true);
        value["healing"] = json!(true);
        value["status"] = json!("checking");
        value["checkSchedule"] = json!({"status":"running"});
        value["error"] = Value::Null;
        value["detail"] = Value::Null;
    });
}

pub(super) async fn run(state: Arc<RwLock<State>>, csrf_token: String) {
    if !super::native_desktop_available() {
        return;
    }
    update(|value| value["schedulerRunning"] = json!(true));
    // Share the server lifetime without letting diagnostic rounds delay
    // lease renewal or transport recovery.
    let schedule = async {
        tokio::join!(
            guard_loop(),
            quality_loop(state, csrf_token),
            failover_loop(),
        );
    };
    #[cfg(target_os = "macos")]
    std::thread::spawn(crate::native_cli::watch_direct_sites);
    #[cfg(target_os = "macos")]
    tokio::join!(schedule, discovery_loop());
    #[cfg(not(target_os = "macos"))]
    schedule.await;
}

#[cfg(target_os = "macos")]
async fn discovery_loop() {
    loop {
        let observation = tokio::task::spawn_blocking(super::discovery::observe)
            .await
            .ok()
            .flatten();
        let found = observation
            .as_ref()
            .map(|seen| (seen.door.clone(), seen.verified));
        let carried = tokio::task::spawn_blocking(move || {
            let (door, verified) = found.map_or((None, false), |(door, ok)| (Some(door), ok));
            crate::native_cli::home_gateway_tick(door.as_ref(), verified)
        })
        .await;
        update(|state| {
            state["lanDiscovery"] = observation.map_or(Value::Null, |seen| {
                let mut value = seen.shown;
                value["at"] = json!(wall_clock_ms());
                value
            });
            state["homeGateway"] = match carried {
                Ok(Ok(value)) => value,
                Ok(Err(error)) => json!({"error":error.to_string()}),
                Err(error) => json!({"error":error.to_string()}),
            };
        });
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

/// Decide whether the fast restore is still pending, independent of long
/// diagnostics. A stopped engine keeps the pending generation for readiness.
fn restart_restore_pending(
    pending: Option<Instant>,
    restarted: bool,
    automatic: bool,
    now: Instant,
) -> Option<Instant> {
    if !automatic {
        None
    } else if restarted {
        Some(now)
    } else {
        pending
    }
}

async fn failover_loop() {
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut state = crate::native_cli::FailoverState::default();
    let mut seen_engine: Option<String> = None;
    let mut restore_pending: Option<Instant> = None;
    loop {
        ticker.tick().await;
        if !stop_latched() && settings()["enabled"] == true {
            if let Ok(root) = crate::native_cli::state_dir() {
                let (engine, restarted) = observe_generation(
                    seen_engine.as_deref(),
                    crate::native_cli::engine_generation(&root),
                );
                seen_engine = engine;
                let desktop =
                    bez_platform::adapters::macos_live::DesktopSnapshot::read(&root).ok();
                // No readback while the engine comes up is not a manual pin.
                let automatic = desktop.as_ref().is_none_or(|value| {
                    value.selected_endpoint.is_empty()
                        || restart_recoverable(&value.selected_endpoint)
                });
                restore_pending = restart_restore_pending(
                    restore_pending,
                    restarted,
                    automatic,
                    Instant::now(),
                );
                if let Some(since) = restore_pending.filter(|_| {
                    desktop.as_ref().is_some_and(|value| {
                        value.socks_listening && restart_recoverable(&value.selected_endpoint)
                    })
                }) {
                    let result = tokio::task::spawn_blocking(move || {
                        crate::native_cli::restore_after_engine_restart(&root)
                    })
                    .await;
                    if matches!(result, Ok(Ok(true))) || since.elapsed() >= Duration::from_secs(30) {
                        restore_pending = None;
                    } else {
                        continue; // try again on the next tick before ordinary failover
                    }
                }
            }
        }
        state = tokio::task::spawn_blocking(move || crate::native_cli::failover_tick(state))
            .await
            .unwrap_or_default();
    }
}

async fn guard_loop() {
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        ticker.tick().await;
        // Egress admission expires independently of the optional quality scheduler.
        if !stop_latched() {
            // A failed attempt is repeated by the next tick.
            let _ = tokio::task::spawn_blocking(crate::native_cli::keep_group_exits).await;
            let admission = tokio::task::spawn_blocking(crate::native_cli::egress_guard_tick).await;
            update(|value| {
                value["egressGuard"] = match admission {
                    Ok(Ok(receipt)) => receipt,
                    Ok(Err(error)) => json!({"state":"unknown","error":error.to_string()}),
                    Err(error) => json!({"state":"unknown","error":error.to_string()}),
                }
            });
        }
    }
}

async fn quality_loop(state: Arc<RwLock<State>>, csrf_token: String) {
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_attempt: Option<Instant> = None;
    let mut last_round_at: Option<u64> = None;
    let mut seen_engine: Option<String> = None;
    let mut restart_seen: Option<Instant> = None;
    let mut covered: BTreeSet<String> = BTreeSet::new();
    // Startup never selects a mode, restarts an engine or changes DNS/proxy.
    loop {
        ticker.tick().await;
        let settings = settings();
        let stopped = stop_latched();
        if settings["enabled"] != true || stopped {
            update(|value| {
                value["status"] = json!(if stopped { "paused" } else { "off" });
                value["checkSchedule"] = json!({"status":if stopped {"paused"} else {"disabled"}});
                value["running"] = json!(false);
            });
            continue;
        }
        let interval = Duration::from_secs(settings["intervalSeconds"].as_u64().unwrap_or(300));
        let Ok(root) = crate::native_cli::state_dir() else {
            update(|value| value["checkSchedule"] = json!({"status":"unavailable"}));
            continue;
        };
        let (engine, restarted) = observe_generation(
            seen_engine.as_deref(),
            crate::native_cli::engine_generation(&root),
        );
        seen_engine = engine;
        if restarted {
            restart_seen = Some(Instant::now());
            covered = BTreeSet::new();
        }
        if !root.join("config.json").is_file() {
            update(|value| value["checkSchedule"] = json!({"status":"unconfigured"}));
            continue;
        }
        let desktop = bez_platform::adapters::macos_live::DesktopSnapshot::read(&root).ok();
        if !desktop.as_ref().is_some_and(|value| value.socks_listening) {
            update(|value| {
                value["status"] = json!("off");
                value["checkSchedule"] = json!({"status":"engine-stopped"});
            });
            continue;
        }
        if restart_seen.is_some()
            && !desktop
                .as_ref()
                .is_some_and(|value| restart_recoverable(&value.selected_endpoint))
        {
            restart_seen = None;
            covered = BTreeSet::new();
        }
        let since_last = last_attempt.map(|last| last.elapsed());
        let remaining = urgent_wait(
            round_wait(
                since_last,
                interval,
                restart_seen.map(|seen| seen.elapsed()),
            ),
            since_last,
            crate::native_cli::round_urgent(&root, last_round_at),
        );
        // A live ICE answer can expire before the next ordinary round.
        let voice_due = root
            .join("voice.sock")
            .symlink_metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .is_some_and(|t| fresh_voice(t.as_millis() as u64, last_round_at, wall_clock_ms()));
        let voice_now =
            voice_due && since_last.is_none_or(|elapsed| elapsed >= Duration::from_secs(10));
        if !(remaining.is_zero() || voice_now) {
            publish_wait(remaining);
            continue;
        }
        let started = Instant::now();
        let started_at = wall_clock_ms();
        let response = operations::run_diagnostics(
            "/internal/auto-heal",
            &json!({}),
            Arc::clone(&state),
            &csrf_token,
        )
        .await;
        let result = serde_json::from_str::<Value>(&response.body).unwrap_or(Value::Null);
        if !consumes_turn(response.status, &result) {
            publish_wait(Duration::from_secs(5));
            continue;
        }
        last_attempt = Some(started);
        last_round_at = Some(started_at);
        let receipt = if response.status == StatusCode::Ok {
            let round = result["run"].clone();
            match tokio::task::spawn_blocking(move || crate::native_cli::autoheal_step(&round))
                .await
            {
                Ok(Ok(receipt)) => receipt,
                Ok(Err(error)) => {
                    json!({"status":"error","error":error.to_string(),"managedBy":"rust"})
                }
                Err(_) => {
                    json!({"status":"error","error":"Фоновая проверка не завершена","managedBy":"rust"})
                }
            }
        } else {
            json!({"status":"error","error":result["error"],"managedBy":"rust"})
        };
        if restart_seen.is_some() {
            let (progress, recovered) = restart_progress(&covered, &receipt);
            covered = progress;
            if recovered {
                restart_seen = None;
                covered = BTreeSet::new();
            }
        }
        record(receipt);
        publish_wait(round_wait(
            last_attempt.map(|last| last.elapsed()),
            interval,
            restart_seen.map(|seen| seen.elapsed()),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voice_answer_wakes_only_once_while_fresh() {
        assert!(fresh_voice(5000, Some(4000), 6000));
        assert!(!fresh_voice(5000, Some(5000), 6000));
        assert!(!fresh_voice(5000, None, 66000));
        assert!(!fresh_voice(7000, None, 6000));
    }

    #[test]
    fn an_urgent_round_waits_a_minute_after_the_previous_one_and_never_longer_than_its_turn() {
        let seconds = Duration::from_secs;
        assert_eq!(
            urgent_wait(seconds(200), Some(seconds(100)), true),
            Duration::ZERO
        );
        assert_eq!(
            urgent_wait(seconds(290), Some(seconds(10)), true),
            seconds(50)
        );
        assert_eq!(urgent_wait(seconds(5), Some(seconds(10)), true), seconds(5));
        assert_eq!(
            urgent_wait(seconds(200), Some(seconds(100)), false),
            seconds(200)
        );
        assert_eq!(urgent_wait(Duration::ZERO, None, true), Duration::ZERO);
    }

    #[test]
    fn waiting_reports_groups_not_visited_without_requiring_decision_rows() {
        let state = json!({
            "status":"limited","deferredGroups":3,"decisions":{},
            "checkSchedule":{"status":"waiting","nextCheckAt":"12:04"}
        });
        assert_eq!(
            schedule_with_deferrals(&state),
            json!({
                "status":"waiting","nextCheckAt":"12:04","deferredGroups":3
            })
        );
    }

    #[test]
    fn due_time_uses_remaining_interval_not_wall_time_of_previous_attempt() {
        assert_eq!(
            next_check_at(10_000, Duration::from_secs(2), Duration::from_secs(5)),
            13_000
        );
        assert_eq!(
            next_check_at(10_000, Duration::from_secs(8), Duration::from_secs(5)),
            10_000
        );
    }
}

#[cfg(test)]
mod round_tests {
    use super::*;
    #[test]
    fn an_engine_restart_brings_the_next_round_forward_after_it_settles() {
        let interval = Duration::from_secs(300);
        let s = Duration::from_secs;
        assert!(round_due(None, interval, None));
        assert!(!round_due(Some(s(60)), interval, None));
        assert!(round_due(Some(s(300)), interval, None));
        // The settle period counts from the restart, not from the last round.
        assert!(!round_due(Some(s(100)), interval, Some(s(5))));
        assert!(round_due(Some(s(100)), interval, Some(s(20))));
        // A round already tried after the restart is retried only after a pause.
        assert!(!round_due(Some(s(10)), interval, Some(s(40))));
        assert!(round_due(Some(s(60)), interval, Some(s(90))));
    }
    #[test]
    fn published_wait_tracks_engine_settling_and_retry_delays() {
        let s = Duration::from_secs;
        let interval = s(300);
        assert_eq!(round_wait(Some(s(100)), interval, Some(s(5))), s(10));
        assert_eq!(round_wait(Some(s(10)), interval, Some(s(40))), s(50));
        assert_eq!(round_wait(Some(s(10)), interval, None), s(290));
        assert_eq!(round_wait(Some(s(297)), interval, Some(s(5))), s(3));
    }
    #[test]
    fn a_restart_counts_as_recovered_only_when_no_group_is_left_waiting() {
        let none = BTreeSet::new();
        let recovered =
            |covered: &BTreeSet<String>, receipt: Value| restart_progress(covered, &receipt).1;
        assert!(recovered(
            &none,
            json!({"status":"repaired","decisions":{"a":{"status":"confirmed"}}})
        ));
        assert!(!recovered(
            &none,
            json!({"status":"repaired","decisions":{"b":{"status":"deferred"}}})
        ));
        for status in ["error", "busy", "superseded", "unknown", "rollback-failed"] {
            assert!(!recovered(&none, json!({"status":status,"decisions":{}})));
        }
        assert!(recovered(&none, json!({"status":"unavailable"})));
    }
    #[test]
    fn a_group_whose_observation_failed_keeps_restart_recovery_pending() {
        let first = json!({"status":"repaired","deferredGroups":1,
            "decisions":{"a":{"status":"unknown"},"b":{"status":"confirmed"},
                "c":{"status":"confirmed"},"d":{"status":"deferred"}}});
        let (covered, done) = restart_progress(&BTreeSet::new(), &first);
        assert!(!done);
        assert!(!covered.contains("a"));
        let second = json!({"status":"repaired","deferredGroups":1,
            "decisions":{"b":{"status":"confirmed"},"c":{"status":"confirmed"},
                "d":{"status":"confirmed"},"e":{"status":"confirmed"}}});
        let (covered, done) = restart_progress(&covered, &second);
        assert!(!done, "{covered:?}");
        let third = json!({"status":"repaired","deferredGroups":4,
            "decisions":{"a":{"status":"confirmed"}}});
        assert!(restart_progress(&covered, &third).1);
    }
    #[test]
    fn only_an_automatic_exit_gets_an_early_round_after_a_restart() {
        assert!(restart_recoverable("auto"));
        assert!(restart_recoverable("auto-maxspeed"));
        assert!(!restart_recoverable("vless-de"));
        assert!(!restart_recoverable(""));
    }
    #[test]
    fn bounded_rounds_recover_a_restart_only_once_every_group_was_visited() {
        let first = json!({"status":"limited","deferredGroups":2,
            "decisions":{"a":{"status":"confirmed"},"b":{"status":"confirmed"}}});
        let (covered, done) = restart_progress(&BTreeSet::new(), &first);
        assert!(!done);
        let interrupted = json!({"status":"superseded","decisions":{}});
        let (covered, done) = restart_progress(&covered, &interrupted);
        assert!(!done);
        assert_eq!(covered.len(), 2);
        let second = json!({"status":"repaired","deferredGroups":2,
            "decisions":{"c":{"status":"confirmed"},"d":{"status":"confirmed"}}});
        let (covered, done) = restart_progress(&covered, &second);
        assert!(done, "{covered:?}");
    }
    #[test]
    fn a_tick_without_an_engine_record_does_not_hide_the_restart() {
        let a = Some("proxy:1:1:r".to_owned());
        let b = Some("proxy:2:2:r".to_owned());
        assert_eq!(observe_generation(None, a.clone()), (a.clone(), true));
        assert_eq!(
            observe_generation(a.as_deref(), a.clone()),
            (a.clone(), false)
        );
        let gap = observe_generation(a.as_deref(), None);
        assert_eq!(gap, (a.clone(), false));
        assert_eq!(observe_generation(gap.0.as_deref(), b.clone()), (b, true));
        assert_eq!(observe_generation(None, None), (None, false));
    }
    #[test]
    fn restart_restore_waits_for_the_same_generation_and_never_keeps_a_manual_pin() {
        let now = Instant::now();
        let later = now + Duration::from_secs(5);
        let first = restart_restore_pending(None, true, true, now);
        assert_eq!(first, Some(now));
        assert_eq!(restart_restore_pending(first, false, true, later), first);
        assert_eq!(restart_restore_pending(first, true, true, later), Some(later));
        assert_eq!(restart_restore_pending(first, false, false, later), None);
        assert_eq!(restart_restore_pending(None, true, false, later), None);
        assert_eq!(restart_restore_pending(None, false, true, later), None);
    }
}

#[test]
fn busy_manual_check_does_not_consume_a_background_turn() {
    let busy = json!({"code":"diagnostics_busy","error":"Проверка уже выполняется"});
    assert!(!consumes_turn(StatusCode::Conflict, &busy));
    assert!(consumes_turn(StatusCode::Ok, &json!({"run":{}})));
    assert!(consumes_turn(
        StatusCode::Conflict,
        &json!({"code":"other"})
    ));
}

#[test]
fn guard_refresh_does_not_wait_for_quality_rounds() {
    let source = include_str!("scheduler.rs")
        .split("#[cfg(test)]\nmod tests")
        .next()
        .unwrap();
    let clock = source
        .split("async fn guard_loop()")
        .nth(1)
        .expect("guard needs an independent clock")
        .split("async fn ")
        .next()
        .unwrap();
    assert!(clock.contains("egress_guard_tick"));
    assert!(!clock.contains("autoheal_step"));
    let schedule = source.split("let schedule = async").nth(1).unwrap();
    let schedule = schedule.split("};").next().unwrap();
    let schedule: String = schedule.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(
        schedule,
        "{tokio::join!(guard_loop(),quality_loop(state,csrf_token),failover_loop(),);"
    );
}
