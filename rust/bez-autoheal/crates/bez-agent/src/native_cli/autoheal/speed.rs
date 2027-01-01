//! Measures how fast routes are, within the hourly budget the person allowed.

use super::engine::Context;
use super::*;
use std::net::SocketAddr;
use std::time::Instant;

pub(super) const SPEED_BYTES: u64 = 1_048_576;

#[derive(Clone, Debug)]
pub(super) struct BudgetPlan {
    pub(super) admitted: bool,
    pub(super) attempts: Vec<f64>,
    pub(super) next_slot_at: Option<f64>,
}

pub(super) fn budget_plan(raw: &Value, now: f64, limit: u64, count: usize) -> Result<BudgetPlan> {
    let mut attempts: Vec<f64> = raw
        .as_array()
        .ok_or("invalid speed budget")?
        .iter()
        .filter_map(Value::as_f64)
        .filter(|at| at.is_finite() && *at <= now && *at > now - 3600.0)
        .collect();
    attempts.sort_by(f64::total_cmp);
    let admitted =
        count == 0 || limit == 0 || (attempts.len() as u64).saturating_add(count as u64) <= limit;
    if admitted {
        attempts.extend(std::iter::repeat_n(now, count));
    }
    let next_slot_at = if limit > 0 && attempts.len() as u64 >= limit {
        Some(attempts[attempts.len() - limit as usize] + 3600.0)
    } else {
        None
    };
    Ok(BudgetPlan {
        admitted,
        attempts,
        next_slot_at,
    })
}

pub(super) fn reserve_speed(root: &Path, count: usize, expected: &Settings) -> Result<bool> {
    let _lock = RuntimeLock::acquire(root)?;
    let settings = Settings::read(root)?;
    if settings != *expected {
        return Ok(false);
    }
    let raw = optional_json(&root.join("auto-speed-budget.json"), json!([]))?;
    let plan = budget_plan(
        &raw,
        now_ms() as f64 / 1000.0,
        settings.speed_limit_mib_per_hour,
        count,
    )?;
    if plan.admitted {
        atomic_write(
            &root.join("auto-speed-budget.json"),
            &serde_json::to_vec(&plan.attempts)?,
        )?;
    }
    Ok(plan.admitted)
}

#[derive(Clone, Debug)]
pub(super) struct SpeedMeasurement {
    pub(super) http_code: Option<u16>,
    pub(super) downloaded_bytes: Option<u64>,
    pub(super) first_byte_ms: Option<f64>,
    pub(super) total_ms: Option<f64>,
    pub(super) speed_mbps: Option<f64>,
    pub(super) curl_status: i32,
}

pub(super) fn decode_speed_result(result: ProcessResult, expected_bytes: u64) -> SpeedMeasurement {
    let fields = result.stdout.split_whitespace().collect::<Vec<_>>();
    let field = |index: usize| fields.get(index).copied();
    let code = field(0)
        .and_then(|v| v.parse::<u16>().ok())
        .filter(|v| (100..=599).contains(v));
    let first = field(1)
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0);
    let total = field(2)
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0);
    let bytes = field(3).and_then(|v| v.parse::<u64>().ok());
    let rate = if result.status == 0
        && fields.len() == 4
        && code == Some(200)
        && bytes == Some(expected_bytes)
    {
        first.zip(total).and_then(|(first, total)| {
            if first <= 0.0 || total <= first {
                return None;
            }
            // Effective download rate includes the full path and time to first byte.
            let rate = expected_bytes as f64 * 8.0 / (total * 1_000_000.0);
            (rate.is_finite() && rate > 0.0 && rate <= 100_000.0).then_some(rate)
        })
    } else {
        None
    };
    SpeedMeasurement {
        http_code: code,
        downloaded_bytes: bytes,
        first_byte_ms: first.map(|v| v * 1000.0),
        total_ms: total.map(|v| v * 1000.0),
        speed_mbps: rate,
        curl_status: result.status,
    }
}

pub(super) fn download_speed(socket: SocketAddr, bytes: u64) -> Result<SpeedMeasurement> {
    if !matches!(bytes, SPEED_BYTES | 4_194_304) {
        return Err("invalid speed probe size".into());
    }
    let size = bytes.to_string();
    let socket = socket.to_string();
    let url = format!("https://speed.cloudflare.com/__down?bytes={size}");
    let result = run(
        Path::new("/usr/bin/curl"),
        &[
            "-q",
            "--noproxy",
            "",
            "--socks5-hostname",
            &socket,
            "--silent",
            "--connect-timeout",
            "3",
            "--max-time",
            "8",
            "--max-filesize",
            &size,
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{time_starttransfer} %{time_total} %{size_download}",
            &url,
        ],
        None,
        9,
    )?;
    Ok(decode_speed_result(result, bytes))
}

pub(super) fn vpn_throughput_candidate(endpoint: &str) -> bool {
    endpoint != "bez-system" && !bez_domain::reserve::is_reserve(endpoint)
}

pub(super) fn speed_sample(root: &Path, ctx: &Context, endpoint: &str) -> Option<f64> {
    if !vpn_throughput_candidate(endpoint) {
        return None;
    }
    check_stop().ok()?;
    if hash_bytes(&read_file(&root.join("config.json"), MAX_FILE, false).ok()?)
        != ctx.identity.config_revision
    {
        return None;
    }
    download_speed(*ctx.nodes.get(endpoint)?, SPEED_BYTES)
        .ok()?
        .speed_mbps
}

pub(super) fn speed_retry_candidate(
    group: &GroupRound,
    samples: &[Sample],
    candidates: &[usize],
    first: usize,
    turn: usize,
    now: u64,
) -> Option<usize> {
    let active = samples
        .iter()
        .find(|row| group.active.as_deref() == Some(row.endpoint.as_str()))?;
    if !group.policy.sticky
        || quality(active, &group.policy) != Quality::Fail
        || quality(samples.get(first)?, &group.policy) == Quality::Pass
    {
        return None;
    }
    let alternatives = candidates
        .iter()
        .copied()
        .filter(|index| *index != first)
        .filter(|index| {
            samples.get(*index).is_some_and(|row| {
                row.reachable
                    && candidate_admitted(row, &group.policy, now)
                    && group.policy.max_latency_ms.is_none_or(|maximum| {
                        row.service_latency_ms
                            .or(row.latency_ms)
                            .is_some_and(|latency| f64::from(latency) <= maximum)
                    })
            })
        })
        .collect::<Vec<_>>();
    if alternatives.is_empty() {
        return None;
    }
    // A confirmed replacement must be measured again in the next round.
    // Otherwise rotate this extra slot so a slow preferred exit cannot starve
    // every other IP while the current exit already fails its quality limits.
    alternatives
        .iter()
        .copied()
        .find(|index| group.pending_candidate.as_deref() == Some(samples[*index].endpoint.as_str()))
        .or_else(|| Some(alternatives[turn % alternatives.len()]))
}

/// The moment of a measurement and how many rounds came before it.
#[derive(Clone, Copy)]
pub(super) struct When {
    pub(super) turn: usize,
    pub(super) now: u64,
}

pub(super) fn measure_speeds(
    root: &Path,
    ctx: &Context,
    group: &GroupRound,
    samples: &mut [Sample],
    turn: usize,
    remaining: &mut usize,
    deadline: Instant,
) -> Result<()> {
    measure_speeds_with(
        group,
        samples,
        When {
            turn,
            now: now_ms(),
        },
        remaining,
        |count| Instant::now() + Duration::from_secs(11 * count as u64) < deadline,
        |count| reserve_speed(root, count, &ctx.settings),
        |endpoint| speed_sample(root, ctx, endpoint),
    )
}

pub(super) fn measure_speeds_with(
    group: &GroupRound,
    samples: &mut [Sample],
    when: When,
    remaining: &mut usize,
    mut time_left: impl FnMut(usize) -> bool,
    mut reserve: impl FnMut(usize) -> Result<bool>,
    mut measure: impl FnMut(&str) -> Option<f64>,
) -> Result<()> {
    let When { turn, now } = when;
    if !needs_speed_probe(group, samples, now) || *remaining == 0 || !time_left((*remaining).min(2))
    {
        return Ok(());
    }
    if group.active.is_none() {
        let mut candidates = samples
            .iter()
            .enumerate()
            .filter(|(_, row)| {
                vpn_throughput_candidate(&row.endpoint)
                    && row.reachable
                    && candidate_admitted(row, &group.policy, now)
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        candidates.sort_by_key(|index| {
            (
                group
                    .policy
                    .country
                    .is_some_and(|cc| sample_country(&samples[*index], now) != Some(cc)),
                samples[*index]
                    .service_latency_ms
                    .or(samples[*index].latency_ms)
                    .unwrap_or(u32::MAX),
            )
        });
        candidates.truncate((*remaining).min(2));
        if candidates.is_empty() || candidates.len() > *remaining || !reserve(candidates.len())? {
            return Ok(());
        }
        *remaining -= candidates.len();
        for index in candidates {
            samples[index].speed_mbps = measure(&samples[index].endpoint);
            samples[index].speed_probe_bytes = samples[index].speed_mbps.map(|_| SPEED_BYTES);
        }
        return Ok(());
    }
    let Some(active) = samples
        .iter()
        .position(|row| group.active.as_deref() == Some(row.endpoint.as_str()) && row.reachable)
    else {
        return Ok(());
    };
    let mut candidates = samples
        .iter()
        .enumerate()
        .filter(|(_, row)| {
            group.active.as_deref() != Some(row.endpoint.as_str())
                && vpn_throughput_candidate(&row.endpoint)
                && row.reachable
                && candidate_admitted(row, &group.policy, now)
        })
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    let active_ip = fresh_egress_ip(&samples[active], now);
    candidates.sort_by_key(|i| {
        (
            group.policy.sticky
                && active_ip.is_some()
                && fresh_egress_ip(&samples[*i], now) != active_ip,
            group
                .policy
                .country
                .is_some_and(|cc| sample_country(&samples[*i], now) != Some(cc)),
            samples[*i]
                .service_latency_ms
                .or(samples[*i].latency_ms)
                .unwrap_or(u32::MAX),
        )
    });
    if candidates.is_empty() || *remaining == 1 {
        if reserve(1)? {
            samples[active].speed_mbps = measure(&samples[active].endpoint);
            samples[active].speed_probe_bytes = samples[active].speed_mbps.map(|_| SPEED_BYTES);
            *remaining -= 1;
        }
        return Ok(());
    }
    // Recheck a pending vote before rotating to another challenger. A kept
    // address meets its nearest rival in every second round and the others in
    // turn, so that a much better exit elsewhere is noticed as well.
    let pending = candidates
        .iter()
        .copied()
        .find(|i| group.pending_candidate.as_deref() == Some(samples[*i].endpoint.as_str()));
    let next = match (group.policy.sticky, turn % 2) {
        (true, 0) => 0,
        (true, _) => turn / 2,
        (false, _) => turn,
    };
    let candidate = pending.unwrap_or(candidates[next % candidates.len()]);
    if !reserve(2)? {
        return Ok(());
    }
    *remaining -= 2;
    for index in [active, candidate] {
        samples[index].speed_mbps = measure(&samples[index].endpoint);
        samples[index].speed_probe_bytes = samples[index].speed_mbps.map(|_| SPEED_BYTES);
    }
    if *remaining > 0 && time_left(1) {
        if let Some(index) =
            speed_retry_candidate(group, samples, &candidates, candidate, turn, now)
        {
            if reserve(1)? {
                *remaining -= 1;
                samples[index].speed_mbps = measure(&samples[index].endpoint);
                samples[index].speed_probe_bytes = samples[index].speed_mbps.map(|_| SPEED_BYTES);
            }
        }
    }
    Ok(())
}

pub(super) fn needs_speed_probe(group: &GroupRound, samples: &[Sample], now: u64) -> bool {
    (matches!(
        group.policy.strategy,
        Strategy::MaxSpeed | Strategy::Balanced
    ) || group.policy.min_speed_mbps.is_some())
        && match group.active.as_deref() {
            Some(active) => samples.iter().any(|row| {
                row.endpoint == active && vpn_throughput_candidate(active) && row.reachable
            }),
            None => samples.iter().any(|row| {
                vpn_throughput_candidate(&row.endpoint)
                    && row.reachable
                    && candidate_admitted(row, &group.policy, now)
            }),
        }
}

/// Keep one measurement for each selected group before spending the remaining
/// bounded budget on comparisons or the existing sticky recovery retry.
pub(super) fn measure_group_speeds(
    groups: &[GroupRound],
    grouped: &mut BTreeMap<String, Vec<Sample>>,
    mut remaining: usize,
    mut measure: impl FnMut(&GroupRound, &mut [Sample], &mut usize) -> Result<()>,
    now: u64,
) -> Result<()> {
    let mut needed = Vec::with_capacity(groups.len());
    for group in groups {
        let samples = grouped
            .get(&group.group)
            .ok_or("group speed samples missing")?;
        needed.push(needs_speed_probe(group, samples, now));
    }
    for (index, group) in groups.iter().enumerate() {
        if !needed[index] || remaining == 0 {
            continue;
        }
        let reserved = needed[index + 1..]
            .iter()
            .filter(|needed| **needed)
            .count()
            .min(remaining - 1);
        let allocated = remaining - reserved;
        let mut allowance = allocated;
        let samples = grouped
            .get_mut(&group.group)
            .ok_or("group speed samples missing")?;
        measure(group, samples, &mut allowance)?;
        let spent = allocated
            .checked_sub(allowance)
            .ok_or("invalid speed probe accounting")?;
        remaining -= spent;
    }
    Ok(())
}

#[cfg(test)]
mod fair_speed_budget_tests {
    use super::*;
    const NOW: u64 = 1_800_000_000_000;

    fn scope(id: &str) -> (GroupRound, Vec<Sample>) {
        let tag = format!("bez-user-{id}");
        let policy = group_policy(
            &json!({"sites":{"groups":[{
                "id":id,"name":id,"domains":["example.com"],"country":"auto","strategy":"maxspeed",
                "maxLatencyMs":2000,"minSpeedMbps":5
            }]}}),
            &tag,
            "auto-maxspeed",
        )
        .unwrap();
        (
            GroupRound {
                group: tag,
                observed: SelectorObservation {
                    override_tag: Some("active".into()),
                    selected_tag: None,
                },
                active: Some("active".into()),
                pending_candidate: None,
                policy,
                endpoints: vec!["active".into(), "alternative".into()],
            },
            vec![
                Sample {
                    endpoint: "active".into(),
                    reachable: true,
                    latency_ms: Some(100),
                    ..Sample::default()
                },
                Sample {
                    endpoint: "alternative".into(),
                    reachable: true,
                    latency_ms: Some(120),
                    ..Sample::default()
                },
            ],
        )
    }

    #[test]
    fn equivalent_groups_measure_once() {
        use bez_core::control::{advance, initial, Event, Measured, MeasuredTogether};
        use bez_core::route_choice::{measurement_batches, MeasurementScope};

        let (template, samples) = scope("template");
        let run = |copies, extra_country: bool| {
            let groups = (0..copies)
                .map(|index| GroupRound {
                    group: format!("group-{index}"),
                    ..template.clone()
                })
                .chain(extra_country.then(|| {
                    let mut group = template.clone();
                    group.group = "country".into();
                    group.policy.country = Some(country::ExitCountry::parse("de").unwrap());
                    group
                }));
            let batches = measurement_batches(groups.map(|round| MeasurementScope {
                round,
                allowed: &template.endpoints,
                check_voice: false,
            }));
            let rounds = batches
                .iter()
                .map(|b| b.scope.round.clone())
                .collect::<Vec<_>>();
            let mut rows = rounds
                .iter()
                .map(|r| (r.group.clone(), samples.clone()))
                .collect();
            let mut calls = Vec::new();
            measure_group_speeds(
                &rounds,
                &mut rows,
                6,
                |round, samples, budget| {
                    measure_speeds_with(
                        round,
                        samples,
                        When { turn: 0, now: NOW },
                        budget,
                        |_| true,
                        |_| Ok(true),
                        |endpoint| {
                            calls.push((round.group.clone(), endpoint.to_owned()));
                            Some(9.0)
                        },
                    )
                },
                NOW,
            )
            .unwrap();
            let step = advance(
                &initial(),
                &Event::MeasuredTogether {
                    at_ms: NOW,
                    groups: batches
                        .into_iter()
                        .map(|batch| MeasuredTogether {
                            measured: Measured {
                                samples: rows.remove(&batch.scope.round.group).unwrap(),
                                round: batch.scope.round,
                            },
                            aliases: batch.aliases,
                        })
                        .collect(),
                },
            )
            .unwrap();
            (calls, step.decisions)
        };

        let (one, _) = run(1, false);
        assert_eq!(one.len(), 2);
        let (hundred, decisions) = run(100, false);
        assert_eq!(hundred, one);
        assert_eq!(decisions.len(), 100);
        assert!(decisions.values().all(|d| d == &decisions["group-0"]));
        let (mixed, decisions) = run(100, true);
        assert_eq!(mixed.len(), 2 * one.len());
        assert_eq!(
            mixed.iter().filter(|(group, _)| group == "country").count(),
            one.len()
        );
        assert_eq!(decisions.len(), 101);
    }

    #[test]
    fn direct_recovery_rechecks_pending_speed_within_budget() {
        let (mut group, mut rows) = scope("main");
        group.pending_candidate = Some("alternative".into());
        rows.push(Sample {
            endpoint: "other".into(),
            latency_ms: Some(10),
            reachable: true,
            ..Default::default()
        });
        let mut remaining = 2;
        measure_speeds_with(
            &group,
            &mut rows,
            When { turn: 0, now: NOW },
            &mut remaining,
            |_| true,
            |_| Ok(true),
            |_| Some(10.0),
        )
        .unwrap();
        assert_eq!(rows[1].speed_mbps, Some(10.0));
        assert_eq!(remaining, 0);
    }

    #[test]
    fn four_groups_keep_fresh_active_quality_without_increasing_the_six_probe_limit() {
        for rotation in 0..4 {
            let mut groups = Vec::new();
            let mut rows = BTreeMap::new();
            for name in ["ai", "main", "custom-docs", "messenger"] {
                let (group, samples) = scope(name);
                rows.insert(group.group.clone(), samples);
                groups.push(group);
            }
            groups.rotate_left(rotation);
            let mut downloads = 0;
            let mut reservations = Vec::new();
            measure_group_speeds(
                &groups,
                &mut rows,
                6,
                |group, samples, allowance| {
                    measure_speeds_with(
                        group,
                        samples,
                        When {
                            turn: rotation,
                            now: NOW,
                        },
                        allowance,
                        |_| true,
                        |count| {
                            reservations.push(count);
                            Ok(true)
                        },
                        |_| {
                            downloads += 1;
                            Some(10.0)
                        },
                    )
                },
                NOW,
            )
            .unwrap();
            assert_eq!(downloads, 6);
            assert_eq!(reservations.iter().sum::<usize>(), 6);
            for group in &groups {
                let active = rows[&group.group]
                    .iter()
                    .find(|row| row.endpoint == "active")
                    .unwrap();
                assert_eq!(
                    active.speed_probe_bytes,
                    Some(SPEED_BYTES),
                    "{} was not measured",
                    group.group
                );
                assert_eq!(
                    quality(active, &group.policy),
                    Quality::Pass,
                    "{} remains unknown",
                    group.group
                );
            }
        }
    }

    #[test]
    fn one_slot_measures_the_active_route_and_uses_a_one_probe_deadline() {
        let (group, mut rows) = scope("active-only");
        let mut remaining = 1;
        let mut calls = Vec::new();
        measure_speeds_with(
            &group,
            &mut rows,
            When { turn: 0, now: NOW },
            &mut remaining,
            |count| count == 1,
            |count| {
                assert_eq!(count, 1);
                Ok(true)
            },
            |endpoint| {
                calls.push(endpoint.to_owned());
                Some(9.0)
            },
        )
        .unwrap();
        assert_eq!(calls, ["active"]);
        assert_eq!(remaining, 0);
        assert_eq!(quality(&rows[0], &group.policy), Quality::Pass);
        assert_eq!(rows[1].speed_mbps, None);
    }

    #[test]
    fn one_initial_slot_and_zero_slots_are_bounded_and_quota_rejection_is_unchanged() {
        let (mut group, mut rows) = scope("initial");
        group.active = None;
        let mut remaining = 1;
        measure_speeds_with(
            &group,
            &mut rows,
            When { turn: 0, now: NOW },
            &mut remaining,
            |_| true,
            |count| {
                assert_eq!(count, 1);
                Ok(true)
            },
            |_| Some(8.0),
        )
        .unwrap();
        assert_eq!(remaining, 0);
        assert_eq!(
            rows.iter().filter(|row| row.speed_mbps.is_some()).count(),
            1
        );
        let (group, mut rows) = scope("quota");
        let mut remaining = 2;
        measure_speeds_with(
            &group,
            &mut rows,
            When { turn: 0, now: NOW },
            &mut remaining,
            |_| true,
            |count| {
                assert_eq!(count, 2);
                Ok(false)
            },
            |_| panic!("quota rejected download"),
        )
        .unwrap();
        assert_eq!(remaining, 2);
        assert!(rows.iter().all(|row| row.speed_mbps.is_none()));
        let mut remaining = 0;
        measure_speeds_with(
            &group,
            &mut rows,
            When { turn: 0, now: NOW },
            &mut remaining,
            |_| true,
            |_| panic!("zero budget reserved"),
            |_| panic!("zero budget downloaded"),
        )
        .unwrap();
    }

    #[test]
    fn failing_sticky_route_keeps_its_bounded_extra_candidate_retry() {
        let (mut group, mut rows) = scope("sticky");
        group.policy.sticky = true;
        group.endpoints.push("second-alternative".into());
        rows.push(Sample {
            endpoint: "second-alternative".into(),
            reachable: true,
            latency_ms: Some(150),
            ..Sample::default()
        });
        let mut remaining = 3;
        let mut calls = Vec::new();
        measure_speeds_with(
            &group,
            &mut rows,
            When { turn: 0, now: NOW },
            &mut remaining,
            |_| true,
            |_| Ok(true),
            |endpoint| {
                calls.push(endpoint.to_owned());
                Some(if endpoint == "second-alternative" {
                    20.0
                } else {
                    4.0
                })
            },
        )
        .unwrap();
        assert_eq!(calls, ["active", "alternative", "second-alternative"]);
        assert_eq!(remaining, 0);
        assert_eq!(quality(&rows[2], &group.policy), Quality::Pass);
    }

    #[test]
    fn groups_that_do_not_require_speed_do_not_take_reserved_slots() {
        let (mut unused, samples) = scope("ping-only");
        unused.policy.strategy = Strategy::LeastPing;
        unused.policy.min_speed_mbps = None;
        let (active, active_samples) = scope("measured");
        let mut rows = BTreeMap::from([
            (unused.group.clone(), samples),
            (active.group.clone(), active_samples),
        ]);
        let mut calls = 0;
        measure_group_speeds(
            &[unused, active],
            &mut rows,
            2,
            |group, samples, allowance| {
                measure_speeds_with(
                    group,
                    samples,
                    When { turn: 0, now: NOW },
                    allowance,
                    |_| true,
                    |_| Ok(true),
                    |_| {
                        calls += 1;
                        Some(10.0)
                    },
                )
            },
            NOW,
        )
        .unwrap();
        assert_eq!(calls, 2);
        assert!(rows["bez-user-ping-only"]
            .iter()
            .all(|row| row.speed_mbps.is_none()));
        assert!(rows["bez-user-measured"]
            .iter()
            .all(|row| row.speed_mbps.is_some()));
    }
}

#[cfg(test)]
mod sticky_retry_tests {
    use super::*;
    const NOW: u64 = 1_800_000_000_000;
    fn scope() -> GroupRound {
        let policy=group_policy(&json!({"sites":{"groups":[{
            "id":"docs","name":"Docs","domains":["claude.ai"],"country":"us","strategy":"leastping",
            "selection":{"mode":"sticky","affinity":"egress-ip"},"maxLatencyMs":2000,"minSpeedMbps":5
        }]}}),"bez-user-docs","auto").unwrap();
        GroupRound {
            group: "bez-user-docs".into(),
            observed: SelectorObservation {
                override_tag: Some("de-hysteria2".into()),
                selected_tag: None,
            },
            active: Some("de-hysteria2".into()),
            pending_candidate: None,
            policy,
            endpoints: vec!["de-hysteria2".into(), "us-hysteria2".into()],
        }
    }
    fn samples() -> Vec<Sample> {
        vec![
            Sample {
                endpoint: "de-hysteria2".into(),
                reachable: true,
                latency_ms: Some(2500),
                speed_mbps: Some(4.0),
                ..Sample::default()
            },
            Sample {
                endpoint: "us-hysteria2".into(),
                reachable: true,
                latency_ms: Some(500),
                speed_mbps: Some(20.0),
                ..Sample::default()
            },
        ]
    }
    #[test]
    fn sticky_slow_first_alternative_does_not_starve_other_exits_or_confirmation() {
        let mut group = scope();
        let mut rows = samples();
        rows[1].speed_mbps = Some(4.0);
        rows.push(Sample {
            endpoint: "de-fast".into(),
            reachable: true,
            latency_ms: Some(300),
            ..Sample::default()
        });
        rows.push(Sample {
            endpoint: "fi-fast".into(),
            reachable: true,
            latency_ms: Some(400),
            ..Sample::default()
        });
        assert_eq!(
            speed_retry_candidate(&group, &rows, &[1, 2, 3], 1, 0, NOW),
            Some(2)
        );
        assert_eq!(
            speed_retry_candidate(&group, &rows, &[1, 2, 3], 1, 1, NOW),
            Some(3)
        );
        group.pending_candidate = Some("fi-fast".into());
        assert_eq!(
            speed_retry_candidate(&group, &rows, &[1, 2, 3], 1, 0, NOW),
            Some(3)
        );
        rows[1].speed_mbps = Some(6.0);
        assert_eq!(
            speed_retry_candidate(&group, &rows, &[1, 2, 3], 1, 0, NOW),
            None
        );
        rows[1].speed_mbps = None;
        rows[0].latency_ms = Some(1000);
        rows[0].speed_mbps = Some(10.0);
        assert_eq!(
            speed_retry_candidate(&group, &rows, &[1, 2, 3], 1, 0, NOW),
            None
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_vpn_candidates_are_eligible_for_throughput() {
        assert!(!vpn_throughput_candidate("bez-system"));
        assert!(vpn_throughput_candidate("smart-de-relay"));
    }

    #[test]
    fn speed_requires_exact_complete_body_and_finite_transfer_interval() {
        let reply = |status, body: &str| ProcessResult {
            status,
            stdout: body.into(),
            stderr: String::new(),
        };
        let measured = decode_speed_result(reply(0, "200 0.2 1.2 4194304"), 4_194_304);
        assert_eq!(measured.downloaded_bytes, Some(4_194_304));
        assert_eq!(measured.speed_mbps, Some(33.554432 / 1.2));
        let delayed = decode_speed_result(reply(0, "200 1.0 2.0 4194304"), 4_194_304);
        assert_eq!(delayed.speed_mbps, Some(16.777216));
        for (status, body) in [
            (0, "200 0.2 1.2 1048576"),
            (0, "200 1.2 0.2 4194304"),
            (0, "200 NaN 1.2 4194304"),
            (18, "200 0.2 1.2 4194304"),
            (0, "403 0.2 1.2 4194304"),
            (0, "200 0.2 inf 4194304"),
        ] {
            assert!(
                decode_speed_result(reply(status, body), 4_194_304)
                    .speed_mbps
                    .is_none(),
                "{body}"
            );
        }
    }

    #[test]
    fn speed_pair_budget_is_reserved_together_and_expired_attempts_are_removed() {
        let rejected = budget_plan(&json!([100.0, 3699.0, 3800.0]), 3800.0, 3, 2).unwrap();
        assert!(!rejected.admitted);
        assert_eq!(rejected.attempts, vec![3699.0, 3800.0]);
        let admitted = budget_plan(&json!([100.0, 3699.0]), 3800.0, 3, 2).unwrap();
        assert!(admitted.admitted);
        assert_eq!(admitted.attempts.len(), 3);
        assert_eq!(admitted.next_slot_at, Some(7299.0));
    }
}
