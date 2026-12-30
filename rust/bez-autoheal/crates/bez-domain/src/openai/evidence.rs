//! What the measurements of a way say about it.
use super::*;

pub(super) fn median(values: &[f64]) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut values = values.to_vec();
    values.sort_by(f64::total_cmp);
    let middle = values.len() / 2;
    Some(if values.len() % 2 == 0 {
        (values[middle - 1] + values[middle]) / 2.0
    } else {
        values[middle]
    })
}
pub(super) fn weighted_quantile(values: &[(f64, f64)], q: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut ordered = values.to_vec();
    ordered.sort_by(|a, b| a.0.total_cmp(&b.0));
    let threshold = ordered.iter().map(|x| x.1).sum::<f64>() * q;
    let mut cumulative = 0.0;
    for (value, weight) in &ordered {
        cumulative += weight;
        if cumulative >= threshold {
            return Some(*value);
        }
    }
    ordered.last().map(|x| x.0)
}

pub(super) type TimeSeries = Vec<(f64, f64)>;

pub(super) fn evidence(rows: &[HistoryObservation], now: f64) -> (TimeSeries, TimeSeries) {
    let mut buckets: BTreeMap<i64, Vec<(f64, bool, Option<f64>)>> = BTreeMap::new();
    for row in rows {
        if row.9 && row.0 > 0.0 && row.0 <= now + 60.0 {
            if let Some(ok) = row.1 {
                buckets
                    .entry((row.0 / BUCKET_SECONDS).floor() as i64)
                    .or_default()
                    .push((row.0, ok, row.2));
            }
        }
    }
    let mut reach = Vec::new();
    let mut ping = Vec::new();
    for rows in buckets.values() {
        let stamp = rows.iter().map(|r| r.0).fold(0.0, f64::max);
        reach.push((stamp, if rows.iter().all(|r| r.1) { 1.0 } else { 0.0 }));
        let values: Vec<f64> = rows.iter().filter(|r| r.1).filter_map(|r| r.2).collect();
        if let Some(value) = median(&values) {
            let at = rows
                .iter()
                .filter(|r| r.1 && r.2.is_some())
                .map(|r| r.0)
                .fold(0.0, f64::max);
            ping.push((at, value));
        }
    }
    (reach, ping)
}

pub(super) fn regime_cutoff(points: &[(f64, f64)], reach: &[(f64, f64)]) -> Option<f64> {
    let mut events: BTreeMap<i64, (f64, Option<f64>)> = points
        .iter()
        .map(|&(t, value)| ((t / BUCKET_SECONDS).floor() as i64, (t, Some(value))))
        .collect();
    for &(t, ok) in reach {
        if ok == 0.0 {
            let bucket = (t / BUCKET_SECONDS).floor() as i64;
            let at = events.get(&bucket).map_or(t, |x| t.max(x.0));
            events.insert(bucket, (at, None));
        }
    }
    let mut accepted: Vec<(f64, f64)> = Vec::new();
    let mut pending: Vec<(f64, f64)> = Vec::new();
    let mut direction = 0_i8;
    let mut cutoff = None;
    let mut previous_time = None;
    for (_, (t, value)) in events {
        if value.is_some() {
            if previous_time.is_some_and(|last| t - last > 21_600.0) {
                accepted.clear();
                pending.clear();
                direction = 0;
                cutoff = Some(t);
            }
            previous_time = Some(t);
        }
        if pending.last().is_some_and(|p| t - p.0 > 1_800.0) {
            accepted.append(&mut pending);
            direction = 0;
        }
        accepted.retain(|p| t - p.0 <= 21_600.0);
        if accepted.len() > 12 {
            accepted.drain(..accepted.len() - 12);
        }
        let Some(value) = value else {
            accepted.append(&mut pending);
            direction = 0;
            continue;
        };
        if accepted.len() < 6 {
            accepted.append(&mut pending);
            accepted.push((t, value));
            direction = 0;
            continue;
        }
        let center = median(&accepted.iter().map(|x| x.1).collect::<Vec<_>>()).unwrap_or(value);
        let mad = median(
            &accepted
                .iter()
                .map(|x| (x.1 - center).abs())
                .collect::<Vec<_>>(),
        )
        .unwrap_or(0.0);
        let threshold = (center * 0.30).max(3.0 * 1.4826 * mad).max(50.0);
        let delta = value - center;
        let next = if delta >= threshold {
            1
        } else if delta <= -threshold {
            -1
        } else {
            0
        };
        if next == 0 {
            accepted.append(&mut pending);
            accepted.push((t, value));
            direction = 0;
            continue;
        }
        if direction != next {
            accepted.append(&mut pending);
            direction = next;
        }
        pending.push((t, value));
        if pending.len() >= 3 && pending.last().unwrap().0 - pending[0].0 >= 120.0 {
            cutoff = Some(pending[0].0);
            accepted = std::mem::take(&mut pending);
            direction = 0;
        }
    }
    cutoff
}

#[derive(Clone, Debug, Default)]
pub(super) struct Stats {
    pub(super) score: Option<f64>,
    pub(super) median: Option<f64>,
    pub(super) reliability: Option<f64>,
    pub(super) ready: bool,
}

pub(super) fn stats(rows: &[HistoryObservation], now: f64) -> Stats {
    let (reach, ping) = evidence(rows, now);
    let cutoff = regime_cutoff(&ping, &reach);
    let filter = |t: f64| cutoff.is_none_or(|c| t >= c);
    let weighted = |points: &[(f64, f64)], hours: f64| -> Vec<(f64, f64)> {
        points
            .iter()
            .filter(|x| filter(x.0))
            .map(|&(t, v)| (v, 2.0_f64.powf(-(now - t).max(0.0) / (3_600.0 * hours))))
            .collect()
    };
    let fast = weighted(&ping, 2.0);
    let slow = weighted(&ping, 24.0);
    let mass: f64 = fast.iter().map(|x| x.1).sum();
    let square: f64 = fast.iter().map(|x| x.1 * x.1).sum();
    let effective = if square > 0.0 {
        mass * mass / square
    } else {
        0.0
    };
    let mix = (mass / 1.5 * 0.85).min(0.85);
    let blend = |q| match (weighted_quantile(&fast, q), weighted_quantile(&slow, q)) {
        (Some(a), Some(b)) => Some(mix * a + (1.0 - mix) * b),
        (a, b) => a.or(b),
    };
    let median = blend(0.5);
    let tail = blend(0.9);
    let weighted_reach = weighted(&reach, 2.0);
    let reach_mass: f64 = weighted_reach.iter().map(|x| x.1).sum();
    let reliability = if reach_mass > 0.0 {
        Some(weighted_reach.iter().map(|x| x.0 * x.1).sum::<f64>() / reach_mass)
    } else {
        None
    };
    let score = median
        .zip(tail)
        .map(|(m, t)| (0.75 * m + 0.25 * t) / reliability.unwrap_or(1.0).max(0.15));
    let points: Vec<_> = ping.iter().filter(|x| filter(x.0)).collect();
    let ready = match (points.first(), points.last()) {
        (Some(first), Some(last)) => {
            now - last.0 <= FRESH_SECONDS
                && last.0 - first.0 >= 60.0
                && mass >= 1.5
                && effective >= 1.8
        }
        _ => false,
    };
    Stats {
        score,
        median,
        reliability,
        ready,
    }
}

pub(super) fn improved(before: f64, after: f64) -> bool {
    crate::gain::time_worth_moving(before, after, 75.0, None)
}
