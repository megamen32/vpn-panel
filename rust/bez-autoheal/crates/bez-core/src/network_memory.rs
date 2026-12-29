//! What this device learned about its networks: which server was good where.
//!
//! One Wi-Fi is not like another and mobile internet is not like Wi-Fi, so a
//! measurement counts only for the network where it was made. A network seen for
//! the first time borrows the experience of networks of the same kind.
//!
//! When the device has seen nothing alike, it asks what others met in networks of
//! that kind. Out of the device goes one number per server and the kind of the
//! network, nothing that tells one network or person from another.
//!
//! The memory never chooses a server. It only says which one is worth
//! measuring next; the choice needs fresh measurements of `route_choice`.

use bez_domain::auto_route::expected_fetch_ms;
use bez_domain::reserve::is_reserve;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

const DAY_MS: f64 = 86_400_000.0;
/// After three days a measurement weighs half as much.
const HALF_LIFE_MS: f64 = 3.0 * DAY_MS;
/// A network not visited for so long is forgotten.
const FORGET_MS: u64 = 60 * 86_400_000;
const MAX_NETWORKS: usize = 64;
const MAX_ROUTES: usize = 128;
/// Weight of the newest number in the running average.
const FRESH: f64 = 0.3;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NetworkMemory {
    #[serde(default)]
    pub networks: BTreeMap<String, Network>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Network {
    pub kind: String,
    pub seen_at_ms: u64,
    pub routes: BTreeMap<String, Route>,
}

/// Decayed counts of answers and running averages of one server.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Route {
    pub tries: f64,
    pub answers: f64,
    pub latency_ms: Option<f64>,
    pub speed_mbps: Option<f64>,
    pub at_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Source {
    ThisNetwork,
    SameKind,
    Others,
}

/// Expected wait in milliseconds of every server by the kind of the network.
pub type Waits = BTreeMap<String, BTreeMap<String, u32>>;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct Advice {
    pub endpoint: String,
    pub source: Source,
}

/// The memory after one saved diagnostic run. A run whose network is unknown or
/// changed on the way teaches nothing.
pub fn learn(memory: &NetworkMemory, run: &Value) -> NetworkMemory {
    let (Some(key), Some(at)) = (
        run["network"]["key"]
            .as_str()
            .filter(|key| !key.is_empty() && *key != "unknown"),
        run["finishedAtUnixMs"].as_u64(),
    ) else {
        return memory.clone();
    };
    if run["networkChanged"] == true || run["contextChanged"] == true || !run["error"].is_null() {
        return memory.clone();
    }
    let rows = run["results"].as_array().map_or(&[][..], Vec::as_slice);
    // Without internet every server fails, and that says nothing about them.
    if !rows.iter().any(|row| row["reachable"] == true) {
        return memory.clone();
    }
    let before = memory.networks.get(key).cloned().unwrap_or_default();
    let network = Network {
        kind: run["network"]["kind"].as_str().unwrap_or("").to_owned(),
        seen_at_ms: before.seen_at_ms.max(at),
        routes: newest(
            rows.iter()
                .fold(before.routes, |routes, row| learn_route(routes, row, at)),
            MAX_ROUTES,
            |route| route.at_ms,
        ),
    };
    let networks = memory
        .networks
        .iter()
        .filter(|(other, value)| {
            other.as_str() != key && at.saturating_sub(value.seen_at_ms) <= FORGET_MS
        })
        .map(|(other, value)| (other.clone(), value.clone()))
        .chain([(key.to_owned(), network)])
        .collect();
    NetworkMemory {
        networks: newest(networks, MAX_NETWORKS, |network| network.seen_at_ms),
    }
}

fn learn_route(
    mut routes: BTreeMap<String, Route>,
    row: &Value,
    at: u64,
) -> BTreeMap<String, Route> {
    let Some(endpoint) = row["endpoint"].as_str() else {
        return routes;
    };
    let old = routes.get(endpoint).cloned().unwrap_or_default();
    let speed = positive(&row["speedMbps"]);
    // A row of a group tells about one service through this server, so only its
    // download speed is a property of the server itself.
    let answered = row["reachable"]
        .as_bool()
        .filter(|_| row["group"].is_null());
    if answered.is_none() && speed.is_none() {
        return routes;
    }
    let kept = weight(old.at_ms, at);
    let count = |old: f64, new: bool| old * kept + f64::from(u8::from(new));
    routes.insert(
        endpoint.to_owned(),
        Route {
            tries: count(old.tries, answered.is_some()),
            answers: count(old.answers, answered == Some(true)),
            latency_ms: average(
                old.latency_ms,
                answered
                    .filter(|answered| *answered)
                    .and_then(|_| positive(&row["latencyMs"])),
            ),
            speed_mbps: average(old.speed_mbps, speed),
            at_ms: old.at_ms.max(at),
        },
    );
    routes
}

/// The server worth measuring first among `candidates` in this network.
pub fn advise(
    memory: &NetworkMemory,
    others: &Waits,
    key: &str,
    kind: &str,
    candidates: &[String],
) -> Option<Advice> {
    let best = |wait: &dyn Fn(&str) -> Option<f64>, source| {
        candidates
            .iter()
            .filter(|id| !is_reserve(id))
            .filter_map(|id| Some((wait(id)?, id)))
            .min_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(b.1)))
            .map(|(_, id)| Advice {
                endpoint: id.clone(),
                source,
            })
    };
    let here = memory.networks.get(key).into_iter().collect::<Vec<_>>();
    let alike = memory
        .networks
        .iter()
        .filter(|(other, network)| other.as_str() != key && network.kind == kind)
        .map(|(_, network)| network)
        .collect::<Vec<_>>();
    let shared = shared_kind(kind).and_then(|kind| others.get(kind));
    best(&|id| expected_wait(&here, id), Source::ThisNetwork)
        .or_else(|| best(&|id| expected_wait(&alike, id), Source::SameKind))
        .or_else(|| {
            best(
                &|id| shared?.get(id).map(|wait| f64::from(*wait)),
                Source::Others,
            )
        })
}

/// The kind under which networks are compared between people. A phone on a cable
/// brings mobile internet; a kind the system does not know helps nobody.
fn shared_kind(kind: &str) -> Option<&'static str> {
    match kind {
        "wifi" => Some("wifi"),
        "usb" | "cellular" => Some("cellular"),
        "ethernet" => Some("ethernet"),
        _ => None,
    }
}

/// What may leave the device: for every network visited since `since_ms` its
/// kind and one number per server that `share` allows.
pub fn summary(
    memory: &NetworkMemory,
    since_ms: u64,
    share: impl Fn(&str) -> bool,
) -> Vec<(&'static str, BTreeMap<String, u32>)> {
    memory
        .networks
        .values()
        .filter(|network| network.seen_at_ms >= since_ms)
        .filter_map(|network| {
            let waits = network
                .routes
                .iter()
                .filter(|(id, route)| share(id) && !is_reserve(id) && route.at_ms >= since_ms)
                .filter_map(|(id, route)| Some((id.clone(), rounded(route_wait(route)?))))
                .collect::<BTreeMap<_, _>>();
            (!waits.is_empty()).then_some((shared_kind(&network.kind)?, waits))
        })
        .collect()
}
/// Tens of milliseconds say enough, and exact numbers could mark a device.
fn rounded(wait: f64) -> u32 {
    ((wait / 10.0).round() * 10.0).clamp(10.0, 600_000.0) as u32
}

/// Average wait over the networks that know this server. Every network has one
/// voice, or the home network would speak for all the others.
fn expected_wait(networks: &[&Network], endpoint: &str) -> Option<f64> {
    let waits = networks
        .iter()
        .filter_map(|network| route_wait(network.routes.get(endpoint)?))
        .collect::<Vec<_>>();
    (!waits.is_empty()).then(|| waits.iter().sum::<f64>() / waits.len() as f64)
}

/// Time of a typical download, longer for a server that often does not answer.
fn route_wait(route: &Route) -> Option<f64> {
    let latency = route.latency_ms?.round().clamp(0.0, f64::from(u32::MAX)) as u32;
    let answers = (route.answers + 1.0) / (route.tries + 2.0);
    Some(expected_fetch_ms(Some(latency), route.speed_mbps)? / answers)
}

fn weight(from: u64, to: u64) -> f64 {
    0.5_f64.powf(to.saturating_sub(from) as f64 / HALF_LIFE_MS)
}
fn average(old: Option<f64>, new: Option<f64>) -> Option<f64> {
    match (old, new) {
        (Some(old), Some(new)) => Some(old + (new - old) * FRESH),
        (old, new) => new.or(old),
    }
}
fn positive(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .filter(|value| value.is_finite() && *value > 0.0)
}
fn newest<T>(
    rows: BTreeMap<String, T>,
    limit: usize,
    at: impl Fn(&T) -> u64,
) -> BTreeMap<String, T> {
    if rows.len() <= limit {
        return rows;
    }
    let mut rows = rows.into_iter().collect::<Vec<_>>();
    rows.sort_by_key(|(_, value)| std::cmp::Reverse(at(value)));
    rows.truncate(limit);
    rows.into_iter().collect()
}

#[cfg(test)]
#[path = "network_memory_tests.rs"]
mod tests;
