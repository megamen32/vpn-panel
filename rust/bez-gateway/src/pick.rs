//! Which server a group of sites uses, out of the last probes of each server.
//!
//! Xray's own choice looks at one probe or at the spread of the times. A server
//! that answers every other time passes both, and a slow but even one wins the
//! second. Here losses decide first, then the time, and a good server is kept:
//! sites see a steady address.
use crate::gain::{time_worth_moving, ANSWER_NOISE_MS, KEPT_ADDRESS_GAIN};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Health {
    pub probes: u64,
    pub lost: u64,
    pub average_ms: u64,
}

/// One lost probe out of ten is ordinary.
const ORDINARY_LOSS: u64 = 15;
/// How many percent fewer losses are worth a new address.
const LOSS_GAIN: u64 = 10;
/// Fewer probes than this say nothing.
const ENOUGH: u64 = 3;

impl Health {
    /// Losses in percent; everything ordinary counts the same.
    fn loss(&self) -> u64 {
        (self.lost * 100 / self.probes.max(1)).max(ORDINARY_LOSS)
    }
}

/// Reads what Xray reports about its probes at `/debug/vars`.
pub fn healths(report: &Value) -> BTreeMap<String, Health> {
    let servers = report["observatory"].as_object().into_iter().flatten();
    servers
        .map(|(tag, server)| {
            // Xray leaves zeros out.
            let number = |key: &str| server["health_ping"][key].as_u64().unwrap_or(0);
            let health = Health {
                probes: number("all"),
                lost: number("fail"),
                average_ms: number("average") / 1_000_000,
            };
            (tag.clone(), health)
        })
        .collect()
}

/// The server to move the group to, or `None` to leave everything as it is.
pub fn pick<'a>(
    current: Option<&str>,
    members: &'a [String],
    healths: &BTreeMap<String, Health>,
) -> Option<&'a str> {
    let known = |tag: &str| healths.get(tag).filter(|h| h.probes >= ENOUGH);
    // Until then Xray chooses by itself; an early first choice would be kept.
    if current.is_none() && !members.iter().all(|tag| known(tag).is_some()) {
        return None;
    }
    let (best, new) = members
        .iter()
        .filter_map(|tag| Some((tag.as_str(), known(tag)?)))
        .filter(|(_, h)| h.lost < h.probes)
        .min_by_key(|(_, h)| (h.loss(), h.average_ms))?;
    let stays = current.is_some_and(|tag| {
        // Not measured enough yet: no reason to leave.
        known(tag).is_none_or(|old| {
            old.lost < old.probes
                && old.loss() < new.loss() + LOSS_GAIN
                && !time_worth_moving(
                    old.average_ms as f64,
                    new.average_ms.max(1) as f64,
                    ANSWER_NOISE_MS,
                    Some(KEPT_ADDRESS_GAIN),
                )
        })
    });
    (!stays && current != Some(best)).then_some(best)
}

/// The groups of a configuration with their servers.
pub fn groups(config: &Value) -> Vec<(String, Vec<String>)> {
    let list = |v: &Value| -> Vec<String> {
        let items = v.as_array().into_iter().flatten();
        items
            .filter_map(|t| t.as_str().map(str::to_owned))
            .collect()
    };
    let balancers = config["routing"]["balancers"].as_array();
    balancers
        .into_iter()
        .flatten()
        .filter_map(|b| Some((b["tag"].as_str()?.to_owned(), list(&b["selector"]))))
        .collect()
}
