//! Route choice for the automatic endpoint modes.
//!
//! "Auto" (balanced) ranks a route by the time a user actually waits for a
//! typical fetch: the probe's request latency plus the transfer time of the
//! reference object at the measured throughput. A 1 Gbit/s route that answers
//! after a minute is slower than a 20 Mbit/s route that answers at once.
//!
//! The reference size is 1 MiB. On the owner's MacBook (5 minutes of nettop,
//! 153 application TCP flows, Dec 23 2026) the median flow was 15 KB, the 75th
//! percentile 95 KB and the 90th 0.9 MB: for most requests waiting dominates,
//! and 1 MiB still lets throughput matter for downloads. It is also the size of
//! the speed probe, so the cost equals what that probe would have taken.

/// Selected-endpoint values that leave the choice to the agent.
pub const AUTO_ENDPOINTS: [&str; 4] = ["auto", "auto-leastping", "auto-maxspeed", "auto-balanced"];
/// Reference transfer for the balanced mode, in bytes.
pub const BALANCED_REFERENCE_BYTES: f64 = 1_048_576.0;
/// Throughput assumed for a reachable route whose speed is not measured yet.
/// Pessimistic on purpose: an unmeasured route must not beat a measured one on
/// a guess, but a fast-answering one may still win.
pub const BALANCED_UNMEASURED_MBPS: f64 = 10.0;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AutoMode {
    LeastPing,
    MaxSpeed,
    Balanced,
}

pub fn is_auto_endpoint(selected: &str) -> bool {
    AUTO_ENDPOINTS.contains(&selected.trim())
}

/// Mode of a stored selected-endpoint value; None for a pinned route.
pub fn auto_mode(selected: &str) -> Option<AutoMode> {
    match selected.trim() {
        "auto" | "auto-leastping" => Some(AutoMode::LeastPing),
        "auto-maxspeed" => Some(AutoMode::MaxSpeed),
        "auto-balanced" => Some(AutoMode::Balanced),
        _ => None,
    }
}

/// Wire name used in status payloads, group policies and history.
pub fn strategy_name(mode: AutoMode) -> &'static str {
    match mode {
        AutoMode::LeastPing => "leastping",
        AutoMode::MaxSpeed => "maxspeed",
        AutoMode::Balanced => "balanced",
    }
}

/// Status strategy for a selected endpoint; a pinned route reports leastping
/// as before.
pub fn endpoint_strategy_name(selected: &str) -> &'static str {
    strategy_name(auto_mode(selected).unwrap_or(AutoMode::LeastPing))
}

/// Expected wait in milliseconds for the reference fetch, or None when the
/// route has no latency sample (it is then not comparable at all).
pub fn expected_fetch_ms(latency_ms: Option<u32>, speed_mbps: Option<f64>) -> Option<f64> {
    let latency = f64::from(latency_ms?);
    let mbps = speed_mbps
        .filter(|value| value.is_finite() && *value > 0.0)
        .unwrap_or(BALANCED_UNMEASURED_MBPS);
    Some(latency + BALANCED_REFERENCE_BYTES * 8.0 / (mbps * 1_000.0))
}

/// A switch must save at least a fifth of the wait and 100 ms, so that noise
/// between two similar routes does not flap the connection.
pub fn balanced_improves(before_ms: f64, after_ms: f64) -> bool {
    before_ms.is_finite()
        && after_ms.is_finite()
        && before_ms - after_ms >= (before_ms * 0.20).max(100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_line_with_a_long_wait_loses_to_a_slower_line_that_answers_at_once() {
        let gigabit_but_waits = expected_fetch_ms(Some(60_000), Some(1_000.0)).unwrap();
        let modest_but_instant = expected_fetch_ms(Some(80), Some(20.0)).unwrap();
        assert!(modest_but_instant < gigabit_but_waits);
    }

    #[test]
    fn throughput_decides_between_routes_with_similar_latency() {
        let slow = expected_fetch_ms(Some(300), Some(4.0)).unwrap();
        let fast = expected_fetch_ms(Some(350), Some(80.0)).unwrap();
        assert!(fast < slow, "{fast} vs {slow}");
    }

    #[test]
    fn latency_decides_between_routes_with_plenty_of_throughput() {
        let near = expected_fetch_ms(Some(120), Some(150.0)).unwrap();
        let far = expected_fetch_ms(Some(900), Some(400.0)).unwrap();
        assert!(near < far);
    }

    #[test]
    fn cost_is_latency_plus_reference_transfer() {
        let cost = expected_fetch_ms(Some(200), Some(8.388_608)).unwrap();
        assert!((cost - 1_200.0).abs() < 1e-6, "{cost}");
    }

    #[test]
    fn unmeasured_speed_is_pessimistic_and_missing_latency_is_not_comparable() {
        assert_eq!(
            expected_fetch_ms(Some(100), None),
            expected_fetch_ms(Some(100), Some(BALANCED_UNMEASURED_MBPS))
        );
        assert_eq!(
            expected_fetch_ms(Some(100), Some(f64::NAN)),
            expected_fetch_ms(Some(100), None)
        );
        assert_eq!(expected_fetch_ms(None, Some(100.0)), None);
    }

    #[test]
    fn switching_needs_a_clear_saving() {
        assert!(!balanced_improves(1_000.0, 950.0));
        assert!(balanced_improves(1_000.0, 790.0));
        assert!(!balanced_improves(300.0, 220.0));
        assert!(balanced_improves(300.0, 190.0));
    }

    #[test]
    fn endpoint_values_map_to_modes() {
        assert_eq!(auto_mode("auto"), Some(AutoMode::LeastPing));
        assert_eq!(auto_mode("auto-maxspeed\n"), Some(AutoMode::MaxSpeed));
        assert_eq!(auto_mode("auto-balanced"), Some(AutoMode::Balanced));
        assert_eq!(auto_mode("de-hysteria2"), None);
        assert!(is_auto_endpoint("auto-balanced"));
        assert!(!is_auto_endpoint("de-hysteria2"));
        assert_eq!(endpoint_strategy_name("auto-balanced"), "balanced");
        assert_eq!(endpoint_strategy_name("de-hysteria2"), "leastping");
    }
}
