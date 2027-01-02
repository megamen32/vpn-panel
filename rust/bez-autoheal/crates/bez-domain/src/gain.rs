//! How much better another exit must be before traffic moves to it.
//!
//! The desktop client and gateway planners share the latency and download
//! improvement rules here. Neither measures routes or switches them.

use serde::{Deserialize, Serialize};

/// Three times better: below that a new address is not worth it.
pub const KEPT_ADDRESS_GAIN: u16 = 200;

/// The gain of the ordinary rule, for traffic that may change its address.
pub const ORDINARY_GAIN: f64 = 0.20;

/// The smallest difference of two answer times that is not noise.
pub const ANSWER_NOISE_MS: f64 = 50.0;

/// How many measurements in a row must show the gain before a healthy exit
/// is left. One measurement is noise.
pub const ROUNDS_IN_A_ROW: u16 = 2;

/// How long an earlier measurement still counts as the one before: the vote
/// of the client lives this long too.
pub const VOTE_TTL_MS: u64 = 600_000;

/// The gain in percent a group asks for: its own, or the one its kind implies.
pub fn wanted_gain(own: Option<u16>, keeps_address: bool) -> Option<u16> {
    own.or(keeps_address.then_some(KEPT_ADDRESS_GAIN))
}

/// Whether the time `after` is so much smaller than `before` that a move is
/// worth it. `gain` is the wanted gain in percent, `None` the ordinary rule.
pub fn time_worth_moving(before: f64, after: f64, noise: f64, gain: Option<u16>) -> bool {
    let saved = before - after;
    match gain {
        Some(percent) => before >= after * (1.0 + f64::from(percent) / 100.0) && saved >= noise,
        None => saved >= (before * ORDINARY_GAIN).max(noise),
    }
}

/// A speed reading is evidence only when it is positive and finite.
pub fn measured_speed(speed: Option<f64>) -> Option<f64> {
    speed.filter(|value| value.is_finite() && *value > 0.0)
}

/// Fastest measured download first; unmeasured paths sort last.
pub fn compare_speed(a: Option<f64>, b: Option<f64>) -> std::cmp::Ordering {
    measured_speed(b)
        .unwrap_or(0.0)
        .total_cmp(&measured_speed(a).unwrap_or(0.0))
}

/// The MaxSpeed gain rule shared by desktop and gateway.
pub fn speed_worth_moving(before: Option<f64>, after: Option<f64>, gain: Option<u16>) -> bool {
    let factor = gain.map_or(1.0 + ORDINARY_GAIN, |percent| {
        1.0 + f64::from(percent) / 100.0
    });
    measured_speed(before)
        .zip(measured_speed(after))
        .is_some_and(|(old, new)| new >= old * factor && new - old >= 1.0)
}

/// An exit that was worth moving to for `rounds` rounds in a row, the last
/// one at `checked_at_ms`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Better {
    pub target: String,
    pub rounds: u16,
    pub checked_at_ms: u64,
}

/// How often in a row `target` was worth moving to, this round at `at_ms`
/// included. The same moment is not a second round, another exit starts anew,
/// and so does a vote older than `VOTE_TTL_MS`.
pub fn seen_better(before: Option<&Better>, target: &str, at_ms: u64) -> Better {
    let again = before.filter(|before| {
        before.target == target
            && at_ms > before.checked_at_ms
            && at_ms - before.checked_at_ms <= VOTE_TTL_MS
    });
    Better {
        target: target.to_owned(),
        rounds: again.map_or(1, |before| before.rounds.saturating_add(1)),
        checked_at_ms: at_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn moves(before: f64, after: f64, gain: Option<u16>) -> bool {
        time_worth_moving(before, after, ANSWER_NOISE_MS, gain)
    }

    #[test]
    fn a_kept_address_leaves_only_an_exit_three_times_slower() {
        assert!(moves(600.0, 200.0, Some(KEPT_ADDRESS_GAIN)));
        assert!(!moves(599.0, 200.0, Some(KEPT_ADDRESS_GAIN)));
        assert!(!moves(60.0, 15.0, Some(KEPT_ADDRESS_GAIN)));
    }

    #[test]
    fn the_ordinary_rule_wants_a_fifth_and_more_than_noise() {
        assert!(moves(500.0, 400.0, None));
        assert!(!moves(500.0, 401.0, None));
        assert!(!moves(100.0, 60.0, None));
    }

    #[test]
    fn an_equal_or_slower_exit_never_wins() {
        for gain in [None, Some(0), Some(KEPT_ADDRESS_GAIN)] {
            assert!(!moves(100.0, 100.0, gain));
            assert!(!moves(100.0, 900.0, gain));
        }
    }

    #[test]
    fn the_own_gain_comes_first_and_only_a_kept_address_gets_the_implied_one() {
        assert_eq!(wanted_gain(None, false), None);
        assert_eq!(wanted_gain(None, true), Some(KEPT_ADDRESS_GAIN));
        assert_eq!(wanted_gain(Some(10), true), Some(10));
    }

    #[test]
    fn two_rounds_in_a_row_are_two_measurements_within_ten_minutes() {
        let first = seen_better(None, "fi", 1_000);
        assert_eq!(first.rounds, 1);
        assert_eq!(seen_better(Some(&first), "fi", 2_000).rounds, 2);
        assert_eq!(seen_better(Some(&first), "de", 2_000).rounds, 1);
        assert_eq!(seen_better(Some(&first), "fi", 1_000).rounds, 1);
        assert_eq!(
            seen_better(Some(&first), "fi", 1_000 + VOTE_TTL_MS).rounds,
            2
        );
        assert_eq!(
            seen_better(Some(&first), "fi", 1_001 + VOTE_TTL_MS).rounds,
            1
        );
    }
}
