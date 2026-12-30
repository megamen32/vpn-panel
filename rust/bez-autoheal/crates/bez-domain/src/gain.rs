//! How much better another exit must be before traffic moves to it.
//!
//! The one rule for every place that chooses an exit by time: the client on a
//! computer and the planner on the home gateway call this same function.

/// Three times better: below that a new address is not worth it.
pub const KEPT_ADDRESS_GAIN: u16 = 200;

/// The gain of the ordinary rule, for traffic that may change its address.
pub const ORDINARY_GAIN: f64 = 0.20;

/// The smallest difference of two answer times that is not noise.
pub const ANSWER_NOISE_MS: f64 = 50.0;

/// Whether the time `after` is so much smaller than `before` that a move is
/// worth it. `gain` is the wanted gain in percent, `None` the ordinary rule.
pub fn time_worth_moving(before: f64, after: f64, noise: f64, gain: Option<u16>) -> bool {
    let saved = before - after;
    match gain {
        Some(percent) => before >= after * (1.0 + f64::from(percent) / 100.0) && saved >= noise,
        None => saved >= (before * ORDINARY_GAIN).max(noise),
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
}
