//! Fast, sticky selection for the main automatic VPN group.

const TOO_SLOW_MS: u32 = 2_000;
const FAST_ENOUGH_MS: u32 = 1_500;
const CONFIRMATIONS: u8 = 2;

#[derive(Debug, PartialEq, Eq)]
pub enum Next<'a> {
    Hold,
    Find,
    Switch(&'a str),
}

/// The tags used by the panel for the original Smart DNS main selector.
pub fn preferred_initial_route(tag: &str) -> bool {
    ["de-", "smart-de-", "full-de-", "fi-"]
        .into_iter()
        .any(|prefix| tag.starts_with(prefix))
}

/// `None` latency is a completed failed probe, not a missing measurement.
/// The caller resets the count when the engine, policy, network or current
/// choice changes. An unowned selector has no previous choice to protect.
pub fn next<'a>(
    bad_rounds: u8,
    owned: bool,
    active_latency_ms: Option<u32>,
    alternatives: &[(&'a str, u32)],
) -> (u8, Next<'a>) {
    if owned && active_latency_ms.is_some_and(|ms| ms <= TOO_SLOW_MS) {
        return (0, Next::Hold);
    }
    let count = bad_rounds.saturating_add(1).min(CONFIRMATIONS);
    if owned && count < CONFIRMATIONS {
        return (count, Next::Hold);
    }
    let winner = alternatives
        .iter()
        .filter(|(_, ms)| !owned || active_latency_ms.is_none() || *ms <= FAST_ENOUGH_MS)
        .min_by_key(|(name, ms)| (!owned && !preferred_initial_route(name), *ms, *name));
    (
        count,
        winner.map_or(Next::Find, |(name, _)| Next::Switch(name)),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regional_preference_applies_only_before_a_route_is_owned() {
        let routes = [("us-fast", 40), ("smart-de-near", 75), ("fi-near", 100)];
        assert_eq!(
            next(0, false, None, &routes).1,
            Next::Switch("smart-de-near")
        );
        assert_eq!(
            next(0, false, None, &routes[..1]).1,
            Next::Switch("us-fast")
        );
        assert_eq!(next(1, true, None, &routes).1, Next::Switch("us-fast"));
    }

    #[test]
    fn next_keeps_the_fast_route_until_a_confirmed_drop() {
        let routes = [("near", 35), ("far", 115)];
        assert_eq!(next(0, false, None, &routes).1, Next::Switch("near"));

        let (streak, decision) = next(0, true, None, &routes);
        assert_eq!((streak, decision), (1, Next::Hold));
        assert_eq!(next(streak, true, Some(40), &routes), (0, Next::Hold));
        assert_eq!(next(streak, true, None, &[]), (2, Next::Find));
        assert_eq!(
            next(streak, true, None, &[("far", 115)]),
            (2, Next::Switch("far"))
        );

        assert_eq!(next(2, true, Some(115), &routes), (0, Next::Hold));
        assert_eq!(next(0, true, Some(2_100), &routes), (1, Next::Hold));
        assert_eq!(
            next(1, true, Some(2_100), &[("far", 1_800)]),
            (2, Next::Find)
        );
        assert_eq!(
            next(1, true, Some(2_100), &routes),
            (2, Next::Switch("near"))
        );
    }
}
