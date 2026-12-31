//! When a site that did not answer is worth a doubt. One count for the packets
//! that the network card shows and for the failures that a browser reports.

const STALLS_WANTED: usize = 2;
pub const STALLS_WITHIN_MS: u64 = 600_000;

/// One stall more at `now`: what to remember, and whether it is enough. After
/// that the count starts again.
pub fn stalled(now: u64, seen: &[u64]) -> (Vec<u64>, bool) {
    let recent = seen
        .iter()
        .copied()
        .filter(|at| now.saturating_sub(*at) < STALLS_WITHIN_MS)
        .chain([now])
        .collect::<Vec<_>>();
    if recent.len() >= STALLS_WANTED {
        (Vec::new(), true)
    } else {
        (recent, false)
    }
}

/// What is known about a name that a page could not get.
#[derive(Clone, Copy, Debug)]
pub struct Evidence<'a> {
    /// How long ago the browser waited in vain.
    pub ages_ms: &'a [u64],
    /// The client has just asked by itself, without the VPN.
    pub direct_answers: bool,
    /// The same through the VPN; `None` when there was no way to ask.
    pub vpn_answers: Option<bool>,
}

/// Whether to offer the VPN. The client's own failure counts as one more stall,
/// so a single accident in the browser offers nothing.
pub fn worth_vpn(evidence: Evidence) -> bool {
    // Time runs forward from the edge of memory, so an age is a moment.
    let now = STALLS_WITHIN_MS;
    let seen = evidence
        .ages_ms
        .iter()
        .filter_map(|age| now.checked_sub(*age))
        .filter(|at| *at > 0)
        .collect::<Vec<_>>();
    !evidence.direct_answers && evidence.vpn_answers != Some(false) && stalled(now, &seen).1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn two_stalls_within_ten_minutes_are_enough_and_then_it_starts_again() {
        let (seen, enough) = stalled(1_000, &[]);
        assert_eq!((seen.as_slice(), enough), (&[1_000][..], false));
        assert_eq!(stalled(2_000, &seen), (vec![], true));
        let late = 1_000 + STALLS_WITHIN_MS;
        assert_eq!(stalled(late, &seen), (vec![late], false));
    }

    #[test]
    fn the_vpn_is_offered_only_for_what_does_not_answer_and_what_it_helps() {
        let worth = |ages_ms: &[u64], direct_answers, vpn_answers| {
            worth_vpn(Evidence {
                ages_ms,
                direct_answers,
                vpn_answers,
            })
        };
        assert!(worth(&[3_000], false, Some(true)));
        assert!(worth(&[3_000], false, None));
        // An accident: the site answers now.
        assert!(!worth(&[3_000, 9_000], true, Some(true)));
        // The site is down for everybody.
        assert!(!worth(&[3_000, 9_000], false, Some(false)));
        // Nobody has complained recently.
        assert!(!worth(&[], false, Some(true)));
        assert!(!worth(&[STALLS_WITHIN_MS, u64::MAX], false, Some(true)));
    }
}
