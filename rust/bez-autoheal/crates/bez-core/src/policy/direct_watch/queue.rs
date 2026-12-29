//! Which of the reported sites is checked next. Every check opens the site a
//! few times, and a new rule restarts the engine, so both happen rarely.
use super::stalls::Stalled;
use std::collections::BTreeMap;

const MINUTE: u64 = 60_000;
const DAY: u64 = 24 * 60 * MINUTE;
/// Open connections through the VPN break when the engine restarts.
const BETWEEN_CHANGES: u64 = 2 * MINUTE;
const MAX_WAITING: usize = 16;
const MAX_KNOWN: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The site goes through the VPN now.
    Repaired,
    DirectWorks,
    /// It does not answer through the VPN either: the site itself is down.
    SiteDown,
    /// The person has decided about this site, or it is not for the VPN.
    Protected,
    /// The check did not take place.
    Postponed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Rest {
    until: u64,
    failures: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Queue {
    waiting: Vec<Stalled>,
    rests: BTreeMap<String, Rest>,
    changed: Option<u64>,
}

impl Queue {
    pub fn add(mut self, now: u64, stalled: Stalled) -> Self {
        let resting = self
            .rests
            .get(&stalled.host)
            .is_some_and(|rest| rest.until > now);
        let known = self.waiting.iter().any(|other| other.host == stalled.host);
        if !resting && !known && self.waiting.len() < MAX_WAITING {
            self.waiting.push(stalled);
        }
        self
    }

    pub fn next(mut self, now: u64) -> (Self, Option<Stalled>) {
        let early = self
            .changed
            .is_some_and(|at| now.saturating_sub(at) < BETWEEN_CHANGES);
        let next = (!early && !self.waiting.is_empty()).then(|| self.waiting.remove(0));
        (self, next)
    }

    pub fn finished(mut self, now: u64, host: &str, outcome: Outcome) -> Self {
        let failures = match outcome {
            Outcome::SiteDown => self.rests.get(host).map_or(0, |rest| rest.failures) + 1,
            _ => 0,
        };
        let pause = match outcome {
            // Also when the person removes the rule: it does not come back.
            Outcome::Repaired | Outcome::Protected => DAY,
            Outcome::DirectWorks => 30 * MINUTE,
            Outcome::SiteDown => ((30 * MINUTE) << failures.min(6)).min(DAY),
            Outcome::Postponed => MINUTE,
        };
        if outcome == Outcome::Repaired {
            self.changed = Some(now);
        }
        // What ended over a day ago says nothing any more.
        self.rests.retain(|_, rest| rest.until + DAY > now);
        if self.rests.len() < MAX_KNOWN || self.rests.contains_key(host) {
            let until = now + pause;
            self.rests.insert(host.into(), Rest { until, failures });
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(host: &str) -> Stalled {
        Stalled {
            host: host.into(),
            address: [93, 184, 215, 14].into(),
        }
    }
    fn next(queue: Queue, now: u64) -> (Queue, Option<String>) {
        let (queue, found) = queue.next(now);
        (queue, found.map(|stalled| stalled.host))
    }

    #[test]
    fn a_site_waits_once_and_rests_after_its_check() {
        let queue = Queue::default().add(0, site("a.org")).add(1, site("a.org"));
        let (queue, first) = next(queue, 2);
        assert_eq!(first.as_deref(), Some("a.org"));
        assert_eq!(next(queue.clone(), 3).1, None);
        for (outcome, pause) in [
            (Outcome::DirectWorks, 30 * MINUTE),
            (Outcome::SiteDown, 60 * MINUTE),
            (Outcome::Postponed, MINUTE),
            (Outcome::Repaired, DAY),
            (Outcome::Protected, DAY),
        ] {
            let queue = queue.clone().finished(0, "a.org", outcome);
            let at = |now| next(queue.clone().add(now, site("a.org")), now).1;
            assert_eq!(at(pause - 1), None, "{outcome:?}");
            assert_eq!(at(pause).as_deref(), Some("a.org"), "{outcome:?}");
        }
    }

    #[test]
    fn a_dead_site_is_checked_ever_more_rarely_up_to_a_day() {
        let pauses = (0..8).scan((Queue::default(), 0), |(queue, now), _| {
            *queue = std::mem::take(queue).finished(*now, "a.org", Outcome::SiteDown);
            let pause = queue.rests["a.org"].until - *now;
            *now += pause;
            Some(pause / MINUTE)
        });
        assert_eq!(
            pauses.collect::<Vec<_>>(),
            [60, 120, 240, 480, 960, 1440, 1440, 1440]
        );
    }

    #[test]
    fn a_change_holds_the_next_site_back() {
        let queue = Queue::default()
            .finished(1_000, "a.org", Outcome::Repaired)
            .add(1_000, site("b.org"));
        let (queue, early) = next(queue, BETWEEN_CHANGES);
        assert_eq!(early, None);
        let later = next(queue, BETWEEN_CHANGES + 1_000).1;
        assert_eq!(later.as_deref(), Some("b.org"));
    }
}
