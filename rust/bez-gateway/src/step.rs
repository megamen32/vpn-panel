//! What the supervisor does next, as a function of what it knows and sees.
use std::net::Ipv4Addr;

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Timing {
    /// Seconds between successful subscription updates.
    pub refresh: u64,
    /// Seconds before another try after a failed update.
    pub retry: u64,
    /// Consecutive failed checks before acting.
    pub patience: u32,
    /// Longest pause between restarts of a crashing Xray.
    pub max_pause: u64,
}
impl Default for Timing {
    fn default() -> Self {
        Self {
            refresh: 1800,
            retry: 60,
            patience: 3,
            max_pause: 60,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Model {
    /// The home address and resolver the running configuration was made for.
    pub lan: Option<Ipv4Addr>,
    pub resolver: Ipv4Addr,
    pub fetch_at: u64,
    pub start_at: u64,
    pub pause: u64,
    pub silent: u32,
    pub offline: u32,
}
impl Model {
    pub fn new(lan: Option<Ipv4Addr>, resolver: Ipv4Addr) -> Self {
        Self {
            lan,
            resolver,
            fetch_at: 0,
            start_at: 0,
            pause: 1,
            silent: 0,
            offline: 0,
        }
    }
}

/// `None` means that the check was not made.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    pub now: u64,
    pub lan: Option<Ipv4Addr>,
    pub running: bool,
    /// Xray answered for a site that needs no outside resolver.
    pub local: Option<bool>,
    /// Xray answered for an ordinary site.
    pub upstream: Option<bool>,
    /// Another resolver that answers right now, asked past Xray.
    pub spare: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Action {
    Start,
    Restart,
    /// Make the configuration again from the stored subscription.
    Render {
        lan: Ipv4Addr,
        resolver: Ipv4Addr,
    },
    Fetch,
}

fn misses(before: u32, check: Option<bool>) -> u32 {
    match check {
        Some(true) => 0,
        Some(false) => before.saturating_add(1),
        None => before,
    }
}

pub fn step(model: &Model, seen: &Seen, timing: &Timing) -> (Model, Vec<Action>) {
    let mut next = Model {
        silent: misses(model.silent, seen.local),
        offline: misses(model.offline, seen.upstream),
        ..model.clone()
    };
    if seen.local == Some(true) {
        next.pause = 1;
    }
    // Without an address there is nothing to listen on and nobody to serve.
    let Some(lan) = seen.lan else {
        return (next, vec![]);
    };
    let mut actions = vec![];
    let moved = model.lan != Some(lan);
    let spare = seen
        .spare
        .filter(|r| next.offline >= timing.patience && *r != model.resolver);
    // A failed attempt is repeated with the same growing pause as a start.
    let due = seen.now >= model.start_at;
    if moved && !due {
    } else if moved || spare.is_some() {
        next.start_at = seen.now + model.pause;
        next.pause = (model.pause * 2).min(timing.max_pause);
        next.lan = Some(lan);
        next.resolver = spare.unwrap_or(model.resolver);
        next.silent = 0;
        next.offline = 0;
        actions.push(Action::Render {
            lan,
            resolver: next.resolver,
        });
    } else if !seen.running {
        if due {
            next.start_at = seen.now + model.pause;
            next.pause = (model.pause * 2).min(timing.max_pause);
            next.silent = 0;
            actions.push(Action::Start);
        }
    } else if next.silent >= timing.patience {
        next.silent = 0;
        actions.push(Action::Restart);
    }
    if seen.now >= model.fetch_at {
        next.fetch_at = seen.now + timing.retry;
        actions.push(Action::Fetch);
    }
    (next, actions)
}

/// A successful update postpones the next one; a failed one keeps the retry.
pub fn fetched(model: &Model, now: u64, timing: &Timing) -> Model {
    Model {
        fetch_at: now + timing.refresh,
        ..model.clone()
    }
}
