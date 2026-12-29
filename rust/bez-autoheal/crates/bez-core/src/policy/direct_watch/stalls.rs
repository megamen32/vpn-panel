//! What the beginnings of connections add up to: which site does not answer.
//!
//! `see` takes one packet, `tick` takes the time; both return the next state.
//! A site is reported after two of its connections stalled while some other
//! site answered, so a lost Wi-Fi reports nothing.
use super::packets::{Packet, Transport, ACK, FIN, RST, SYN};
use super::tls::{self, Hello};
use super::{names, SMART_DNS_PORT};
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

/// No reply to SYN: the system itself has repeated it twice by then.
const CONNECT_MS: u64 = 4_000;
/// The address answers, the site does not.
const HELLO_MS: u64 = 6_000;
/// An application that left earlier did not wait: it says nothing.
const PATIENCE_MS: u64 = 2_000;
/// Somebody must have answered this recently.
const ALIVE_MS: u64 = 60_000;
const STALLS_WANTED: usize = 2;
const STALLS_WITHIN_MS: u64 = 600_000;
const NAME_LIVES_MS: u64 = 3_600_000;
const MAX_ATTEMPTS: usize = 2_048;
const MAX_ADDRESSES: usize = 4_096;
const MAX_NAMES_OF_ADDRESS: usize = 3;
const MAX_HELLO: usize = 8_192;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Flow {
    client: SocketAddr,
    server: SocketAddr,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Stage {
    Connecting,
    Connected,
    /// Bytes of an unfinished ClientHello and the number of the next one.
    Greeting {
        bytes: Vec<u8>,
        next: u32,
    },
    /// The whole ClientHello is sent, with the name if it had one.
    Waiting(Option<String>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Attempt {
    since: u64,
    stage: Stage,
}

/// A site that did not answer, and where it was looked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stalled {
    pub host: String,
    pub address: IpAddr,
}

#[derive(Clone, Debug, Default)]
pub struct Watch {
    attempts: BTreeMap<Flow, Attempt>,
    names: BTreeMap<IpAddr, Vec<(String, u64)>>,
    stalls: BTreeMap<String, Vec<u64>>,
    alive: Option<u64>,
}

/// The internet itself. The addresses of the Smart DNS slots, of the home
/// network and of this computer never get to a VPN.
fn public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_multicast()
                || ip.is_unspecified()
                || ip.is_documentation()
                || (a == 100 && b & 0xc0 == 64)
                || (a == 198 && b & 0xfe == 18))
        }
        IpAddr::V6(ip) => ip.segments()[0] & 0xe000 == 0x2000,
    }
}

impl Watch {
    pub fn see(self, now: u64, packet: &Packet) -> (Self, Vec<Stalled>) {
        match packet.transport {
            Transport::Udp if [53, SMART_DNS_PORT].contains(&packet.from.port()) => {
                (self.learn(now, packet.payload), Vec::new())
            }
            Transport::Udp => (self, Vec::new()),
            Transport::Tcp { flags, sequence } => {
                let flow = |client, server| Flow { client, server };
                if packet.to.port() == 443 && public(packet.to.ip()) {
                    let flow = flow(packet.from, packet.to);
                    self.sent(now, flow, flags, sequence, packet.payload)
                } else if packet.from.port() == 443 && public(packet.from.ip()) {
                    self.received(now, flow(packet.to, packet.from), flags, packet.payload)
                } else {
                    (self, Vec::new())
                }
            }
        }
    }

    pub fn tick(self, now: u64) -> (Self, Vec<Stalled>) {
        let late = |attempt: &Attempt| {
            now.saturating_sub(attempt.since)
                >= match attempt.stage {
                    Stage::Connecting => CONNECT_MS,
                    _ => HELLO_MS,
                }
        };
        let (over, attempts): (BTreeMap<_, _>, _) = self
            .attempts
            .into_iter()
            .partition(|(_, attempt)| late(attempt));
        let fresh = |at: u64, lives: u64| now.saturating_sub(at) < lives;
        let rest = Self {
            attempts,
            names: self
                .names
                .into_iter()
                .filter(|(_, names)| names.iter().any(|(_, at)| fresh(*at, NAME_LIVES_MS)))
                .collect(),
            stalls: self
                .stalls
                .into_iter()
                .filter(|(_, at)| at.iter().any(|at| fresh(*at, STALLS_WITHIN_MS)))
                .collect(),
            alive: self.alive,
        };
        over.into_iter()
            .fold((rest, Vec::new()), |(watch, mut found), (flow, attempt)| {
                let (watch, more) = watch.stalled(now, flow, attempt);
                found.extend(more);
                (watch, found)
            })
    }

    fn learn(mut self, now: u64, payload: &[u8]) -> Self {
        let Some((host, addresses)) = names::answer(payload) else {
            return self;
        };
        for address in addresses.into_iter().filter(|address| public(*address)) {
            if self.names.len() >= MAX_ADDRESSES && !self.names.contains_key(&address) {
                break;
            }
            let known = self.names.entry(address).or_default();
            known.retain(|(name, _)| *name != host);
            known.insert(0, (host.clone(), now));
            known.truncate(MAX_NAMES_OF_ADDRESS);
        }
        self
    }

    fn sent(
        mut self,
        now: u64,
        flow: Flow,
        flags: u8,
        sequence: u32,
        payload: &[u8],
    ) -> (Self, Vec<Stalled>) {
        if flags & SYN != 0 {
            // A repeated SYN belongs to the same attempt.
            let again = matches!(self.attempts.get(&flow), Some(a) if a.stage == Stage::Connecting);
            if !again && self.attempts.len() < MAX_ATTEMPTS {
                let stage = Stage::Connecting;
                self.attempts.insert(flow, Attempt { since: now, stage });
            }
            return (self, Vec::new());
        }
        if flags & (RST | FIN) != 0 {
            return match self.attempts.remove(&flow) {
                Some(attempt) if now.saturating_sub(attempt.since) >= PATIENCE_MS => {
                    self.stalled(now, flow, attempt)
                }
                _ => (self, Vec::new()),
            };
        }
        if let Some(attempt) = self.attempts.get_mut(&flow) {
            attempt.stage = greeted(
                std::mem::replace(&mut attempt.stage, Stage::Connecting),
                sequence,
                payload,
            );
        }
        (self, Vec::new())
    }

    fn received(mut self, now: u64, flow: Flow, flags: u8, payload: &[u8]) -> (Self, Vec<Stalled>) {
        if flags & RST != 0 {
            // A reset in answer to the name of the site is a way to block it.
            // A refused port or a reset of a finished connection is not.
            return match self.attempts.remove(&flow) {
                Some(attempt) if matches!(attempt.stage, Stage::Waiting(Some(_))) => {
                    self.stalled(now, flow, attempt)
                }
                _ => (self, Vec::new()),
            };
        }
        if flags & (SYN | ACK) == SYN | ACK {
            if let Some(attempt) = self.attempts.get_mut(&flow) {
                if attempt.stage == Stage::Connecting {
                    *attempt = Attempt {
                        since: now,
                        stage: Stage::Connected,
                    };
                }
            }
            self.alive = Some(now);
        } else if !payload.is_empty() || flags & FIN != 0 {
            self.attempts.remove(&flow);
        }
        (self, Vec::new())
    }

    fn stalled(mut self, now: u64, flow: Flow, attempt: Attempt) -> (Self, Vec<Stalled>) {
        let alive = self
            .alive
            .is_some_and(|at| now.saturating_sub(at) < ALIVE_MS);
        let address = flow.server.ip();
        let hosts = match attempt.stage {
            _ if !alive => Vec::new(),
            Stage::Waiting(Some(host)) => vec![host],
            // Connected and silent: nothing was asked, nobody is to blame.
            Stage::Connected => Vec::new(),
            _ => self.named(now, address),
        };
        let found = hosts
            .into_iter()
            .filter(|host| {
                let seen = self.stalls.entry(host.clone()).or_default();
                seen.retain(|at| now.saturating_sub(*at) < STALLS_WITHIN_MS);
                seen.push(now);
                let enough = seen.len() >= STALLS_WANTED;
                if enough {
                    seen.clear();
                }
                enough
            })
            .map(|host| Stalled { host, address })
            .collect();
        (self, found)
    }

    fn named(&self, now: u64, address: IpAddr) -> Vec<String> {
        self.names
            .get(&address)
            .into_iter()
            .flatten()
            .filter(|(_, at)| now.saturating_sub(*at) < NAME_LIVES_MS)
            .map(|(name, _)| name.clone())
            .collect()
    }
}

/// The next stage after the client has sent these bytes.
fn greeted(stage: Stage, sequence: u32, payload: &[u8]) -> Stage {
    let (mut bytes, next) = match stage {
        Stage::Connected => (Vec::new(), sequence),
        Stage::Greeting { bytes, next } => (bytes, next),
        other => return other,
    };
    if payload.is_empty() || sequence != next || bytes.len() + payload.len() > MAX_HELLO {
        // A repeated packet, or one whose neighbour the filter did not show.
        return if bytes.is_empty() {
            Stage::Connected
        } else {
            Stage::Greeting { bytes, next }
        };
    }
    bytes.extend_from_slice(payload);
    match tls::hello(&bytes) {
        Hello::Name(host) => Stage::Waiting(Some(host.to_ascii_lowercase())),
        Hello::Nameless => Stage::Waiting(None),
        Hello::Incomplete => Stage::Greeting {
            next: next.wrapping_add(payload.len() as u32),
            bytes,
        },
    }
}

#[cfg(test)]
#[path = "stalls_tests.rs"]
mod tests;
