//! Pure DNS transaction boundary. See native/README.md for adapter obligations.
use super::*;
use std::{collections::HashMap, net::Ipv4Addr};

pub const DOH: (&str, &str) = (SMART_DNS_UPSTREAM_IP, SMART_DNS_UPSTREAM_HOST);
const BASE: u32 = u32::from_be_bytes([198, 18, 0, 0]);
const LIMIT: usize = (1 << 17) - 2;

pub struct Resolver {
    rules: Vec<Value>,
    names: Vec<String>,
    slots: HashMap<String, usize>,
}

#[derive(Debug, PartialEq)]
pub enum Action {
    Reply(Vec<u8>),
    Persist { snapshot: String, reply: Vec<u8> },
    Forward(Vec<u8>),
}

fn frame(mut bytes: Vec<u8>, tcp: bool) -> Vec<u8> {
    if tcp {
        bytes.splice(..0, (bytes.len() as u16).to_be_bytes());
    }
    bytes
}

fn matches_name(rule: &Value, name: &str) -> bool {
    let contains = |key: &str, n: &str| {
        rule[key]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == n))
    };
    contains("domain", name)
        || contains("domain_suffix", name)
        || name
            .match_indices('.')
            .any(|(i, _)| contains("domain_suffix", &name[i + 1..]))
}

impl Resolver {
    pub fn active_addresses(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        (1..=self.names.len() as u32)
            .map(|slot| Ipv4Addr::from(BASE + slot))
            .filter(|ip| self.reverse(*ip).is_some())
    }

    pub fn new(payload: &Value, snapshot: &str) -> Result<Self, String> {
        let mut config = compile_smart_dns_config(payload, "macos", Path::new("unused"), 1080)
            .map_err(|e| e.to_string())?;
        let rules =
            serde_json::from_value(config["dns"]["rules"].take()).map_err(|e| e.to_string())?;
        Self::from_lowered(rules, snapshot)
    }

    pub fn from_rules(input: &Value, snapshot: &str) -> Result<Self, String> {
        let (rules, _) = super::config::compile_rules(input).map_err(|e| e.to_string())?;
        Self::from_lowered(rules, snapshot)
    }

    fn from_lowered(rules: Vec<Value>, snapshot: &str) -> Result<Self, String> {
        let names: Vec<String> = serde_json::from_str(snapshot).map_err(|e| e.to_string())?;
        let slots: HashMap<_, _> = names
            .iter()
            .cloned()
            .enumerate()
            .map(|(i, n)| (n, i + 1))
            .collect();
        if names.len() > LIMIT
            || slots.len() != names.len()
            || names.iter().any(|n| {
                n.len() > 253
                    || n.split('.').any(|l| l.is_empty() || l.len() > 63)
                    || !n.bytes().all(|b| {
                        b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b)
                    })
            })
        {
            return Err("invalid DNS snapshot".into());
        }
        Ok(Self {
            rules,
            names,
            slots,
        })
    }

    fn rule(&self, name: &str, kind: u16) -> Option<&Value> {
        let ty = match kind {
            1 => "A",
            28 => "AAAA",
            64 => "SVCB",
            65 => "HTTPS",
            _ => "other",
        };
        self.rules.iter().find(|r| {
            r["query_type"]
                .as_array()
                .map_or(true, |ts| ts.iter().any(|t| t == ty))
                && matches_name(r, name)
        })
    }

    pub fn reverse(&self, ip: Ipv4Addr) -> Option<&str> {
        let name = self
            .names
            .get(u32::from(ip).checked_sub(BASE + 1)? as usize)?;
        (self.rule(name, 1)?["server"] == "virtual").then_some(name)
    }

    pub fn shared_site(&self, name: &str) -> bool {
        self.rule(name, 1).is_some_and(|rule| {
            rule["answer"][0] == format!("*. 5 IN A {SMART_DNS_SITE_IP}")
                && rule["domain"]
                    .as_array()
                    .is_some_and(|names| names.iter().any(|n| n == name))
        })
    }

    pub fn query(&self, packet: &[u8], tcp: bool) -> Result<Action, &'static str> {
        let q = unframe(packet, tcp)?;
        let (name, kind, end) = question(q)?;
        if q[2] & 0xfe != 0 || q[3] & !0x30 != 0 || q[6..10] != [0; 4] {
            return Err("invalid DNS request");
        }
        match &q[10..12] {
            [0, 0] if end == q.len() => {}
            [0, 1]
                if q.len() >= end + 11
                    && q[end..end + 3] == [0, 0, 41]
                    && end + 11 + word(q, end + 9) as usize == q.len() => {}
            _ => return Err("invalid additional section"),
        }
        let Some(rule) = self.rule(&name, kind) else {
            return Ok(Action::Forward(q.to_vec()));
        };
        if rule["server"] == "upstream" {
            return Ok(Action::Forward(q.to_vec()));
        }
        let mut reply = q[..end].to_vec();
        reply[2] |= 128;
        reply[3] = if rule["rcode"] == "NXDOMAIN" {
            131
        } else {
            128
        };
        reply[10..12].fill(0);
        if kind != 1 || reply[3] == 131 {
            return Ok(Action::Reply(frame(reply, tcp)));
        }
        let mut snapshot = None;
        let (ip, ttl) = if rule["server"] == "virtual" {
            let slot = match self.slots.get(&name) {
                Some(&i) => i,
                None => {
                    if self.names.len() >= LIMIT {
                        return Err("fake pool exhausted");
                    }
                    let mut names = self.names.clone();
                    names.push(name);
                    snapshot =
                        Some(serde_json::to_string(&names).map_err(|_| "snapshot serialization")?);
                    names.len()
                }
            };
            (Ipv4Addr::from(BASE + slot as u32), 5)
        } else if name == "bez-smart-dns.invalid" {
            (Ipv4Addr::LOCALHOST, 30)
        } else {
            (SMART_DNS_SITE_IP.parse().unwrap(), 5)
        };
        reply[7] = 1;
        reply.extend([192, 12, 0, 1, 0, 1, 0, 0, 0, ttl, 0, 4]);
        reply.extend(ip.octets());
        let reply = frame(reply, tcp);
        Ok(match snapshot {
            Some(snapshot) => Action::Persist { snapshot, reply },
            None => Action::Reply(reply),
        })
    }
}

fn word(q: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([q[i], q[i + 1]])
}
fn unframe(packet: &[u8], tcp: bool) -> Result<&[u8], &'static str> {
    if !tcp {
        return Ok(packet);
    }
    if packet.len() < 2 || word(packet, 0) as usize + 2 != packet.len() {
        return Err("invalid TCP length");
    }
    Ok(&packet[2..])
}
fn question(q: &[u8]) -> Result<(String, u16, usize), &'static str> {
    if q.len() < 17 || q.len() > 65535 || word(q, 4) != 1 {
        return Err("expected one question");
    }
    let mut i = 12;
    let mut labels = Vec::new();
    loop {
        let len = *q.get(i).ok_or("short name")? as usize;
        i += 1;
        if len == 0 {
            break;
        }
        let label = q.get(i..i + len).ok_or("short label")?;
        if len > 63
            || i + len > 266
            || !label
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(b))
        {
            return Err("invalid label");
        }
        labels.push(std::str::from_utf8(label).map_err(|_| "invalid name")?);
        i += len;
    }
    if i + 4 > q.len() || word(q, i + 2) != 1 {
        return Err("expected IN question");
    }
    Ok((labels.join(".").to_ascii_lowercase(), word(q, i), i + 4))
}

/// Bind a raw DoH response to the outstanding Forward action.
pub fn upstream_reply(request: &[u8], response: &[u8], tcp: bool) -> Result<Vec<u8>, &'static str> {
    if question(request)? != question(response)?
        || request[..2] != response[..2]
        || response[2] & 0xf8 != 128
    {
        return Err("unmatched DNS reply");
    }
    if !tcp && response.len() > 512 {
        let mut truncated = request[..question(request)?.2].to_vec();
        truncated[2] |= 0x82;
        truncated[3] = 128;
        truncated[6..12].fill(0);
        return Ok(truncated);
    }
    Ok(frame(response.to_vec(), tcp))
}

#[cfg(test)]
mod tests;
