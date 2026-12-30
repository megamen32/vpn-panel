//! Whose proxy and DNS settings a Mac has. Every setting that BezVPN changes is
//! kept with what was there before, group by group, and is given back only
//! while it is still exactly what BezVPN wrote: a person or another program may
//! have changed it since. Plans only; reading and writing is somebody else's.
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Settings of one network service, as macOS names them.
pub type Fields = Map<String, Value>;
/// By the identifier of a network service.
pub type Values = BTreeMap<String, Fields>;
pub type Records = BTreeMap<String, Record>;
pub type Snapshot = BTreeMap<String, Service>;

pub const JOURNAL: &str = "bez.proxy-journal.v1";
/// Settings that mean something only together.
pub const GROUPS: [&[&str]; 5] = [
    &["HTTPEnable", "HTTPProxy", "HTTPPort"],
    &["HTTPSEnable", "HTTPSProxy", "HTTPSPort"],
    &["SOCKSEnable", "SOCKSProxy", "SOCKSPort"],
    &["ProxyAutoConfigEnable", "ProxyAutoConfigURLString"],
    &["ProxyAutoDiscoveryEnable"],
];
const PAC_ADDRESS: &str = "ProxyAutoConfigURLString";
const MOST_SERVICES: usize = 128;
const MOST_INTENTS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Http,
    Socks,
    /// No proxy at all, for one service that the person has chosen.
    Off,
}
impl Mode {
    pub fn read(word: &str) -> Option<Self> {
        match word {
            "http" => Some(Self::Http),
            "socks" => Some(Self::Socks),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
    fn uses(self, kind: &str) -> bool {
        match self {
            Self::Http => kind != "SOCKS",
            Self::Socks => kind == "SOCKS",
            Self::Off => false,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub original: Fields,
    pub applied: Fields,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Service {
    pub proxy: Fields,
    /// A real network that is connected now.
    pub eligible: bool,
}

/// macOS stores a switch as a number or as a truth value, for the same thing.
fn number(value: &Value) -> Option<i64> {
    match value {
        Value::Bool(value) => Some(i64::from(*value)),
        value => value.as_i64(),
    }
}
fn same(left: Option<&Value>, right: Option<&Value>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => match (number(left), number(right)) {
            (Some(left), Some(right)) => left == right,
            _ => left == right,
        },
        (left, right) => left.is_none() && right.is_none(),
    }
}
fn equal(left: &Fields, right: &Fields, group: &[&str]) -> bool {
    group
        .iter()
        .all(|key| same(left.get(*key), right.get(*key)))
}
fn equal_whole(left: &Fields, right: &Fields) -> bool {
    GROUPS.iter().all(|group| equal(left, right, group))
}
fn assign(from: &Fields, group: &[&str], to: &mut Fields) {
    for key in group {
        match from.get(*key) {
            Some(value) => to.insert((*key).into(), value.clone()),
            None => to.remove(*key),
        };
    }
}
/// Only what BezVPN may change, switches as numbers.
pub fn managed(fields: &Fields) -> Fields {
    GROUPS
        .iter()
        .flat_map(|group| group.iter())
        .filter_map(|key| {
            let value = fields.get(*key)?;
            let value = match number(value) {
                Some(value) if key.ends_with("Enable") => json!(value),
                _ => value.clone(),
            };
            Some(((*key).to_owned(), value))
        })
        .collect()
}
/// What the service has to become. The address of a PAC file stays there, only
/// its switch goes off.
pub fn desired(current: &Fields, mode: Mode, port: u16) -> Fields {
    let mut next = current.clone();
    for kind in ["HTTP", "HTTPS", "SOCKS"] {
        let used = mode.uses(kind);
        next.insert(format!("{kind}Enable"), json!(i32::from(used)));
        if used {
            next.insert(format!("{kind}Proxy"), json!("127.0.0.1"));
            next.insert(format!("{kind}Port"), json!(port));
        }
    }
    next.insert("ProxyAutoConfigEnable".into(), json!(0));
    next.insert("ProxyAutoDiscoveryEnable".into(), json!(0));
    next
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Off,
    Active,
    Pending,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    #[serde(rename = "proxy-on")]
    On,
    #[serde(rename = "proxy-off")]
    Off,
}
/// Written before macOS is asked for anything, so that an interrupted change
/// can be recognised later.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Pending {
    pub action: Action,
    pub request_id: String,
    pub before: Values,
    pub after: Values,
    pub proposed_records: Records,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_mode: Option<Mode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_port: Option<u16>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Journal {
    pub schema: String,
    pub uid: u32,
    pub generation: u64,
    pub state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<Mode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    pub records: Records,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<Pending>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_request_id: Option<String>,
    /// Changes that were given up, but that macOS may still finish later.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tombstones: Vec<Records>,
}

fn sound_fields(fields: &Fields) -> bool {
    fields.iter().all(|(key, value)| {
        let known = GROUPS.iter().any(|group| group.contains(&key.as_str()));
        let text = key.ends_with("Proxy") || key == PAC_ADDRESS;
        let right = match (text, value) {
            (true, Value::String(value)) => value.len() <= 4096 && !value.contains('\0'),
            (false, value) => {
                let most = if key.ends_with("Enable") { 1 } else { 65535 };
                value
                    .as_i64()
                    .is_some_and(|value| (0..=most).contains(&value))
            }
            _ => false,
        };
        known && right
    })
}
fn sound_names<T>(table: &BTreeMap<String, T>) -> bool {
    let name = |id: &String| !id.is_empty() && id.len() <= 128 && !id.contains('\0');
    table.len() <= MOST_SERVICES && table.keys().all(name)
}
fn sound_records(records: &Records) -> bool {
    sound_names(records)
        && records
            .values()
            .all(|record| sound_fields(&record.original) && sound_fields(&record.applied))
}
fn sound_choice(mode: Option<Mode>, port: Option<u16>) -> bool {
    mode != Some(Mode::Off) && port.map_or(true, |port| port >= 1024)
}
impl Journal {
    pub fn new(uid: u32) -> Self {
        Self {
            schema: JOURNAL.into(),
            uid,
            generation: 0,
            state: State::Off,
            mode: None,
            port: None,
            records: Records::new(),
            pending: None,
            last_request_id: None,
            tombstones: Vec::new(),
        }
    }
    /// The file lies on the disk between two starts, so nothing in it is taken
    /// for granted.
    pub fn sound(&self, uid: u32) -> bool {
        self.schema == JOURNAL
            && self.uid == uid
            && sound_choice(self.mode, self.port)
            && sound_records(&self.records)
            && self.tombstones.len() <= MOST_INTENTS
            && self.tombstones.iter().all(sound_records)
            && self.pending.as_ref().map_or(true, |pending| {
                sound_choice(pending.previous_mode, pending.previous_port)
                    && is_identifier(&pending.request_id)
                    && [&pending.before, &pending.after]
                        .into_iter()
                        .all(|values| sound_names(values) && values.values().all(sound_fields))
                    && sound_records(&pending.proposed_records)
            })
    }
    /// The newest intent first: it is what macOS may have written last.
    fn histories(&self) -> impl Iterator<Item = &Records> {
        self.pending
            .iter()
            .map(|pending| &pending.proposed_records)
            .chain([&self.records])
            .chain(&self.tombstones)
    }
    /// What was in the group before BezVPN, when the group is BezVPN's now.
    fn before(&self, current: &Fields, service: &str, group: &[&str]) -> Option<&Fields> {
        self.histories()
            .filter_map(|records| records.get(service))
            .find(|record| {
                equal(current, &record.applied, group)
                    && !equal(&record.original, &record.applied, group)
            })
            .map(|record| &record.original)
    }
    /// How many groups are still as BezVPN left them.
    pub fn remaining(&self, snapshot: &Snapshot) -> usize {
        let ours = |id: &str, proxy: &Fields| {
            let ours = |group: &&&[&str]| self.before(proxy, id, group).is_some();
            GROUPS.iter().filter(ours).count()
        };
        snapshot.iter().map(|(id, row)| ours(id, &row.proxy)).sum()
    }
    /// A proxy on this computer that BezVPN knows nothing about. Taking it for
    /// "what was there before" would later give back an address nobody listens on.
    pub fn somebody_elses(&self, snapshot: &Snapshot) -> bool {
        let on = |proxy: &Fields, key: &str| proxy.get(key).and_then(number) == Some(1);
        let text = |proxy: &Fields, key: &str| {
            let text = proxy.get(key).and_then(Value::as_str);
            text.unwrap_or_default().to_owned()
        };
        snapshot.iter().any(|(id, row)| {
            GROUPS[..3].iter().any(|group| {
                on(&row.proxy, group[0])
                    && is_this_computer(&text(&row.proxy, group[1]))
                    && self.before(&row.proxy, id, group).is_none()
            }) || on(&row.proxy, "ProxyAutoConfigEnable")
                && host_of(&text(&row.proxy, PAC_ADDRESS)).is_some_and(is_this_computer)
        })
    }
    /// Whether every connected network really goes through BezVPN.
    pub fn holds(&self, snapshot: &Snapshot) -> bool {
        let (Some(mode), Some(port)) = (self.mode, self.port) else {
            return true;
        };
        snapshot
            .iter()
            .filter(|(_, row)| row.eligible)
            .all(|(id, row)| {
                self.records.contains_key(id)
                    && equal_whole(&row.proxy, &desired(&row.proxy, mode, port))
            })
    }
    /// Keeps an unfinished change in mind. `false` when there are too many.
    pub fn keep_intent(&mut self, request: &str) -> bool {
        let proposed = self
            .pending
            .as_ref()
            .filter(|pending| pending.request_id == request && pending.action == Action::On)
            .map(|pending| pending.proposed_records.clone());
        match proposed {
            Some(proposed) if !self.tombstones.contains(&proposed) => {
                self.tombstones.push(proposed);
                self.tombstones.len() <= MOST_INTENTS
            }
            _ => true,
        }
    }
}
pub fn is_identifier(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(at, letter)| match at {
            8 | 13 | 18 | 23 => letter == b'-',
            _ => letter.is_ascii_hexdigit(),
        })
}
fn is_this_computer(host: &str) -> bool {
    let host = host.trim_matches(['[', ']', '.']).to_ascii_lowercase();
    host == "localhost"
        || host.parse::<IpAddr>().is_ok_and(|address| match address {
            IpAddr::V4(address) => address.is_loopback(),
            IpAddr::V6(address) => {
                address.is_loopback()
                    || address
                        .to_ipv4_mapped()
                        .is_some_and(|address| address.is_loopback())
            }
        })
}
fn host_of(address: &str) -> Option<&str> {
    let rest = address.split_once("://")?.1;
    let place = rest.split(['/', '?', '#']).next()?;
    let place = place.rsplit_once('@').map_or(place, |(_, place)| place);
    match place.strip_prefix('[') {
        Some(rest) => rest.split_once(']').map(|(host, _)| host),
        None => place.split(':').next(),
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Plan {
    pub before: Values,
    pub after: Values,
    pub records: Records,
}
impl Plan {
    pub fn changed(&self) -> usize {
        let nothing = Fields::new();
        self.after
            .iter()
            .map(|(id, after)| {
                let before = self.before.get(id).unwrap_or(&nothing);
                let changed = GROUPS.iter().filter(|group| !equal(before, after, group));
                changed.count()
            })
            .sum()
    }
    fn add(&mut self, id: &str, before: &Fields, after: &Fields) {
        self.before.insert(id.into(), managed(before));
        self.after.insert(id.into(), managed(after));
    }
}
/// Nothing but what BezVPN manages is written into the settings of a service.
pub fn merged(current: &Fields, desired: &Fields) -> Fields {
    let mut next = current.clone();
    GROUPS
        .iter()
        .for_each(|group| assign(desired, group, &mut next));
    next
}
pub fn matches(snapshot: &Snapshot, expected: &Values) -> bool {
    expected.iter().all(|(id, values)| {
        let row = snapshot.get(id);
        row.is_some_and(|row| equal_whole(&row.proxy, values))
    })
}
/// Every connected network goes through BezVPN. What was there before is taken
/// from the journal where BezVPN has already been.
pub fn turn_on(snapshot: &Snapshot, journal: &Journal, mode: Mode, port: u16) -> Plan {
    let mut plan = Plan {
        records: journal.records.clone(),
        ..Plan::default()
    };
    for (id, row) in snapshot.iter().filter(|(_, row)| row.eligible) {
        let after = desired(&row.proxy, mode, port);
        let mut original = managed(&row.proxy);
        for group in GROUPS {
            if let Some(before) = journal.before(&row.proxy, id, group) {
                assign(before, group, &mut original);
            }
        }
        plan.add(id, &row.proxy, &after);
        let applied = managed(&after);
        plan.records
            .insert(id.clone(), Record { original, applied });
    }
    plan
}
/// Everything that is still BezVPN's becomes what it was.
pub fn turn_off(snapshot: &Snapshot, journal: &Journal) -> Plan {
    let mut plan = Plan {
        records: journal.records.clone(),
        ..Plan::default()
    };
    if let Some(latest) = journal.histories().next() {
        plan.records.extend(latest.clone());
    }
    for (id, row) in snapshot {
        let mut next = row.proxy.clone();
        for group in GROUPS {
            if let Some(before) = journal.before(&row.proxy, id, group) {
                assign(before, group, &mut next);
            }
        }
        if !equal_whole(&next, &row.proxy) {
            plan.add(id, &row.proxy, &next);
        }
    }
    plan
}
/// Takes back one unfinished change, to what was there right before it.
pub fn take_back(snapshot: &Snapshot, pending: &Pending) -> Plan {
    let mut plan = Plan::default();
    for (id, before) in &pending.before {
        if let (Some(row), Some(ours)) = (snapshot.get(id), pending.after.get(id)) {
            let mut next = row.proxy.clone();
            for group in GROUPS {
                if equal(&row.proxy, ours, group) {
                    assign(before, group, &mut next);
                }
            }
            plan.add(id, &row.proxy, &next);
        }
    }
    plan
}

/// A person sets the proxy of one service by hand. The records lie in their own
/// folder and hold the same thing as the journal.
pub fn choose(
    id: &str,
    current: &Fields,
    saved: &Records,
    mode: Mode,
    port: u16,
) -> (Fields, Record) {
    let after = desired(current, mode, port);
    let mut original = managed(current);
    if let Some(record) = saved.get(id) {
        for group in GROUPS {
            if equal(current, &record.applied, group) {
                assign(&record.original, group, &mut original);
            }
        }
    }
    let applied = managed(&after);
    (after, Record { original, applied })
}
/// The settings with everything of ours given back, `None` when nothing is ours.
pub fn given_back(current: &Fields, record: &Record) -> Option<Fields> {
    let mut next = current.clone();
    let ours = GROUPS.iter().filter(|group| {
        !equal(current, &record.original, group) && equal(current, &record.applied, group)
    });
    let count = ours
        .map(|group| assign(&record.original, group, &mut next))
        .count();
    (count > 0).then_some(next)
}
/// Records that are not given back yet, judged by what macOS shows now. A
/// service that is gone keeps its record.
pub fn unfinished(saved: &Records, now: &Values) -> Records {
    let done = |id: &str, record: &Record| {
        now.get(id)
            .is_some_and(|now| amounts_to(now, &record.original))
    };
    saved
        .iter()
        .filter(|(id, record)| !done(id, record))
        .map(|(id, record)| (id.clone(), record.clone()))
        .collect()
}
/// Off is off: macOS keeps the address of a proxy that is switched off, and
/// nobody misses one that was not there before.
pub fn amounts_to(now: &Fields, wanted: &Fields) -> bool {
    GROUPS.iter().all(|group| same_group(now, wanted, group))
}
fn same_group(now: &Fields, wanted: &Fields, group: &[&str]) -> bool {
    let off = |fields: &Fields| fields.get(group[0]).and_then(number).unwrap_or(0) == 0;
    let nowhere = group[1..].iter().all(|key| !wanted.contains_key(*key));
    let address = nowhere || equal(now, wanted, &group[1..]);
    equal(now, wanted, group) || off(now) && off(wanted) && address
}
/// What macOS's own `networksetup` has to be told to come from `now` to
/// `wanted`. It lets an administrator do this without a password, any other
/// program would have to ask for one every time.
pub fn orders(service: &str, now: &Fields, wanted: &Fields) -> Vec<Vec<String>> {
    const NAMES: [(&str, &str); 5] = [
        ("-setwebproxy", "-setwebproxystate"),
        ("-setsecurewebproxy", "-setsecurewebproxystate"),
        ("-setsocksfirewallproxy", "-setsocksfirewallproxystate"),
        ("-setautoproxyurl", "-setautoproxystate"),
        ("", "-setproxyautodiscovery"),
    ];
    let word = |value: &Value| match value {
        Value::String(text) => text.clone(),
        value => value.to_string(),
    };
    let order = |name: &str, rest: Vec<String>| [vec![name.into(), service.into()], rest].concat();
    let changed = GROUPS
        .iter()
        .zip(NAMES)
        .filter(|(group, _)| !same_group(now, wanted, group));
    changed
        .flat_map(|(group, (place, switch))| {
            let on = |fields: &Fields| fields.get(group[0]).and_then(number) == Some(1);
            let address = group[1..].iter().map(|key| wanted.get(*key).map(word));
            let address = address.collect::<Option<Vec<_>>>().unwrap_or_default();
            // A new address switches the proxy on by itself.
            let moved = !address.is_empty() && !equal(now, wanted, &group[1..]);
            let state = if on(wanted) { "on" } else { "off" };
            let turned = on(wanted) != (moved || on(now));
            let moved = moved.then(|| order(place, address));
            let turned = turned.then(|| order(switch, vec![state.into()]));
            moved.into_iter().chain(turned)
        })
        .collect()
}
/// The first versions did not write down the address of the PAC file, so it
/// cannot be said whose it is.
pub fn unknown_pac(current: &Fields, record: &Record) -> bool {
    current.contains_key(PAC_ADDRESS)
        && !(record.original.contains_key(PAC_ADDRESS) && record.applied.contains_key(PAC_ADDRESS))
}

pub const DNS_ADDRESSES: &str = "ServerAddresses";
pub const DNS_PORT: &str = "ServerPort";

fn dns_part(fields: &Fields, port: u16) -> Fields {
    let kept = |key: &&str| fields.get(*key).map(|value| ((*key).into(), value.clone()));
    let mut part: Fields = [DNS_ADDRESSES, DNS_PORT].iter().filter_map(kept).collect();
    if orphan_port(&part, port) {
        part.remove(DNS_PORT);
    }
    part
}
/// Our port without our address. `networksetup` and the settings of macOS keep
/// the port when a person changes the servers, and then no name opens.
fn orphan_port(fields: &Fields, port: u16) -> bool {
    fields.get(DNS_ADDRESSES) != Some(&json!(["127.0.0.1"]))
        && fields.get(DNS_PORT).and_then(number) == Some(i64::from(port))
}
fn asks_us(fields: &Fields, port: u16) -> bool {
    fields.get(DNS_ADDRESSES) == Some(&json!(["127.0.0.1"]))
        && fields.get(DNS_PORT).and_then(number) == Some(i64::from(port))
}
/// Our address without our port. macOS and other VPN programs can drop the port
/// when they write a service anew, and then nothing answers there. With our own
/// record of the service this is still our change, not somebody's choice.
fn lost_port(fields: &Fields) -> bool {
    fields.get(DNS_ADDRESSES) == Some(&json!(["127.0.0.1"])) && !fields.contains_key(DNS_PORT)
}
/// Every service in `now` asks the resolver of BezVPN. `saved` remembers what it
/// asked before and has to be on the disk before the changes are made.
pub fn dns_on(now: &Values, saved: &mut Values, port: u16) -> Values {
    let others = now.iter().filter(|(_, fields)| !asks_us(fields, port));
    others
        .map(|(id, fields)| {
            if !(lost_port(fields) && saved.contains_key(id)) {
                saved.insert(id.clone(), dns_part(fields, port));
            }
            let mut next = fields.clone();
            next.insert(DNS_ADDRESSES.into(), json!(["127.0.0.1"]));
            next.insert(DNS_PORT.into(), json!(port));
            (id.clone(), next)
        })
        .collect()
}
/// The opposite. Somebody else's choice made since then stays, only without our
/// port, and its record is forgotten all the same.
pub fn dns_off(now: &Values, saved: &mut Values, port: u16) -> Values {
    now.iter()
        .filter_map(|(id, fields)| {
            let before = saved.remove(id);
            let mut next = fields.clone();
            if orphan_port(fields, port) {
                next.remove(DNS_PORT);
            } else if asks_us(fields, port) || lost_port(fields) {
                // An earlier version may have recorded an orphan port.
                assign(
                    &dns_part(&before?, port),
                    &[DNS_ADDRESSES, DNS_PORT],
                    &mut next,
                );
            } else {
                return None;
            }
            Some((id.clone(), next))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    // Protects: a person's own settings come back exactly, and what somebody
    // changed in the meantime is never overwritten.
    use super::*;

    fn fields(value: Value) -> Fields {
        value.as_object().unwrap().clone()
    }
    fn before() -> Fields {
        fields(json!({"HTTPEnable": 0, "HTTPSEnable": 0, "SOCKSEnable": 0,
            "ProxyAutoConfigEnable": 1, "ProxyAutoDiscoveryEnable": 1,
            "ProxyAutoConfigURLString": "https://foreign.invalid/pac", "ExceptionList": ["*.local"]}))
    }
    fn network(proxy: Fields, eligible: bool) -> Snapshot {
        [("service".to_owned(), Service { proxy, eligible })].into()
    }

    // `networksetup` as far as it matters here.
    fn obeyed(mut now: Fields, orders: &[Vec<String>]) -> Fields {
        for order in orders {
            let words = order.iter().map(String::as_str).collect::<Vec<_>>();
            let kind = |name: &str| match name {
                name if name.starts_with("-setweb") => "HTTP",
                name if name.starts_with("-setsecure") => "HTTPS",
                _ => "SOCKS",
            };
            match words[..] {
                [name, "Wi-Fi", host, port] => {
                    let kind = kind(name);
                    now.insert(format!("{kind}Enable"), json!(1));
                    now.insert(format!("{kind}Proxy"), json!(host));
                    let port = port.parse::<u16>().unwrap();
                    now.insert(format!("{kind}Port"), json!(port));
                }
                ["-setautoproxyurl", "Wi-Fi", address] => {
                    now.insert("ProxyAutoConfigEnable".into(), json!(1));
                    now.insert(PAC_ADDRESS.into(), json!(address));
                }
                [name, "Wi-Fi", state @ ("on" | "off")] => {
                    let key = match name {
                        "-setautoproxystate" => "ProxyAutoConfigEnable".into(),
                        "-setproxyautodiscovery" => "ProxyAutoDiscoveryEnable".into(),
                        name => format!("{}Enable", kind(name)),
                    };
                    now.insert(key, json!(i32::from(state == "on")));
                }
                _ => panic!("{words:?}"),
            }
        }
        now
    }

    #[test]
    fn the_own_tool_of_macos_brings_every_choice_and_the_way_back() {
        let office = fields(
            json!({"HTTPEnable": 1, "HTTPProxy": "office", "HTTPPort": 3128,
            "SOCKSEnable": 0, "SOCKSProxy": "old", "SOCKSPort": 1080}),
        );
        for start in [Fields::new(), before(), office] {
            let (mut now, mut records) = (start.clone(), Records::new());
            for mode in [Mode::Http, Mode::Off, Mode::Socks, Mode::Http] {
                let (next, record) = choose("a", &now, &records, mode, 10809);
                now = obeyed(now.clone(), &orders("Wi-Fi", &now, &next));
                assert!(amounts_to(&now, &next), "{now:?} {next:?}");
                assert_eq!(orders("Wi-Fi", &now, &next), Vec::<Vec<String>>::new());
                records.insert("a".into(), record);
            }
            let next = given_back(&now, &records["a"]).unwrap();
            now = obeyed(now.clone(), &orders("Wi-Fi", &now, &next));
            let left = unfinished(&records, &[("a".to_owned(), now.clone())].into());
            assert!(left.is_empty(), "{start:?} {now:?}");
        }
        let on = desired(&Fields::new(), Mode::Socks, 10808);
        let orders = orders("My \"Wi-Fi\"", &Fields::new(), &on);
        assert_eq!(
            orders,
            [[
                "-setsocksfirewallproxy",
                "My \"Wi-Fi\"",
                "127.0.0.1",
                "10808"
            ]]
        );
    }
    #[test]
    fn our_settings_come_and_go_and_the_rest_is_not_touched() {
        let now = network(before(), true);
        let journal = Journal::new(501);
        let plan = turn_on(&now, &journal, Mode::Http, 28109);
        let ours = merged(&before(), &plan.after["service"]);
        assert_eq!(ours["HTTPProxy"], "127.0.0.1");
        assert_eq!(ours["ProxyAutoConfigEnable"], 0);
        assert_eq!(
            ours["ProxyAutoConfigURLString"],
            "https://foreign.invalid/pac"
        );
        assert_eq!(ours["ExceptionList"], json!(["*.local"]));
        assert!(!plan.after["service"].contains_key("ExceptionList"));
        let journal = Journal {
            records: plan.records,
            mode: Some(Mode::Http),
            port: Some(28109),
            ..journal
        };
        assert!(journal.sound(501) && !journal.sound(502));
        let now = network(ours.clone(), true);
        assert!(journal.holds(&now) && journal.remaining(&now) > 0);
        // Another mode still knows what was there before BezVPN.
        let next = turn_on(&now, &journal, Mode::Socks, 28108);
        assert_eq!(next.records["service"].original, managed(&before()));
        let off = turn_off(&now, &journal);
        let back = merged(&ours, &off.after["service"]);
        assert!(equal_whole(&back, &before()));
        assert_eq!(journal.remaining(&network(back, true)), 0);
    }

    #[test]
    fn a_change_by_somebody_else_stays() {
        let now = network(before(), true);
        let plan = turn_on(&now, &Journal::new(501), Mode::Http, 28109);
        let journal = Journal {
            records: plan.records,
            ..Journal::new(501)
        };
        let mut theirs = merged(&before(), &plan.after["service"]);
        theirs.insert(PAC_ADDRESS.into(), json!("https://changed.invalid/pac"));
        theirs.insert("HTTPSProxy".into(), json!("192.0.2.40"));
        let off = turn_off(&network(theirs.clone(), true), &journal);
        let after = merged(&theirs, &off.after["service"]);
        assert_eq!(after[PAC_ADDRESS], "https://changed.invalid/pac");
        assert_eq!(after["ProxyAutoConfigEnable"], 0);
        assert_eq!(after["HTTPSProxy"], "192.0.2.40");
        assert_eq!(after["HTTPEnable"], 0);
        assert!(!after.contains_key("HTTPProxy"));
    }

    #[test]
    fn a_proxy_of_this_computer_that_is_not_ours_is_no_starting_point() {
        let journal = Journal::new(501);
        assert!(!journal.somebody_elses(&network(before(), true)));
        let theirs = desired(&before(), Mode::Socks, 1080);
        assert!(journal.somebody_elses(&network(theirs, true)));
        for (address, here) in [
            ("http://127.0.0.1:9/pac", true),
            ("http://[::1]:9/pac", true),
            ("http://a@localhost/pac", true),
            ("https://proxy.example/127.0.0.1", false),
            ("file:///pac", false),
        ] {
            let mut pac = before();
            pac.insert(PAC_ADDRESS.into(), json!(address));
            assert_eq!(
                journal.somebody_elses(&network(pac, true)),
                here,
                "{address}"
            );
        }
        for (host, here) in [
            ("127.7.8.9", true),
            ("[::1]", true),
            ("::ffff:127.0.0.1", true),
            ("LOCALHOST.", true),
            ("192.0.2.1", false),
            ("proxy.example", false),
        ] {
            assert_eq!(is_this_computer(host), here, "{host}");
        }
    }

    #[test]
    fn one_service_chosen_by_hand_comes_back_too() {
        let (ours, record) = choose("service", &before(), &Records::new(), Mode::Http, 28109);
        let saved: Records = [("service".to_owned(), record.clone())].into();
        let (again, second) = choose("service", &ours, &saved, Mode::Off, 28109);
        assert_eq!(second.original, record.original);
        assert_eq!(again["HTTPEnable"], 0);
        let back = given_back(&ours, &record).unwrap();
        assert!(equal_whole(&back, &before()) && given_back(&back, &record).is_none());
        let now = |fields: &Fields| Values::from([("service".to_owned(), fields.clone())]);
        assert!(unfinished(&saved, &now(&back)).is_empty());
        assert_eq!(unfinished(&saved, &now(&ours)), saved);
        assert_eq!(unfinished(&saved, &Values::new()), saved);
        // A record of the first versions has no address of the PAC file.
        let mut old = record;
        old.original.remove(PAC_ADDRESS);
        old.applied.remove(PAC_ADDRESS);
        let partly = given_back(&ours, &old).unwrap();
        assert_eq!(partly["ProxyAutoConfigEnable"], 0);
        assert!(unknown_pac(&ours, &old));
    }

    #[test]
    fn a_switch_is_the_same_as_a_number_or_as_a_truth() {
        let mut truth = before();
        truth.insert("ProxyAutoConfigEnable".into(), json!(true));
        assert!(equal_whole(&truth, &before()));
        assert_eq!(managed(&truth)["ProxyAutoConfigEnable"], 1);
    }

    #[test]
    fn a_damaged_journal_is_refused() {
        let journal = Journal::new(501);
        let read = |change: &dyn Fn(&mut Value)| {
            let mut value = serde_json::to_value(&journal).unwrap();
            change(&mut value);
            serde_json::from_value::<Journal>(value).is_ok_and(|journal| journal.sound(501))
        };
        assert!(read(&|_| ()));
        let record = |fields: Value| json!({"s": {"original": fields, "applied": {}}});
        for (key, value) in [
            ("schema", json!("other")),
            ("extra", json!(1)),
            ("mode", json!("off")),
            ("port", json!(80)),
            ("generation", json!(-1)),
            ("records", record(json!({"Unknown": 1}))),
            ("records", record(json!({"HTTPEnable": 2}))),
            ("records", record(json!({"HTTPProxy": 1}))),
            ("records", json!({"": {"original": {}, "applied": {}}})),
            ("tombstones", json!(vec![json!({}); 17])),
        ] {
            let change = |journal: &mut Value| journal[key] = value.clone();
            assert!(!read(&change), "{key}: {value}");
        }
    }

    #[test]
    fn the_resolver_is_given_back_only_where_it_is_ours() {
        let ask = |servers: Value, port: Value| {
            fields(
                json!({"ServerAddresses": servers, "ServerPort": port, "SearchDomains": ["lan"]}),
            )
        };
        let earlier = fields(json!({"SearchDomains": ["lan"]}));
        let now: Values = [
            ("a".to_owned(), earlier.clone()),
            ("b".to_owned(), ask(json!(["192.0.2.53"]), json!(53))),
            ("c".to_owned(), ask(json!(["127.0.0.1"]), json!(28153))),
        ]
        .into();
        let mut saved = Values::new();
        let changes = dns_on(&now, &mut saved, 28153);
        assert_eq!(changes.len(), 2);
        assert_eq!(saved.keys().collect::<Vec<_>>(), ["a", "b"]);
        assert_eq!(changes["a"], ask(json!(["127.0.0.1"]), json!(28153)));
        // Since then the person has chosen another server for `b`.
        let theirs = ask(json!(["198.51.100.1"]), json!(53));
        let now: Values = [
            ("a".to_owned(), changes["a"].clone()),
            ("b".to_owned(), theirs),
        ]
        .into();
        let back = dns_off(&now, &mut saved, 28153);
        assert_eq!(back, [("a".to_owned(), earlier)].into());
        assert!(saved.is_empty());
    }

    #[test]
    fn our_port_does_not_stay_without_our_address() {
        let one = |value: Value| Values::from([("wifi".to_owned(), fields(value))]);
        let mut saved = Values::new();
        dns_on(&one(json!({})), &mut saved, 28153);
        // The person removed the servers while Smart DNS was on.
        let off = dns_off(&one(json!({"ServerPort": 28153})), &mut saved, 28153);
        assert_eq!(off, one(json!({})));
        // Or chose their own: they stay, without our port.
        let theirs = json!({"ServerAddresses": ["192.0.2.53"], "ServerPort": 28153});
        let off = dns_off(&one(theirs), &mut saved, 28153);
        assert_eq!(off, one(json!({"ServerAddresses": ["192.0.2.53"]})));
        // It is not recorded either, nor brought back from an older record.
        let ours = dns_on(&one(json!({"ServerPort": 28153})), &mut saved, 28153);
        assert_eq!(saved, one(json!({})));
        let mut older = one(json!({"ServerPort": 28153}));
        assert_eq!(dns_off(&ours, &mut older, 28153), one(json!({})));
    }

    #[test]
    fn a_lost_port_does_not_leave_a_dead_resolver_behind() {
        let earlier = fields(json!({"ServerAddresses": ["192.0.2.53"]}));
        let lost = fields(json!({"ServerAddresses": ["127.0.0.1"]}));
        let one = |fields: &Fields| Values::from([("vpn".to_owned(), fields.clone())]);
        let mut saved = Values::new();
        dns_on(&one(&earlier), &mut saved, 28153);
        // Another program dropped the port, then Smart DNS was applied again.
        let again = dns_on(&one(&lost), &mut saved, 28153);
        assert_eq!(again["vpn"][DNS_PORT], json!(28153));
        assert_eq!(saved, one(&earlier));
        // It was dropped once more before Smart DNS was turned off.
        assert_eq!(dns_off(&one(&lost), &mut saved, 28153), one(&earlier));
        assert!(saved.is_empty());
        // Without a record it is the person's own resolver and comes back as is.
        let ours = dns_on(&one(&lost), &mut saved, 28153);
        assert_eq!(dns_off(&ours, &mut saved, 28153), one(&lost));
        assert!(dns_off(&one(&lost), &mut saved, 28153).is_empty());
    }
}
