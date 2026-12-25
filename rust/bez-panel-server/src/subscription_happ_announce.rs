//! Pure Happ announce policy over caller-owned locale/hour, pool and random inputs.
use crate::subscription_v2ray::v2ray_body;
use std::collections::BTreeMap;

pub struct HappGreetingInput<'a> {
    pub login: &'a str,
    pub display_name: &'a str,
    /// Legacy local Sunday = 0. Deriving local time is the caller's responsibility.
    pub weekday: u8,
    pub hour: u8,
    pub overrides: &'a BTreeMap<String, String>,
    pub pools: &'a BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HappGreetingError {
    InvalidLocalTime,
    InvalidCatalog,
    MissingPool,
    InvalidDraw,
    UnsupportedLegacyObjectKey,
}

fn next_draw(draws: &mut impl Iterator<Item = f64>) -> Result<f64, HappGreetingError> {
    draws
        .next()
        .filter(|value| (0.0..1.0).contains(value))
        .ok_or(HappGreetingError::InvalidDraw)
}

fn pool<'a>(
    pools: &'a BTreeMap<String, Vec<String>>,
    key: &str,
) -> Result<&'a [String], HappGreetingError> {
    pools
        .get(key)
        .map(Vec::as_slice)
        .ok_or(HappGreetingError::MissingPool)
}

fn pick_line<'a>(
    items: &'a [String],
    draws: &mut impl Iterator<Item = f64>,
) -> Result<&'a str, HappGreetingError> {
    let count = items.iter().filter(|s| s.contains("{name}")).count();
    let eligible = if count == 0 { items.len() } else { count };
    if eligible == 0 {
        return Err(HappGreetingError::MissingPool);
    }
    let index = (next_draw(draws)? * eligible as f64).floor() as usize;
    items
        .iter()
        .filter(|item| count == 0 || item.contains("{name}"))
        .nth(index)
        .map(String::as_str)
        .ok_or(HappGreetingError::InvalidDraw)
}

fn pick_greeting<'a>(
    input: &HappGreetingInput<'a>,
    draws: &mut impl Iterator<Item = f64>,
) -> Result<&'a str, HappGreetingError> {
    let pools = input.pools;
    if input.login.eq_ignore_ascii_case("oleg") && next_draw(draws)? < 0.7 {
        let themed = pool(pools, "oleg")?;
        if !themed.is_empty() {
            return pick_line(themed, draws);
        }
    }
    if next_draw(draws)? < 0.12 {
        let themed = pool(pools, "oleg")?;
        if !themed.is_empty() {
            return pick_line(themed, draws);
        }
    }
    let key = match (input.weekday, input.hour) {
        (1, _) if next_draw(draws)? < 0.4 => return pick_line(pool(pools, "monday")?, draws),
        (5, _) if next_draw(draws)? < 0.4 => return pick_line(pool(pools, "friday")?, draws),
        (0 | 6, _) => {
            let key = if next_draw(draws)? < 0.6 {
                "weekend"
            } else {
                "general"
            };
            return pick_line(pool(pools, key)?, draws);
        }
        (_, 0..=6 | 22..=23) => "night",
        (_, 7..=11) => "morning",
        (_, 12..=16) => "day",
        _ => "evening",
    };
    let bucket = pool(pools, key)?;
    let bucket = if bucket.is_empty() {
        pool(pools, "general")?
    } else {
        bucket
    };
    pick_line(bucket, draws)
}

// The first JavaScript replace receives the display name as a replacement
// pattern, not a literal. The pattern has no capture groups.
fn replace_name(template: &str, name: &str) -> String {
    const TOKEN: &str = "{name}";
    let mut result = String::new();
    let mut last = 0;
    for (start, _) in template.match_indices(TOKEN) {
        let end = start + TOKEN.len();
        result.push_str(&template[last..start]);
        let mut replacement = name.chars().peekable();
        while let Some(c) = replacement.next() {
            if c != '$' {
                result.push(c);
                continue;
            }
            match replacement.peek() {
                Some('$') => result.push('$'),
                Some('&') => result.push_str(TOKEN),
                Some('`') => result.push_str(&template[..start]),
                Some('\'') => result.push_str(&template[end..]),
                _ => {
                    result.push('$');
                    continue;
                }
            }
            replacement.next();
        }
        last = end;
    }
    result.push_str(&template[last..]);
    result
}

pub fn announce(
    input: HappGreetingInput<'_>,
    draws: &mut impl Iterator<Item = f64>,
) -> Result<String, HappGreetingError> {
    const WEEKDAYS: [&str; 7] = [
        "воскресенье",
        "понедельник",
        "вторник",
        "среду",
        "четверг",
        "пятницу",
        "субботу",
    ];
    let weekday = WEEKDAYS
        .get(input.weekday as usize)
        .copied()
        .filter(|_| input.hour < 24)
        .ok_or(HappGreetingError::InvalidLocalTime)?;
    // Legacy uses ordinary JS objects and inherited values produce a non-string
    // policy. Reject those ambiguous login keys instead of inventing a greeting.
    let lowered = input.login.to_ascii_lowercase();
    const INHERITED: &[&str] = &[
        "constructor",
        "__proto__",
        "__defineGetter__",
        "__defineSetter__",
        "__lookupGetter__",
        "__lookupSetter__",
        "hasOwnProperty",
        "isPrototypeOf",
        "propertyIsEnumerable",
        "toLocaleString",
        "toString",
        "valueOf",
    ];
    if INHERITED.contains(&lowered.as_str())
        || (!input.overrides.contains_key(input.login) && INHERITED.contains(&input.login))
    {
        return Err(HappGreetingError::UnsupportedLegacyObjectKey);
    }
    let name = input
        .overrides
        .get(input.login)
        .map(String::as_str)
        .filter(|value| !value.is_empty())
        .unwrap_or(input.display_name);
    let greeting = pick_greeting(&input, draws)?;
    let rendered = replace_name(greeting, name).replace("{weekday}", weekday);
    Ok(format!("base64:{}", v2ray_body(&rendered)))
}

const AUTHORITATIVE_CATALOG: &str = include_str!("../../../src/greetings/catalog.json");
const KINDS: [&str; 9] = [
    "monday", "friday", "weekend", "morning", "day", "evening", "night", "general", "oleg",
];

/// Only caller-owned account policy and already resolved local time vary per request.
/// The supplied overrides come from the approved infrastructure configuration.
pub struct AuthoritativeHappGreeting<'a> {
    pub login: &'a str,
    pub display_name: &'a str,
    pub weekday: u8,
    pub hour: u8,
    pub overrides: &'a BTreeMap<String, String>,
}

fn read_catalog() -> Result<BTreeMap<String, Vec<String>>, HappGreetingError> {
    let rows = serde_json::from_str::<Vec<serde_json::Value>>(AUTHORITATIVE_CATALOG)
        .map_err(|_| HappGreetingError::InvalidCatalog)?;
    let mut pools: BTreeMap<_, Vec<_>> = KINDS
        .into_iter()
        .map(|kind| (kind.to_owned(), Vec::new()))
        .collect();
    for row in rows {
        let kind = row
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .ok_or(HappGreetingError::InvalidCatalog)?;
        let text = row
            .get("text")
            .and_then(serde_json::Value::as_str)
            .ok_or(HappGreetingError::InvalidCatalog)?;
        pools
            .get_mut(kind)
            .ok_or(HappGreetingError::InvalidCatalog)?
            .push(text.to_owned());
    }
    if pools.values().any(Vec::is_empty) {
        return Err(HappGreetingError::InvalidCatalog);
    }
    Ok(pools)
}

/// Process-wide parsed corpus, identical to the asset embedded in the Node build.
pub fn authoritative_announce(
    input: AuthoritativeHappGreeting<'_>,
    draws: &mut impl Iterator<Item = f64>,
) -> Result<String, HappGreetingError> {
    type Catalog = BTreeMap<String, Vec<String>>;
    static POOLS: std::sync::OnceLock<Result<Catalog, HappGreetingError>> =
        std::sync::OnceLock::new();
    let pools = POOLS
        .get_or_init(read_catalog)
        .as_ref()
        .map_err(|error| *error)?;
    announce(
        HappGreetingInput {
            login: input.login,
            display_name: input.display_name,
            weekday: input.weekday,
            hour: input.hour,
            overrides: input.overrides,
            pools,
        },
        draws,
    )
}
