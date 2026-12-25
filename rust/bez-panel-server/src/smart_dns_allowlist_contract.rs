//! Pure allow-list wire planning; the existing Go gateway alone owns state.
use serde_json::{json, Value};
const DAY: i64 = 86_400_000;
const SAFE: f64 = 9_007_199_254_740_991.0;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Invalid {
    Body,
    Ip,
    Ttl,
    TooLarge,
    OwnerReply,
}
pub enum Command {
    List,
    Add {
        raw_ip: String,
        key: String,
        ttl_ms: i64,
        source: String,
    },
    Remove {
        raw_ip: String,
        key: String,
    },
}
fn owner_key(s: &str) -> &str {
    let s = s.trim();
    let s = s.strip_prefix("::ffff:").unwrap_or(s);
    if let Some((head, _)) = s.split_once(',') {
        head.trim()
    } else {
        s
    }
}
fn text<'a>(v: &'a Value, k: &str) -> Result<Option<&'a str>, Invalid> {
    match v.get(k) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s)),
        _ => Err(Invalid::Body),
    }
}
fn js_number(s: &str) -> f64 {
    let s = s.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    if s.is_empty() {
        return 0.0;
    }
    if matches!(s, "Infinity" | "+Infinity") {
        return f64::INFINITY;
    }
    if s == "-Infinity" {
        return f64::NEG_INFINITY;
    }
    for (prefix, radix) in [
        ("0x", 16),
        ("0X", 16),
        ("0b", 2),
        ("0B", 2),
        ("0o", 8),
        ("0O", 8),
    ] {
        if let Some(n) = s.strip_prefix(prefix) {
            if n.is_empty() {
                return f64::NAN;
            }
            return n
                .chars()
                .try_fold(0f64, |acc, c| {
                    c.to_digit(radix)
                        .map(|d| acc * f64::from(radix) + f64::from(d))
                })
                .unwrap_or(f64::NAN);
        }
    }
    if !s
        .bytes()
        .all(|c| c.is_ascii_digit() || matches!(c, b'.' | b'+' | b'-' | b'e' | b'E'))
    {
        return f64::NAN;
    }
    s.parse().unwrap_or(f64::NAN)
}
fn falsy(n: f64) -> bool {
    n == 0.0 || n.is_nan()
}
fn ttl(body: &Value) -> Result<i64, Invalid> {
    let mut n = js_number(text(body, "ttlMs")?.unwrap_or("0"));
    let hours = text(body, "ttlHours")?;
    if falsy(n) {
        if let Some(h) = hours.filter(|h| !h.is_empty()) {
            n = js_number(h) * 3_600_000.0
        }
    }
    if falsy(n) {
        n = DAY as f64
    }
    if !n.is_finite() || n.fract() != 0.0 || n.abs() > SAFE || n > SAFE - 8_640_000_000_000_000.0 {
        return Err(Invalid::Ttl);
    }
    Ok(n as i64)
}
fn body_ip(body: &Value) -> Result<(&str, &str), Invalid> {
    if !body.is_object() {
        return Err(Invalid::Body);
    }
    let raw = text(body, "ip")?
        .filter(|s| !s.is_empty())
        .ok_or(Invalid::Body)?;
    let key = owner_key(raw);
    if key.is_empty() {
        return Err(Invalid::Ip);
    }
    Ok((raw, key))
}
pub fn plan_add(body: &Value, login: &str) -> Result<Command, Invalid> {
    let (raw, key) = body_ip(body)?;
    let ttl_ms = ttl(body)?;
    let source = text(body, "source")?
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| format!("panel:{login}"));
    if key.parse::<std::net::IpAddr>().is_err() {
        return Err(Invalid::Ip);
    }
    let cmd = Command::Add {
        raw_ip: raw.into(),
        key: key.into(),
        ttl_ms,
        source,
    };
    if cmd
        .wire()
        .2
        .as_ref()
        .is_some_and(|v| v.to_string().len() > 16 * 1024)
    {
        return Err(Invalid::TooLarge);
    }
    Ok(cmd)
}
pub fn plan_remove(body: &Value) -> Result<Command, Invalid> {
    let (raw, key) = body_ip(body)?;
    if raw.len() > 4096 {
        return Err(Invalid::TooLarge);
    }
    Ok(Command::Remove {
        raw_ip: raw.into(),
        key: key.into(),
    })
}
fn encode_component(s: &str) -> String {
    const H: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"!'()*-._~".contains(&b) {
            out.push(b as char)
        } else {
            out.push('%');
            out.push(H[(b >> 4) as usize] as char);
            out.push(H[(b & 15) as usize] as char)
        }
    }
    out
}
impl Command {
    pub fn wire(&self) -> (&'static str, String, Option<Value>) {
        match self {
            Self::List => ("GET", "/edge-allowlist".into(), None),
            Self::Add {
                raw_ip,
                ttl_ms,
                source,
                ..
            } => (
                "POST",
                "/edge-allowlist".into(),
                Some(json!({"ip":raw_ip,"ttlMs":ttl_ms,"source":source})),
            ),
            Self::Remove { raw_ip, .. } => (
                "DELETE",
                format!("/edge-allowlist?ip={}", encode_component(raw_ip)),
                None,
            ),
        }
    }
}
fn integer(v: &Value) -> Option<i64> {
    let n = v.as_f64()?;
    if n.is_finite() && n.fract() == 0.0 && n.abs() <= SAFE {
        Some(n as i64)
    } else {
        None
    }
}
fn opt_int(v: &Value, k: &str) -> Result<Option<i64>, Invalid> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(n) => integer(n).map(Some).ok_or(Invalid::OwnerReply),
    }
}
fn opt_string(v: &Value, k: &str) -> Result<Option<String>, Invalid> {
    match v.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_str()
            .map(|s| Some(s.to_owned()))
            .ok_or(Invalid::OwnerReply),
    }
}
fn str_field<'a>(v: &'a Value, k: &str) -> Result<&'a str, Invalid> {
    v.get(k).and_then(Value::as_str).ok_or(Invalid::OwnerReply)
}
pub struct Entry {
    pub ip: String,
    pub until: i64,
    pub source: String,
    pub permanent: Option<bool>,
    pub last_seen: Option<i64>,
    pub idle_ms: Option<i64>,
    pub expires_at: Option<i64>,
    pub inactivity_ms: Option<i64>,
    pub domain: Option<String>,
}
pub struct Snapshot {
    pub now: i64,
    pub ttl_ms: i64,
    pub allowed: Vec<Entry>,
}
pub fn parse_snapshot(v: &Value, max_entries: usize) -> Result<Snapshot, Invalid> {
    if v.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(Invalid::OwnerReply);
    }
    let now = integer(v.get("now").ok_or(Invalid::OwnerReply)?).ok_or(Invalid::OwnerReply)?;
    let ttl_ms = integer(v.get("ttlMs").ok_or(Invalid::OwnerReply)?).ok_or(Invalid::OwnerReply)?;
    let arr = match v.get("allowed") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(a)) => a.as_slice(),
        _ => return Err(Invalid::OwnerReply),
    };
    if arr.len() > max_entries {
        return Err(Invalid::TooLarge);
    }
    let allowed = arr
        .iter()
        .map(|x| {
            Ok(Entry {
                ip: str_field(x, "ip")?.into(),
                until: integer(x.get("until").ok_or(Invalid::OwnerReply)?)
                    .ok_or(Invalid::OwnerReply)?,
                source: str_field(x, "source")?.into(),
                permanent: match x.get("permanent") {
                    None | Some(Value::Null) => None,
                    Some(b) => Some(b.as_bool().ok_or(Invalid::OwnerReply)?),
                },
                last_seen: opt_int(x, "lastSeen")?,
                idle_ms: opt_int(x, "idleMs")?,
                expires_at: opt_int(x, "expiresAt")?,
                inactivity_ms: opt_int(x, "inactivityMs")?,
                domain: opt_string(x, "domain")?,
            })
        })
        .collect::<Result<Vec<_>, Invalid>>()?;
    let mut keys = std::collections::BTreeSet::new();
    if allowed.iter().any(|e| !keys.insert(e.ip.as_str())) {
        return Err(Invalid::OwnerReply);
    }
    Ok(Snapshot {
        now,
        ttl_ms,
        allowed,
    })
}
pub struct Confirmed {
    pub key: String,
    pub until: Option<i64>,
}
pub fn confirm_mutation(cmd: &Command, body: &Value) -> Result<Confirmed, Invalid> {
    if body.get("ok").and_then(Value::as_bool) != Some(true) {
        return Err(Invalid::OwnerReply);
    }
    match cmd {
        Command::List => Err(Invalid::OwnerReply),
        Command::Remove { key, .. } => {
            if str_field(body, "ip")? != key {
                return Err(Invalid::OwnerReply);
            }
            Ok(Confirmed {
                key: key.clone(),
                until: None,
            })
        }
        Command::Add { key, source, .. } => {
            if str_field(body, "ip")? != key {
                return Err(Invalid::OwnerReply);
            }
            let until = integer(body.get("until").ok_or(Invalid::OwnerReply)?)
                .ok_or(Invalid::OwnerReply)?;
            let permanent = source.starts_with("panel");
            if body.get("source").and_then(Value::as_str) != Some(source.as_str())
                || body.get("permanent").and_then(Value::as_bool) != Some(permanent)
                || (permanent && until != 0)
                || (!permanent && until <= 0)
            {
                return Err(Invalid::OwnerReply);
            }
            Ok(Confirmed {
                key: key.clone(),
                until: Some(until),
            })
        }
    }
}
