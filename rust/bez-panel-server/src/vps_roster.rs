//! Pure five-field VPS roster from canonical observed secure config. No raw
//! secure Value escapes, no credential projection, SSH or effects.
use serde_json::{json, Value};
use std::collections::BTreeSet;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidVpsRoster;
type Result<T> = std::result::Result<T, InvalidVpsRoster>;
pub struct VpsRosterRow {
    id: String,
    host: String,
    port: u16,
    username: String,
    label: String,
}
pub struct VpsRoster {
    rows: Vec<VpsRosterRow>,
}
pub struct VpsRosterObservation {
    source_sha256: String,
    roster: VpsRoster,
}
pub struct VpsSelection<'a> {
    pub row: Option<&'a VpsRosterRow>,
    pub active_id: Option<&'a str>,
}
fn valid_id(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}
fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || !host.is_ascii() {
        return false;
    }
    let plain = host
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(host);
    if plain.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    if plain != host || host.bytes().all(|c| c.is_ascii_digit() || c == b'.') {
        return false;
    }
    let dns = host.strip_suffix('.').unwrap_or(host);
    !dns.is_empty()
        && dns.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}
fn valid_user(u: &str) -> bool {
    (1..=128).contains(&u.len())
        && u.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}
fn valid_label(label: &str) -> bool {
    label.len() <= 512
        && label
            .chars()
            .all(|c| !c.is_control() && !matches!(c, '\u{2028}' | '\u{2029}'))
}
fn port(v: &Value, raw: bool) -> Result<u16> {
    let n = if raw && v.is_string() {
        let text = v.as_str().ok_or(InvalidVpsRoster)?;
        text.parse::<u16>().ok().filter(|n| n.to_string() == text)
    } else {
        v.as_f64()
            .filter(|n| n.fract() == 0.0 && (1.0..=65535.0).contains(n))
            .map(|n| n as u16)
    };
    n.filter(|n| *n > 0).ok_or(InvalidVpsRoster)
}
fn text<'a>(row: &'a Value, key: &str, default: Option<&'a str>) -> Result<&'a str> {
    match row.get(key) {
        None => default.ok_or(InvalidVpsRoster),
        Some(v) => v.as_str().ok_or(InvalidVpsRoster),
    }
}
fn build(id: &str, host: &str, port: u16, username: &str, label: &str) -> Result<VpsRosterRow> {
    if !valid_id(id) || !valid_host(host) || !valid_user(username) || !valid_label(label) {
        return Err(InvalidVpsRoster);
    }
    Ok(VpsRosterRow {
        id: id.into(),
        host: host.into(),
        port,
        username: username.into(),
        label: label.into(),
    })
}
fn read_raw(row: &Value, id: &str, label: &str) -> Result<VpsRosterRow> {
    if !row.is_object() {
        return Err(InvalidVpsRoster);
    }
    build(
        id,
        text(row, "host", Some(""))?,
        row.get("port")
            .map(|v| port(v, true))
            .transpose()?
            .unwrap_or(22),
        text(row, "username", Some("root"))?,
        label,
    )
}
fn rows_valid(rows: Vec<VpsRosterRow>) -> Result<VpsRoster> {
    if rows.len() > 1000 {
        return Err(InvalidVpsRoster);
    }
    let mut ids = BTreeSet::new();
    for row in &rows {
        if !ids.insert(row.id.as_str()) {
            return Err(InvalidVpsRoster);
        }
    }
    Ok(VpsRoster { rows })
}
pub fn project_vps_roster(raw: &Value) -> Result<VpsRoster> {
    if !raw.is_object() {
        return Err(InvalidVpsRoster);
    }
    let list = match raw.get("vps_list") {
        None => &[][..],
        Some(v) => v.as_array().ok_or(InvalidVpsRoster)?.as_slice(),
    };
    if !list.is_empty() {
        return rows_valid(
            list.iter()
                .map(|r| read_raw(r, text(r, "id", None)?, text(r, "label", None)?))
                .collect::<Result<Vec<_>>>()?,
        );
    }
    let Some(vps) = raw.get("vps") else {
        return rows_valid(vec![]);
    };
    if !vps.is_object() {
        return Err(InvalidVpsRoster);
    }
    let host = text(vps, "host", Some(""))?;
    // Legacy singleton is the exact read-only observation of Node's startup
    // migration. No write-back or credentials in the projection.
    if host.is_empty() {
        return rows_valid(vec![]);
    }
    if !valid_host(host) {
        return Err(InvalidVpsRoster);
    }
    let id: String = host
        .encode_utf16()
        .map(|c| match c {
            0x30..=0x39 | 0x61..=0x7a | 0x2d => char::from_u32(u32::from(c)).unwrap(),
            0x41..=0x5a => char::from_u32(u32::from(c) + 32).unwrap(),
            _ => '-',
        })
        .collect();
    let label = text(vps, "label", Some("VPS"))?;
    rows_valid(vec![read_raw(
        vps,
        &id,
        if label.is_empty() { "VPS" } else { label },
    )?])
}
impl VpsRosterRow {
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn host(&self) -> &str {
        &self.host
    }
    pub fn port(&self) -> u16 {
        self.port
    }
    pub fn username(&self) -> &str {
        &self.username
    }
    pub fn label(&self) -> &str {
        &self.label
    }
    fn json(&self) -> Value {
        json!({"id":self.id,"host":self.host,"port":self.port,"username":self.username,"label":self.label})
    }
}
impl VpsRoster {
    pub fn to_json(&self) -> Value {
        Value::Array(self.rows.iter().map(VpsRosterRow::json).collect())
    }
    pub fn select<'a>(&'a self, requested: Option<&'a str>) -> VpsSelection<'a> {
        let row = match requested.filter(|id| !id.is_empty()) {
            Some(id) => self.rows.iter().find(|r| r.id == id),
            None => self.rows.first(),
        };
        let active_id = row.map(|r| r.id()).or(requested);
        VpsSelection { row, active_id }
    }
}
fn valid_sha(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}
impl VpsRosterObservation {
    pub fn from_source(raw: &Value, secure_sha256: &str) -> Result<Self> {
        if !valid_sha(secure_sha256) {
            return Err(InvalidVpsRoster);
        }
        Ok(Self {
            source_sha256: secure_sha256.into(),
            roster: project_vps_roster(raw)?,
        })
    }
    pub fn from_generation(value: &Value) -> Result<Self> {
        let fields = value.as_object().ok_or(InvalidVpsRoster)?;
        if fields.len() != 2 {
            return Err(InvalidVpsRoster);
        }
        let sha = text(value, "secureSha256", None)?;
        if !valid_sha(sha) {
            return Err(InvalidVpsRoster);
        }
        let rows = value["rows"]
            .as_array()
            .ok_or(InvalidVpsRoster)?
            .iter()
            .map(|v| {
                if v.as_object().is_none_or(|fields| fields.len() != 5) {
                    return Err(InvalidVpsRoster);
                }
                build(
                    text(v, "id", None)?,
                    text(v, "host", None)?,
                    port(v.get("port").ok_or(InvalidVpsRoster)?, false)?,
                    text(v, "username", None)?,
                    text(v, "label", None)?,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            source_sha256: sha.into(),
            roster: rows_valid(rows)?,
        })
    }
    pub fn to_json(&self) -> Value {
        json!({"secureSha256":self.source_sha256,"rows":self.roster.to_json()})
    }
    pub fn roster(&self) -> &VpsRoster {
        &self.roster
    }
}
