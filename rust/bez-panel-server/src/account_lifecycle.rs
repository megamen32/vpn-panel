//! Pure account creation and rotation planning. No random/DB effects or credential logging.
use crate::legacy_node_scrypt::hash_password_with_salt;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde_json::Value;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidLifecycleInput;
pub struct CreateInput {
    pub login: String,
    pub display_name: String,
    pub password: String,
    pub xray_uuid: Option<String>,
    pub endpoint_ids: Vec<String>,
}
pub struct PreparedCreate {
    pub login: String,
    pub display_name: String,
    pub password_hash: String,
    pub xray_uuid: String,
    pub token: String,
    pub endpoint_ids: Vec<String>,
}
fn text(body: &Value, key: &str) -> Result<String, InvalidLifecycleInput> {
    body.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or(InvalidLifecycleInput)
}
fn zod_uuid(s: &str) -> bool {
    if s.eq_ignore_ascii_case("00000000-0000-0000-0000-000000000000")
        || s.eq_ignore_ascii_case("ffffffff-ffff-ffff-ffff-ffffffffffff")
    {
        return true;
    }
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    if !b.iter().enumerate().all(|(i, c)| {
        if matches!(i, 8 | 13 | 18 | 23) {
            *c == b'-'
        } else {
            c.is_ascii_hexdigit()
        }
    }) {
        return false;
    }
    matches!(b[14], b'1'..=b'8') && matches!(b[19].to_ascii_lowercase(), b'8' | b'9' | b'a' | b'b')
}
pub fn parse_create(body: &Value) -> Result<CreateInput, InvalidLifecycleInput> {
    if !body.is_object() {
        return Err(InvalidLifecycleInput);
    }
    let login = text(body, "login")?;
    let display_name = text(body, "displayName")?;
    let password = text(body, "password")?;
    let xray_uuid = match body.get("xrayUuid") {
        None => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) if zod_uuid(s) => Some(s.clone()),
        _ => return Err(InvalidLifecycleInput),
    };
    let endpoint_ids = match body.get("endpointIds") {
        None => Vec::new(),
        Some(Value::String(s)) if s.is_empty() => Vec::new(),
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(v)) => v
            .iter()
            .map(|x| x.as_str().map(str::to_owned).ok_or(InvalidLifecycleInput))
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err(InvalidLifecycleInput),
    };
    Ok(CreateInput {
        login,
        display_name,
        password,
        xray_uuid,
        endpoint_ids,
    })
}
pub fn uuid_v4(mut bytes: [u8; 16]) -> String {
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}
pub fn token_from_entropy(bytes: [u8; 32]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn prepare_create(
    input: CreateInput,
    salt: [u8; 16],
    token: [u8; 32],
    uuid: [u8; 16],
) -> Result<PreparedCreate, InvalidLifecycleInput> {
    let password_hash =
        hash_password_with_salt(&input.password, salt).map_err(|_| InvalidLifecycleInput)?;
    Ok(PreparedCreate {
        login: input.login,
        display_name: input.display_name,
        password_hash,
        xray_uuid: input.xray_uuid.unwrap_or_else(|| uuid_v4(uuid)),
        token: token_from_entropy(token),
        endpoint_ids: input.endpoint_ids,
    })
}
pub fn canonical_account_id(value: &str) -> Option<i64> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<i64>().ok().filter(|n| *n > 0)
}
